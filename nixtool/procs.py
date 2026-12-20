"""Lists running processes on Linux (/proc), Windows (CIM + Toolhelp) and other Unixes (ps)."""
import json
import os
import re
import subprocess
from dataclasses import dataclass, field

_MC_RE = re.compile(
    r"net\.minecraft|net/minecraft|[\\/]\.minecraft|--gameDir|minecraft\.launcher|org\.prismlauncher|"
    r"org\.multimc|org\.polymc|net\.fabricmc|cpw\.mods|net\.minecraftforge|net\.neoforged|org\.quiltmc|"
    r"com\.moonsworth|lunarclient|badlion|feather", re.I)


@dataclass
class Proc:
    pid: int
    name: str = ""
    exe: str = ""
    argv: list = field(default_factory=list)
    cmdline: str = ""
    cwd: str = ""
    start: float = 0.0
    env: dict = None
    tracer: int = 0
    open_files: list = field(default_factory=list)   # [(readable path, target as shown by the OS)]
    maps: list = field(default_factory=list)          # mapped file paths (Linux)
    modules: list = field(default_factory=list)       # loaded DLL paths (Windows)
    detail_error: str = ""

    @staticmethod
    def _base(path):
        base = re.split(r"[\\/]", path or "")[-1].lower()
        if base.endswith(" (deleted)"):
            base = base[:-10]
        return base[:-4] if base.endswith(".exe") else base

    @property
    def base(self):
        return self._base(self.exe) or self._base(self.argv[0] if self.argv else self.name)

    @property
    def bases(self):
        out = {self._base(self.exe), self._base(self.argv[0] if self.argv else ""), self._base(self.name)}
        out.discard("")
        return out

    def arg(self, flag):
        for i, a in enumerate(self.argv[:-1]):
            if a == flag:
                return self.argv[i + 1]
        return ""


def is_java(p):
    return bool(p.bases & {"java", "javaw"})


def is_minecraft(p):
    return is_java(p) and bool(_MC_RE.search(p.cmdline))


# ---------------------------------------------------------------- Linux
def _read(path, binary=False, limit=4 * 1024 * 1024):
    try:
        with open(path, "rb") as fh:
            data = fh.read(limit)
        return data if binary else data.decode("utf-8", "replace")
    except OSError:
        return b"" if binary else ""


def _linux_btime(proc_root):
    m = re.search(r"^btime\s+(\d+)", _read(os.path.join(proc_root, "stat")), re.M)
    return float(m.group(1)) if m else 0.0


def _clk_tck():
    try:
        return float(os.sysconf("SC_CLK_TCK"))
    except (AttributeError, ValueError, OSError):
        return 100.0


def list_linux(proc_root="/proc"):
    btime, tck = _linux_btime(proc_root), _clk_tck()
    procs = []
    try:
        entries = os.listdir(proc_root)
    except OSError:
        return procs
    for entry in entries:
        if not entry.isdigit():
            continue
        d = os.path.join(proc_root, entry)
        raw = _read(os.path.join(d, "cmdline"), binary=True)
        argv = [a.decode("utf-8", "replace") for a in raw.split(b"\0") if a]
        p = Proc(pid=int(entry), argv=argv, cmdline=" ".join(argv))
        try:
            p.exe = os.readlink(os.path.join(d, "exe"))
        except OSError:
            pass
        p.name = _read(os.path.join(d, "comm")).strip()
        if not argv and not p.exe:
            continue  # kernel thread
        stat = _read(os.path.join(d, "stat"))
        fields = stat[stat.rfind(")") + 2:].split()
        if len(fields) > 19 and btime:
            try:
                p.start = btime + float(fields[19]) / tck
            except ValueError:
                pass
        procs.append(p)
    return procs


def load_details_linux(p, proc_root="/proc"):
    """Fill cwd, environment, tracer, open files and mapped files for one process."""
    d = os.path.join(proc_root, str(p.pid))
    try:
        p.cwd = os.readlink(os.path.join(d, "cwd"))
    except OSError:
        pass
    m = re.search(r"^TracerPid:\s+(\d+)", _read(os.path.join(d, "status")), re.M)
    p.tracer = int(m.group(1)) if m else 0
    env_path = os.path.join(d, "environ")
    try:
        with open(env_path, "rb") as fh:
            raw = fh.read(2 * 1024 * 1024)
        p.env = {}
        for item in raw.split(b"\0"):
            if b"=" in item:
                key, _, value = item.partition(b"=")
                p.env[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    except OSError as exc:
        p.detail_error = "environment not readable (%s)" % exc.__class__.__name__
    fd_dir = os.path.join(d, "fd")
    try:
        for fd in os.listdir(fd_dir):
            fd_path = os.path.join(fd_dir, fd)
            try:
                target = os.readlink(fd_path)
            except OSError:
                continue
            if target.startswith("/"):
                p.open_files.append((fd_path, target))
    except OSError as exc:
        p.detail_error = "open files not readable (%s)" % exc.__class__.__name__
    seen = set()
    for line in _read(os.path.join(d, "maps"), limit=32 * 1024 * 1024).splitlines():
        parts = line.split(None, 5)
        if len(parts) == 6 and parts[5].startswith("/") and parts[5] not in seen:
            seen.add(parts[5])
            p.maps.append(parts[5])
    return p


# ---------------------------------------------------------------- Windows
_PS_LIST = (
    "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
    "Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath,CommandLine,"
    "@{n='Start';e={ if ($_.CreationDate) { [int64](($_.CreationDate.ToUniversalTime() - "
    "[datetime]'1970-01-01').TotalSeconds) } else { 0 } }} | ConvertTo-Json -Compress"
)


def _split_windows(cmdline):
    try:
        import ctypes
        from ctypes import wintypes
        fn = ctypes.windll.shell32.CommandLineToArgvW
        fn.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
        fn.restype = ctypes.POINTER(wintypes.LPWSTR)
        argc = ctypes.c_int(0)
        argv = fn(cmdline, ctypes.byref(argc))
        if not argv:
            raise OSError
        out = [argv[i] for i in range(argc.value)]
        ctypes.windll.kernel32.LocalFree(argv)
        return out
    except Exception:
        return cmdline.split()


def _run(cmd, timeout=60):
    """Run a helper program quietly. A windowed app has no console, so give the child an empty
    input and stop Windows from opening a console window for it."""
    flags = 0x08000000 if os.name == "nt" else 0   # CREATE_NO_WINDOW
    return subprocess.run(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, creationflags=flags)


def parse_windows_json(text):
    text = text.lstrip("\ufeff").strip()
    if not text:
        return []
    rows = json.loads(text)
    if isinstance(rows, dict):
        rows = [rows]
    procs = []
    for row in rows:
        cmd = row.get("CommandLine") or ""
        procs.append(Proc(pid=int(row.get("ProcessId") or 0), name=row.get("Name") or "",
                          exe=row.get("ExecutablePath") or "", cmdline=cmd,
                          argv=_split_windows(cmd) if cmd else [], start=float(row.get("Start") or 0)))
    return procs


def list_windows():
    for exe in ("powershell", "pwsh"):
        try:
            out = _run([exe, "-NoProfile", "-NonInteractive", "-Command", _PS_LIST])
            if out.returncode == 0 and out.stdout.strip():
                return parse_windows_json(out.stdout.decode("utf-8", "replace"))
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
    return _list_tasklist()


def _list_tasklist():
    procs = []
    try:
        out = _run(["tasklist", "/fo", "csv", "/nh"])
        for line in out.stdout.decode("utf-8", "replace").splitlines():
            cols = [c.strip('"') for c in line.split('","')]
            if len(cols) > 1 and cols[1].isdigit():
                procs.append(Proc(pid=int(cols[1]), name=cols[0], argv=[cols[0]], cmdline=cols[0]))
    except (OSError, subprocess.SubprocessError):
        pass
    return procs


def load_details_windows(p):
    """Fill p.modules with the DLLs loaded into the process (Toolhelp snapshot)."""
    try:
        import ctypes
        from ctypes import wintypes

        class MODULEENTRY32W(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("th32ModuleID", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD), ("GlblcntUsage", wintypes.DWORD),
                        ("ProccntUsage", wintypes.DWORD), ("modBaseAddr", ctypes.POINTER(ctypes.c_byte)),
                        ("modBaseSize", wintypes.DWORD), ("hModule", wintypes.HMODULE),
                        ("szModule", ctypes.c_wchar * 256), ("szExePath", ctypes.c_wchar * 260)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k32.Module32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        k32.Module32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(MODULEENTRY32W)]
        k32.CloseHandle.argtypes = [wintypes.HANDLE]
        invalid = ctypes.c_void_p(-1).value
        snap = invalid
        for _ in range(5):  # ERROR_BAD_LENGTH (24) means "try again"
            snap = k32.CreateToolhelp32Snapshot(0x08 | 0x10, p.pid)
            if snap != invalid or ctypes.get_last_error() != 24:
                break
        if snap == invalid or snap is None:
            p.detail_error = "loaded modules not readable (error %d)" % ctypes.get_last_error()
            return p
        try:
            entry = MODULEENTRY32W()
            entry.dwSize = ctypes.sizeof(MODULEENTRY32W)
            ok = k32.Module32FirstW(snap, ctypes.byref(entry))
            while ok:
                p.modules.append(entry.szExePath)
                ok = k32.Module32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)
    except Exception as exc:
        p.detail_error = "loaded modules not readable (%s)" % exc.__class__.__name__
    return p


# ---------------------------------------------------------------- other Unix
def list_ps():
    procs = []
    try:
        out = _run(["ps", "-axww", "-o", "pid=", "-o", "args="])
        for line in out.stdout.decode("utf-8", "replace").splitlines():
            pid, _, args = line.strip().partition(" ")
            if pid.isdigit() and args:
                argv = args.split()
                procs.append(Proc(pid=int(pid), name=os.path.basename(argv[0]), exe=argv[0], argv=argv, cmdline=args))
    except (OSError, subprocess.SubprocessError):
        pass
    return procs


def list_processes(ctx):
    if ctx.is_linux:
        return list_linux(ctx.proc_root)
    if ctx.is_windows:
        return list_windows()
    return list_ps()


def load_details(p, ctx):
    if ctx.is_linux:
        return load_details_linux(p, ctx.proc_root)
    if ctx.is_windows:
        return load_details_windows(p)
    return p
