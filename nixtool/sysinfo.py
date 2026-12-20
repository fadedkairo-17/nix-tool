"""Basic facts about the machine, for the report header."""
import os
import platform
import re
import sys
import time


def _os_release():
    for path in ("/etc/os-release", "/usr/lib/os-release"):
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                data = dict(re.findall(r'^([A-Z_]+)="?([^"\n]*)"?$', fh.read(), re.M))
            return data
        except OSError:
            continue
    return {}


def _boot_time(system):
    try:
        if system == "Linux":
            with open("/proc/stat", "r") as fh:
                m = re.search(r"^btime\s+(\d+)", fh.read(), re.M)
            return float(m.group(1)) if m else 0.0
        if system == "Windows":
            import ctypes
            ctypes.windll.kernel32.GetTickCount64.restype = ctypes.c_uint64
            return time.time() - ctypes.windll.kernel32.GetTickCount64() / 1000.0
    except Exception:
        pass
    return 0.0


def _is_admin(system):
    try:
        if system == "Windows":
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        return os.geteuid() == 0
    except Exception:
        return False


def gather(ctx):
    system = ctx.system
    info = {"system": system, "release": platform.release(), "machine": platform.machine(),
            "python": sys.version.split()[0], "admin": _is_admin(system), "boot_time": _boot_time(system)}
    if system == "Linux":
        rel = _os_release()
        info["distro"] = rel.get("PRETTY_NAME") or rel.get("NAME") or "Linux"
        info["distro_id"] = rel.get("ID", "")
        info["session"] = os.environ.get("XDG_SESSION_TYPE", "")
    elif system == "Windows":
        info["distro"] = "Windows %s (build %s)" % (platform.release(), platform.version())
    else:
        info["distro"] = "%s %s" % (system, platform.release())
    return info
