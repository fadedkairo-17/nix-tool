"""Looks for leftovers outside the game folders: Downloads, Desktop, temp, trash, recent files."""
import codecs
import glob
import os
import re
import struct
import tempfile
from urllib.parse import unquote

from . import jars
from .core import fmt_time

FILE_EXT = (".jar", ".exe", ".dll", ".zip", ".rar", ".7z", ".so", ".sh", ".appimage", ".ahk", ".bat", ".msi",
            ".litemod", ".gz", ".xz", ".py", ".disabled")
JAR_EXT = (".jar", ".litemod", ".disabled")
MAX_FILES = 4000


def _walk(root, depth):
    count, base = 0, root.rstrip("/\\").count(os.sep)
    for cur, dirs, files in os.walk(root):
        if cur.count(os.sep) - base >= depth - 1:
            dirs[:] = []
        dirs[:] = [d for d in dirs if d.lower() not in ("node_modules", ".git", "__pycache__")]
        for fname in files:
            count += 1
            if count > MAX_FILES:
                return
            yield os.path.join(cur, fname)


def check_file(ctx, full, where, shown_path=None, when_text=""):
    """Name checks for any file; content checks when it is a jar. shown_path = original location."""
    shown = shown_path or full
    name = os.path.basename(shown.replace("\\", "/"))
    low = name.lower()
    if not low.endswith(FILE_EXT):
        return
    try:
        size = os.path.getsize(full)
    except OSError:
        size = -1
    if low.endswith(JAR_EXT) and 0 < size <= 256 * 1024 * 1024 and jars.is_zip(full):
        info = jars.analyze(full, ctx.sigs, ctx.deep, name=name)
        info.path = shown
        jars.report(info, ctx, "trace", where)
        return
    stem = os.path.splitext(low)[0]
    tool = ctx.sigs.tool_for(stem)
    if tool:
        ctx.add(tool.get("severity", "suspicious"), "trace", "%s program file (%s)" % (tool["name"], tool["kind"]),
                "file name matches this tool%s" % when_text, shown, location=where)
        return
    hits = ctx.sigs.by_filename(name)
    for client, token in hits:
        ctx.add("suspicious" if client.get("severity") != "info" else "info", "trace",
                "File named like %s (%s)" % (client["name"], client.get("kind", "cheat")),
                'file name contains "%s"%s' % (token, when_text), shown, client=client["name"], location=where)
    keyword = ctx.sigs.trace_keyword(name)
    if keyword and not hits:
        ctx.add("suspicious", "trace", 'File with a cheat-like name: %s' % name,
                'file name contains "%s"%s' % (keyword, when_text), shown, location=where)


def _user_dirs(ctx):
    dirs = {"Downloads": os.path.join(ctx.home, "Downloads"), "Desktop": os.path.join(ctx.home, "Desktop")}
    try:  # localised XDG folders on Linux
        with open(os.path.join(ctx.home, ".config", "user-dirs.dirs"), "r", encoding="utf-8") as fh:
            for line in fh:
                m = re.match(r'XDG_(DOWNLOAD|DESKTOP)_DIR="(.+)"', line.strip())
                if m:
                    key = "Downloads" if m.group(1) == "DOWNLOAD" else "Desktop"
                    dirs[key] = m.group(2).replace("$HOME", ctx.home)
    except OSError:
        pass
    return dirs


def scan(ctx, skip_roots=()):
    skip = [os.path.normcase(os.path.realpath(s)) for s in skip_roots]

    def skipped(path):
        real = os.path.normcase(os.path.realpath(path))
        return any(real == s or real.startswith(s + os.sep) for s in skip)

    for label, folder in _user_dirs(ctx).items():
        if os.path.isdir(folder):
            for full in _walk(folder, 3):
                if not skipped(full):
                    ctx.guard(full, check_file, ctx, full, "%s folder" % label, when_text=_mtime_text(full))
    try:
        for name in os.listdir(ctx.home):
            full = os.path.join(ctx.home, name)
            if os.path.isfile(full):
                ctx.guard(full, check_file, ctx, full, "home folder", when_text=_mtime_text(full))
    except OSError:
        pass
    real_home = ctx.home == os.path.abspath(os.path.expanduser("~"))
    if real_home:
        temp = tempfile.gettempdir()
        try:
            for name in os.listdir(temp)[:MAX_FILES]:
                full = os.path.join(temp, name)
                if os.path.isfile(full):
                    ctx.guard(full, check_file, ctx, full, "temp folder", when_text=_mtime_text(full))
        except OSError:
            pass
    if ctx.is_windows and not real_home:
        return  # scanning another profile: the bins below belong to the current user
    if ctx.is_windows:
        ctx.guard("recycle bin", _recycle_bin, ctx)
        ctx.guard("recent items", _recent_items, ctx)
        ctx.guard("prefetch", _prefetch, ctx)
        ctx.guard("program history", _program_history, ctx)
    else:
        ctx.guard("trash", _trash, ctx)
        ctx.guard("recently used", _recently_used, ctx)


def _mtime_text(path):
    try:
        return " (last modified %s)" % fmt_time(os.path.getmtime(path))
    except OSError:
        return ""


# ---------------------------------------------------------------- Linux / freedesktop
def _trash(ctx):
    trash = os.path.join(ctx.home, ".local", "share", "Trash")
    for info_path in glob.glob(os.path.join(trash, "info", "*.trashinfo")):
        original, deleted = "", ""
        try:
            with open(info_path, "r", encoding="utf-8", errors="replace") as fh:
                for line in fh:
                    if line.startswith("Path="):
                        original = unquote(line[5:].strip())
                    elif line.startswith("DeletionDate="):
                        deleted = line[13:].strip().replace("T", " ")
        except OSError:
            continue
        if not original:
            continue
        stored = os.path.join(trash, "files", os.path.basename(info_path)[:-10])
        _deleted_file(ctx, stored, original, deleted, "Trash", os.path.getmtime(info_path))


def _deleted_file(ctx, stored, original, deleted_text, where, deleted_ts):
    before = len(ctx.findings)
    check_file(ctx, stored, where, shown_path=original, when_text=" (deleted %s)" % deleted_text)
    low = original.lower()
    if len(ctx.findings) == before and low.endswith(JAR_EXT) and ctx.recent(deleted_ts):
        ctx.add("info", "trace", "Jar deleted recently: %s" % os.path.basename(original.replace("\\", "/")),
                "deleted %s; nothing in it matched a signature" % deleted_text, original, location=where)


def _recently_used(ctx):
    path = os.path.join(ctx.home, ".local", "share", "recently-used.xbel")
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(8 * 1024 * 1024)
    except OSError:
        return
    for href in set(re.findall(r'href="file://([^"]+)"', text)):
        original = unquote(href)
        name = os.path.basename(original)
        if not name.lower().endswith(FILE_EXT):
            continue
        for client, token in ctx.sigs.by_filename(name):
            ctx.add("suspicious" if client.get("severity") != "info" else "info", "trace",
                    "Recently opened file named like %s" % client["name"],
                    'the desktop\'s recent-files list contains "%s"' % token, original,
                    client=client["name"], location="recent files list")


# ---------------------------------------------------------------- Windows
def parse_recycle_info(data):
    """Parse a Recycle Bin $I file -> (original path, size, deletion time as epoch seconds)."""
    version, size, filetime = struct.unpack_from("<qqq", data, 0)
    if version == 2:
        length = struct.unpack_from("<i", data, 24)[0]
        name = data[28:28 + length * 2].decode("utf-16-le", "replace")
    else:
        name = data[24:24 + 520].decode("utf-16-le", "replace")
    return name.split("\0")[0], size, filetime / 1e7 - 11644473600


def _recycle_bin(ctx):
    drives = [d + ":\\" for d in "CDEFGHIJ" if os.path.isdir(d + ":\\$Recycle.Bin")]
    for drive in drives:
        try:
            sids = os.listdir(drive + "$Recycle.Bin")
        except OSError:
            continue
        for sid in sids:
            folder = os.path.join(drive + "$Recycle.Bin", sid)
            try:
                entries = [e for e in os.listdir(folder) if e.startswith("$I")]
            except OSError:
                continue  # another user's bin
            for entry in entries:
                try:
                    with open(os.path.join(folder, entry), "rb") as fh:
                        original, _, deleted = parse_recycle_info(fh.read(4096))
                except (OSError, struct.error):
                    continue
                stored = os.path.join(folder, "$R" + entry[2:])
                _deleted_file(ctx, stored, original, fmt_time(deleted), "Recycle Bin", deleted)


def _recent_items(ctx):
    folder = os.path.join(os.environ.get("APPDATA", ""), "Microsoft", "Windows", "Recent")
    try:
        names = os.listdir(folder)
    except OSError:
        return
    for name in names:
        if not name.lower().endswith(".lnk"):
            continue
        target = name[:-4]
        hits = ctx.sigs.by_filename(target) if target.lower().endswith(FILE_EXT) else ctx.sigs.by_name(target)
        for client, token in hits:
            ctx.add("suspicious" if client.get("severity") != "info" else "info", "trace",
                    "Recently opened item named like %s" % client["name"],
                    'Windows "Recent" has a shortcut to "%s"%s' % (target, _mtime_text(os.path.join(folder, name))),
                    os.path.join(folder, name), client=client["name"], location="Windows Recent items")


def parse_userassist(name, data):
    """Decode one UserAssist record -> (program path, times run, last run as epoch seconds)."""
    program = codecs.decode(name, "rot13")
    runs = struct.unpack_from("<I", data, 4)[0] if len(data) >= 8 else 0
    filetime = struct.unpack_from("<q", data, 60)[0] if len(data) >= 68 else 0
    return program, runs, filetime / 1e7 - 11644473600 if filetime > 0 else 0.0


def _registry_values(path):
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path) as key:
            for i in range(winreg.QueryInfoKey(key)[1]):
                name, value, _ = winreg.EnumValue(key, i)
                yield name, value
    except OSError:
        return


def report_program(ctx, program, detail, where):
    """Flag a program Windows remembers running when its name matches a cheat, a tool or a cheat term."""
    base = os.path.basename(program.replace("\\", "/"))
    if not base.lower().endswith((".exe", ".jar", ".ahk", ".bat", ".lnk", ".msi")):
        return
    present = os.path.exists(program) if os.path.isabs(program) else None
    if present is False:
        detail += "; the file is gone now"
    stem = os.path.splitext(base.lower())[0]
    tool, hits, terms = ctx.sigs.tool_for(stem), ctx.sigs.by_filename(base), ctx.sigs.terms_in(stem)
    if tool:
        ctx.add(tool.get("severity", "suspicious"), "trace", "%s was run on this PC (%s)" % (tool["name"], tool["kind"]),
                detail, program, location=where)
    elif hits:
        client = hits[0][0]
        ctx.add("suspicious" if client.get("severity") != "info" else "info", "trace",
                "Program named like %s was run" % client["name"], detail, program, client=client["name"], location=where)
    elif terms:
        ctx.add("suspicious", "trace", "Program named after a cheat was run: %s" % base,
                "name contains %s; %s" % (", ".join(terms), detail), program, location=where)


def _program_history(ctx):
    """Programs this user started, as remembered by Explorer. Survives deleting the program."""
    base = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"
    seen, records = set(), 0
    for guid in ("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", "{F4E57C4B-2036-45F0-A9AB-443BCFE33D9F}"):
        for name, value in _registry_values("%s\\%s\\Count" % (base, guid)):
            if isinstance(value, bytes) and len(value) == 72:   # other sizes are bookkeeping, not programs
                records += 1
                program, runs, last = parse_userassist(name, value)
                seen.add(program.lower())
                detail = "Windows counted %d start%s" % (runs, "" if runs == 1 else "s")
                report_program(ctx, program, detail + (", last on " + fmt_time(last) if last else ""), "Windows program history")
    for name, _ in _registry_values(r"Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\MuiCache"):
        program = re.sub(r"\.(FriendlyAppName|ApplicationCompany)$", "", name)
        if program.lower() not in seen:
            seen.add(program.lower())
            report_program(ctx, program, "Windows remembers this program being started", "Windows program history")
    if records < 10:
        ctx.note("Windows' launch counter holds only %d programs. It was cleared or app-launch tracking is turned off, "
                 "so it cannot show how often something was run." % records)


def _prefetch(ctx):
    folder = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "Prefetch")
    try:
        names = os.listdir(folder)
    except OSError:
        ctx.note("Windows Prefetch (which programs ran recently) needs an administrator terminal; skipped.")
        return
    for name in names:
        if not name.lower().endswith(".pf"):
            continue
        program = name.rsplit("-", 1)[0]
        stem = os.path.splitext(program.lower())[0]
        full = os.path.join(folder, name)
        tool = ctx.sigs.tool_for(stem)
        if tool:
            ctx.add(tool.get("severity", "suspicious"), "trace", "%s was run on this PC (%s)" % (tool["name"], tool["kind"]),
                    "Windows Prefetch recorded %s%s" % (program, _mtime_text(full).replace("last modified", "last run about")),
                    full, location="Windows Prefetch")
        for client, token in ctx.sigs.by_filename(program):
            ctx.add("suspicious" if client.get("severity") != "info" else "info", "trace",
                    "Program named like %s was run" % client["name"],
                    "Windows Prefetch recorded %s%s" % (program, _mtime_text(full).replace("last modified", "last run about")),
                    full, client=client["name"], location="Windows Prefetch")
