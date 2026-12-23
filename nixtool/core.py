"""Shared types used by every scanner."""
import os
import platform
import re
import time
from dataclasses import asdict, dataclass, field

SEVERITY_ORDER = {"detected": 0, "suspicious": 1, "info": 2}


@dataclass
class Finding:
    severity: str          # detected | suspicious | info
    category: str          # process | mod | log | trace
    title: str
    detail: str = ""
    path: str = ""           # exact file / folder / process the trace was found in
    evidence: list = field(default_factory=list)
    client: str = ""         # cheat client this trace belongs to, if known
    location: str = ""       # human label for the place, e.g. "Prism Launcher mods folder"

    def to_dict(self):
        return asdict(self)


def fmt_time(ts):
    if not ts:
        return "unknown"
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts))
    except (OSError, OverflowError, ValueError):   # damaged or forged timestamps
        return "unknown"


def fmt_ago(seconds):
    seconds = max(0, int(seconds))
    if seconds < 90:
        return "%ds" % seconds
    if seconds < 5400:
        return "%dm" % (seconds // 60)
    if seconds < 172800:
        return "%.1fh" % (seconds / 3600.0)
    return "%dd" % (seconds // 86400)


def download_origin(path):
    """Where Windows says a file was downloaded from (its Zone.Identifier note), without query strings."""
    try:
        with open(str(path) + ":Zone.Identifier", "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read(8192)
    except (OSError, ValueError):
        return ""
    for key in ("HostUrl", "ReferrerUrl"):
        m = re.search(r"^%s=(https?://[^\s?#]+)" % key, text, re.M)
        if m:
            return m.group(1)[:200]
    return ""


class Context:
    """Everything a scanner needs: options, signatures and the findings list."""

    def __init__(self, sigs, home=None, deep=False, recent_hours=48,
                 extra_paths=(), system=None, proc_root="/proc", full_paths=False):
        self.sigs = sigs
        self.home = os.path.abspath(home or os.path.expanduser("~"))
        self.deep = deep
        self.recent_hours = recent_hours
        self.extra_paths = list(extra_paths)
        self.system = system or platform.system()
        self.proc_root = proc_root
        self.full_paths = full_paths
        self.now = time.time()
        self.findings = []
        self.notes = []
        self._seen = set()

    @property
    def is_windows(self):
        return self.system == "Windows"

    @property
    def is_linux(self):
        return self.system == "Linux"

    def tidy(self, text):
        """Replace the home directory with ~ so reports do not leak the user name."""
        text = str(text)
        home = self.home
        if len(home) > 3 and not self.full_paths:
            text = text.replace(home, "~")
            alt = home.replace("\\", "/")
            if alt != home:
                text = text.replace(alt, "~")
        return text

    def add(self, severity, category, title, detail="", path="", evidence=(), client="", location=""):
        raw_path = path
        path = self.tidy(path) if path else ""
        key = (severity, category, title, path, detail)
        if key in self._seen:
            return None
        self._seen.add(key)
        evidence = list(evidence)
        if severity != "info" and self.is_windows and path:
            origin = download_origin(raw_path)
            if origin:
                evidence.append("downloaded from " + origin)
        finding = Finding(severity, category, title, self.tidy(detail), path,
                          [self.tidy(e) for e in evidence if e], client, location)
        self.findings.append(finding)
        return finding

    def guard(self, what, fn, *args, default=None, **kwargs):
        """Run one check. If it crashes (damaged or booby-trapped file), say so and carry on."""
        try:
            return fn(*args, **kwargs)
        except Exception as exc:
            self.note("CHECK FAILED: %s stopped early (%s: %s). Look at it by hand." % (what, type(exc).__name__, str(exc)[:160]))
            return default

    def note(self, text):
        text = self.tidy(text)
        if text not in self.notes:
            self.notes.append(text)

    def recent(self, ts):
        return bool(ts) and (self.now - ts) <= self.recent_hours * 3600

    def sorted_findings(self):
        return sorted(self.findings, key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.category, f.title))
