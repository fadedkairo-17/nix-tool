"""Terminal output: icy colours, with plain-ASCII fallbacks."""
import os
import sys

PALETTE = {"frost": 195, "ice": 153, "glacier": 117, "deep": 74, "dim": 245,
           "detected": 203, "suspicious": 221, "info": 117, "clean": 121}

BANNER = r"""
    \  |  /      _  _ _____  __  _____ ___   ___  _
  `-. \|/ .-'   | \| |_ _\ \/ / |_   _/ _ \ / _ \| |
  ----=*=----   | .` || | >  <    | || (_) | (_) | |__
  .-' /|\ `-.   |_|\_|___/_/\_\   |_| \___/ \___/|____|
    /  |  \      minecraft screenshare scanner
"""


class UI:
    def __init__(self, color=None, stream=None, quiet=False):
        self.out = stream or sys.stdout
        self.quiet = quiet
        try:
            self.out.reconfigure(errors="replace")
        except Exception:
            pass
        tty = hasattr(self.out, "isatty") and self.out.isatty()
        if color is None:
            color = tty and "NO_COLOR" not in os.environ and os.environ.get("TERM") != "dumb"
        if color and os.name == "nt":
            color = _enable_windows_ansi()
        self.color = bool(color)
        encoding = (getattr(self.out, "encoding", "") or "").lower()
        self.unicode = "utf" in encoding
        self.sym = ({"detected": "\u2716", "suspicious": "\u25b2", "info": "\u2022", "clean": "\u2714",
                     "arrow": "\u2192", "flake": "\u2744", "rule": "\u2500"} if self.unicode else
                    {"detected": "X", "suspicious": "!", "info": "-", "clean": "+",
                     "arrow": "->", "flake": "*", "rule": "-"})

    def c(self, text, name, bold=False):
        if not self.color:
            return text
        return "\033[%s38;5;%dm%s\033[0m" % ("1;" if bold else "", PALETTE[name], text)

    def line(self, text=""):
        if not self.quiet:
            print(text, file=self.out)

    def banner(self, version):
        if self.quiet:
            return
        rows = BANNER.strip("\n").split("\n")
        shades = ["frost", "ice", "ice", "glacier", "deep"]
        for row, shade in zip(rows, shades):
            self.line(self.c(row, shade, bold=True))
        self.line(self.c("  v%s  %s  read-only %s nothing is uploaded" % (version, self.sym["flake"], self.sym["flake"]), "dim"))
        self.line()

    def heading(self, text):
        self.line()
        self.line(self.c("%s %s " % (self.sym["flake"], text), "glacier", bold=True)
                  + self.c(self.sym["rule"] * max(4, 60 - len(text)), "deep"))

    def step(self, index, total, text):
        self.line(self.c("  [%d/%d] " % (index, total), "deep") + self.c(text, "ice"))

    def kv(self, key, value):
        self.line("  " + self.c("%-14s" % key, "dim") + str(value))

    def finding(self, f):
        sev = f.severity
        tag = {"detected": "DETECTED", "suspicious": "SUSPICIOUS", "info": "INFO"}[sev]
        self.line("  %s %s  %s" % (self.c(self.sym[sev], sev, True), self.c("%-10s" % tag, sev, True),
                                    self.c(f.title, "frost", True)))
        place = " %s " % self.sym["arrow"]
        where = place.join(x for x in (f.location, f.path) if x)
        if where:
            self.line("      " + self.c("found in: ", "dim") + self.c(where, "ice"))
        if f.detail:
            self.line("      " + self.c(f.detail, "dim"))
        for ev in f.evidence:
            self.line("      " + self.c("  " + ev, "dim"))


def _enable_windows_ansi():
    try:
        import ctypes
        kernel32 = ctypes.windll.kernel32
        handle = kernel32.GetStdHandle(-11)
        mode = ctypes.c_uint32()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        return bool(kernel32.SetConsoleMode(handle, mode.value | 0x0004))
    except Exception:
        return False
