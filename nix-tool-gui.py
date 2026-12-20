#!/usr/bin/env python3
"""Opens the Nix Tool main screen (the window). This is what nix-tool.exe starts."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def main():
    try:
        from nixtool import gui
        args = sys.argv[1:]   # optional: --scan game | --scan pc starts that scan straight away
        auto = args[args.index("--scan") + 1] if "--scan" in args[:-1] else None
        return gui.main(auto=auto)
    except Exception as exc:  # a windowed exe has no console, so show the problem in a dialog
        try:
            import tkinter.messagebox as box
            box.showerror("Nix Tool", "Nix Tool could not start:\n\n%s: %s" % (type(exc).__name__, exc))
        except Exception:
            pass
        return 1


if __name__ == "__main__":
    sys.exit(main())
