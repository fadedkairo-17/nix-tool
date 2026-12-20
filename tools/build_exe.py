#!/usr/bin/env python3
"""Builds the Windows programs into dist/ (no Python needed to run them).

    python -m pip install pyinstaller
    python tools/build_exe.py

  dist/nix-tool.exe      the window with the main screen (double-click this one)
  dist/nix-tool-cli.exe  the same scanner for a terminal: nix-tool-cli.exe --help

Run it on Windows: PyInstaller builds for the system it runs on.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def build(name, script, windowed):
    cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--clean", "--noconfirm",
           "--windowed" if windowed else "--console",
           "--name", name, "--icon", os.path.join(ROOT, "assets", "logo.ico"),
           "--add-data", os.path.join(ROOT, "nixtool", "data") + os.pathsep + os.path.join("nixtool", "data"),
           "--distpath", os.path.join(ROOT, "dist"), "--workpath", os.path.join(ROOT, "build", "work"),
           "--specpath", os.path.join(ROOT, "build"), os.path.join(ROOT, script)]
    subprocess.check_call(cmd, cwd=ROOT)
    exe = os.path.join(ROOT, "dist", name + ".exe")
    return "%s (%.1f MB)" % (exe, os.path.getsize(exe) / 1048576.0)


def main():
    if os.name != "nt":
        sys.exit("Build the exe on Windows (PyInstaller cannot cross-compile). On Linux just run ./nix-tool.")
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        sys.exit("PyInstaller is missing. Install it with:  python -m pip install pyinstaller")
    subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "make_icon.py")])
    built = [build("nix-tool", "nix-tool-gui.py", windowed=True),
             build("nix-tool-cli", "nix-tool.py", windowed=False)]
    print("\nBuilt:\n  " + "\n  ".join(built))


if __name__ == "__main__":
    main()
