#!/usr/bin/env python3
"""Builds dist/nix-tool.exe, a single-file Windows program that needs no Python installed.

    pip install pyinstaller
    python tools/build_exe.py

Run it on Windows: PyInstaller builds for the system it runs on.
"""
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    if os.name != "nt":
        sys.exit("Build the exe on Windows (PyInstaller cannot cross-compile). On Linux just run ./nix-tool.")
    try:
        import PyInstaller  # noqa: F401
    except ImportError:
        sys.exit("PyInstaller is missing. Install it with:  python -m pip install pyinstaller")
    icon = os.path.join(ROOT, "assets", "logo.ico")
    if not os.path.isfile(icon):
        subprocess.check_call([sys.executable, os.path.join(ROOT, "tools", "make_icon.py")])
    cmd = [sys.executable, "-m", "PyInstaller", "--onefile", "--console", "--clean", "--noconfirm",
           "--name", "nix-tool", "--icon", icon,
           "--add-data", os.path.join(ROOT, "nixtool", "data") + os.pathsep + os.path.join("nixtool", "data"),
           "--distpath", os.path.join(ROOT, "dist"), "--workpath", os.path.join(ROOT, "build", "work"),
           "--specpath", os.path.join(ROOT, "build"), os.path.join(ROOT, "nix-tool.py")]
    subprocess.check_call(cmd, cwd=ROOT)
    exe = os.path.join(ROOT, "dist", "nix-tool.exe")
    print("\nBuilt %s (%.1f MB)" % (exe, os.path.getsize(exe) / 1048576.0))


if __name__ == "__main__":
    main()
