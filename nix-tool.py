#!/usr/bin/env python3
"""Run Nix Tool straight from a git checkout: python3 nix-tool.py"""
import os
import sys

if sys.version_info < (3, 8):
    sys.exit("Nix Tool needs Python 3.8 or newer (found %s)." % sys.version.split()[0])

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from nixtool.cli import main  # noqa: E402

if __name__ == "__main__":
    sys.exit(main())
