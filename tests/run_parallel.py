#!/usr/bin/env python3
"""Runs every test class in its own process at once: python tests/run_parallel.py"""
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
with open(os.path.join(HERE, "test_scan.py"), encoding="utf-8") as fh:
    classes = [c for c in re.findall(r"^class (\w+)\(FakeHome\)", fh.read(), re.M)]
jobs = [(c, subprocess.Popen([sys.executable, "-m", "unittest", "test_scan." + c], cwd=HERE, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT, text=True)) for c in classes]
total = failed = 0
for name, job in jobs:
    text = job.communicate()[0]
    ran = re.search(r"Ran (\d+) test", text)
    total += int(ran.group(1)) if ran else 0
    if job.returncode:
        failed += 1
        print("=" * 20, name, "FAILED\n", text)
print("%d tests in %d classes, %s" % (total, len(classes), "%d classes FAILED" % failed if failed else "all OK"))
sys.exit(bool(failed))
