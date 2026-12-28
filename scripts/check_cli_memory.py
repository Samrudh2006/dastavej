#!/usr/bin/env python3
"""The CLI's memory on a big case stays flat; it does not follow the file.

The page tells a reader that a case of a few hundred megabytes is a job for `dastavej.py
verify`, because the tab keeps the case in memory while it hashes it (202 MB of heap on a
200 MB case) and the CLI hashes a file a megabyte at a time. That is a claim about memory, so
this measures it: build a 200 MB artefact, run init, add, seal and verify over it, and fail if
the peak resident set of those processes is more than --threshold-mb.

The exact figure moves with the machine and the allocator, so the guard checks the shape of
the claim - flat memory on a file twice the allowance - while FACTS.md carries the number the
day it was measured. `--threshold-mb 1` shows what a guard that could fail looks like.

    python3 scripts/check_cli_memory.py
    python3 scripts/check_cli_memory.py --threshold-mb 1     # fails on purpose
"""

from __future__ import annotations

import argparse
import os
import re
import resource
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SIZE_MB = 200
QUOTED = re.compile(r"peak\s+(?:resident\s+set\s+)?of\s+([0-9]+(?:\.[0-9]+)?)\s*MB")


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def run(args):
    return subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + args,
                          capture_output=True, text=True)


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--threshold-mb", type=float, default=100.0,
                    help="peak resident set the CLI may use on a %d MB case" % SIZE_MB)
    ap.add_argument("--size-mb", type=int, default=SIZE_MB)
    ap.add_argument("--tolerance-mb", type=float, default=5.0,
                    help="how far the figure quoted in index.html and FACTS.md may sit from what this measures")
    args = ap.parse_args()

    folder = tempfile.mkdtemp(prefix="dastavej-memory-")
    case = os.path.join(folder, "case")
    try:
        os.makedirs(case)
        big = os.path.join(folder, "big.bin")
        with open(big, "wb") as fh:
            fh.truncate(args.size_mb * 1024 * 1024)      # a sparse file: the bytes are zeros
        for argv in (["init", case], ["add", case, big], ["seal", case], ["verify", case]):
            done = run(argv)
            if done.returncode != 0:
                print("PROBLEM %s exited %d: %s" % (argv[0], done.returncode,
                                                   (done.stderr or done.stdout).strip()[:200]))
                return 1
        peak_mb = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024.0
        verdict = [line for line in done.stdout.splitlines() if line.startswith("verdict:")]
        if not verdict or "intact" not in verdict[0]:
            print("PROBLEM the %d MB case did not verify intact: %s" % (args.size_mb, done.stdout.strip()[:200]))
            return 1
        problems = []
        # the page and FACTS quote a figure; this guard is what keeps it true after the
        # measurement stops being watched, so the quoted number has to stay near the measured one
        for name in ("index.html", "FACTS.md"):
            text = read(os.path.join(ROOT, name))
            quoted = [float(value) for value in QUOTED.findall(text)]
            if not quoted:
                problems.append("%s quotes no peak-memory figure for the guard to hold" % name)
            for value in quoted:
                if abs(value - peak_mb) > args.tolerance_mb:
                    problems.append("%s says %.1f MB, this run measured %.1f MB (tolerance %.0f MB)"
                                    % (name, value, peak_mb, args.tolerance_mb))
        if problems:
            for problem in problems:
                print("PROBLEM " + problem)
            return 1
        if peak_mb > args.threshold_mb:
            print("PROBLEM the CLI peaked at %.1f MB on a %d MB case, over the %.0f MB allowance"
                  % (peak_mb, args.size_mb, args.threshold_mb))
            return 1
        print("the CLI verified a %d MB case intact with a peak of %.1f MB of memory (allowance %.0f MB)"
              % (args.size_mb, peak_mb, args.threshold_mb))
        return 0
    finally:
        shutil.rmtree(folder, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
