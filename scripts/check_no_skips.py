#!/usr/bin/env python3
"""A skipped test is a test that did not run, and a suite that reports it as success lies.

CI went red on a stale version assertion that only runs when the console script is installed. A
developer's checkout has no console script, so `tests/test_cli.py` skipped its three tests and the
suite printed "OK (skipped=3)": green locally, red in CI, and the difference was a skip that
nobody counted. check_all ran the suite and read its exit code, and an exit code cannot tell
"passed" from "did not run".

So this guard reads the skip count and refuses to let it pass. It is not enough for the skipped
tests to be harmless - a test that never runs cannot fail, so its subject is unguarded, and the
one time it did run it found a real stale assertion.

    python3 scripts/check_no_skips.py
    DASTAVEJ_CLI=/path/to/dastavej python3 scripts/check_no_skips.py   # what CI has by default

It runs the suite the same way check_all does (unittest), because that is the runner whose skips
were invisible.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIPS = re.compile(r"skipped=(\d+)")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tests", default=os.path.join(ROOT, "tests"),
                    help="the test directory (default: tests/)")
    args = ap.parse_args(argv)
    proc = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", args.tests, "-q"],
                          cwd=ROOT, capture_output=True, text=True)
    output = proc.stdout + proc.stderr
    m = SKIPS.search(output)
    skipped = int(m.group(1)) if m else 0
    if proc.returncode != 0:
        print("PROBLEM the suite failed, so this guard has nothing to say about skips")
        print(output.strip().splitlines()[-1] if output.strip() else "(no output)")
        return 1
    if skipped:
        print("PROBLEM %d test(s) skipped: a skipped test cannot fail, so what it covers is "
              "unguarded. Install the package (`pip install .`) or point DASTAVEJ_CLI at the "
              "installed script, then run again" % skipped)
        for line in output.splitlines():
            if "skipped" in line or "skipped '" in line:
                print("  " + line.strip())
        return 1
    print("the suite ran %s with no skips" % (
        (re.search(r"Ran (\d+) tests?", output).group(1) + " tests")
        if re.search(r"Ran (\d+) tests?", output) else "every test"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
