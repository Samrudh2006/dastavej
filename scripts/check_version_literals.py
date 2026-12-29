#!/usr/bin/env python3
"""No test may hardcode the tool's version, because a literal goes stale in silence.

`tests/test_cli.py` asserted that `dastavej --version` prints "dastavej 1.1.0". The tool moved to
1.2.0 and the assertion stayed, and nothing caught it: that test only runs when the console script
is installed, so it skips in a plain checkout and runs in CI. CI went red on a true fact - the
chain was fine, the test was stale - and the local suite was green the whole time.

The rule this guard enforces: a version number belongs to `dastavej.VERSION`, and a test that
needs it reads it from there. Anywhere a test spells out the tool's version, this fails unless the
literal is the version the tool actually carries, so a bump cannot leave one behind.

    python3 scripts/check_version_literals.py
    python3 scripts/check_version_literals.py --version 1.1.0   # what the self-test does
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
LITERAL = re.compile(r"dastavej\s+(\d+\.\d+\.\d+)")


def version() -> str:
    namespace = {}
    with open(os.path.join(ROOT, "dastavej.py"), encoding="utf-8") as fh:
        for line in fh:
            m = re.match(r'VERSION\s*=\s*"([^"]+)"', line)
            if m:
                return m.group(1)
    raise SystemExit("dastavej.py has no VERSION line: this guard has nothing to compare against")


def literals(actual: str) -> list:
    out = []
    for path in sorted(glob.glob(os.path.join(ROOT, "tests", "test_*.py"))):
        with open(path, encoding="utf-8") as fh:
            for n, line in enumerate(fh, 1):
                for found in LITERAL.findall(line):
                    if found != actual:
                        out.append("%s:%d says the tool is %s, dastavej.py carries %s: read "
                                   "dastavej.VERSION instead of spelling it out"
                                   % (os.path.relpath(path, ROOT), n, found, actual))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--version", default=None, help="pretend the tool carries this version")
    args = ap.parse_args(argv)
    actual = args.version or version()
    found = literals(actual)
    for p in found:
        print("PROBLEM " + p)
    print("%d version literal(s) in tests/, tool carries %s" % (
        len(LITERAL.findall("".join(open(p, encoding="utf-8").read()
                               for p in glob.glob(os.path.join(ROOT, "tests", "test_*.py"))))), actual))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
