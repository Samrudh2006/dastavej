#!/usr/bin/env python3
"""Prove the land gate refuses: plant both kinds of fault, require it to catch them, put them back.

A gate that has never refused is a gate nobody has tested. This plants two faults -
a failing test, which the suite must catch, and a broken asset token, which
check_asset_versions must catch - and requires the gate to refuse and to name both.
Then it restores the tree exactly.

    python3 scripts/land_selftest.py          # the two guards that must catch the two faults
    python3 scripts/land_selftest.py --full   # the whole gate, one run with both faults planted

--full is the honest test and it costs a gate run. Both faults stay planted for
the same run, so one refusal has to name both: a gate that stops at the first
fault is not the same as a gate that sees them all.

Exit 0 means both faults were caught and the tree is back as it was.
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INTERPRETER = os.environ.get("DASTAVEJ_PYTHON") or sys.executable
TEST_FAULT = os.path.join(ROOT, "tests", "test_land_selftest_fault.py")
PAGE = os.path.join(ROOT, "index.html")
TOKEN = re.compile(r'(style\.css\?v=)([0-9a-f]{8})')


def write(path: str, text: str) -> None:
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def plant() -> str:
    """Plant both faults, and return the page text to restore."""
    write(TEST_FAULT, "def test_land_selftest_fault():\n"
                      "    assert False, 'planted by scripts/land_selftest.py'\n")
    page = read(PAGE)
    broken, count = TOKEN.subn(lambda m: m.group(1) + "deadbeef", page, count=1)
    if count != 1:
        raise SystemExit("no style.css token to break: the asset fault could not be planted")
    write(PAGE, broken)
    return page


def restore(page: str) -> None:
    if os.path.exists(TEST_FAULT):
        os.remove(TEST_FAULT)
    write(PAGE, page)


def run(command: list) -> tuple:
    env = dict(os.environ)
    env.setdefault("DASTAVEJ_PYTHON", INTERPRETER)
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, env=env)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--full", action="store_true", help="run the whole gate, not just two guards")
    args = ap.parse_args(argv)

    page = read(PAGE)
    try:
        page = plant()
        if args.full:
            code, output = run([INTERPRETER, os.path.join(ROOT, "scripts", "land.py"), "--dry-run",
                                "selftest: both faults planted"])
            if code == 0:
                print("SELFTEST FAILED: the gate accepted both planted faults")
                return 1
            missing = [name for name in ("the test suite", "check_asset_versions")
                       if name not in output]
            if missing:
                print("SELFTEST FAILED: the gate refused but did not name %s" % ", ".join(missing))
                return 1
            refusal = [line for line in output.splitlines() if line.startswith("REFUSED")]
            print("selftest: " + (refusal[0][:120] if refusal else "refused, naming both faults"))
            return 0

        first, out1 = run([INTERPRETER, os.path.join(ROOT, "scripts", "check_no_skips.py")])
        second, out2 = run([INTERPRETER, os.path.join(ROOT, "scripts", "check_asset_versions.py")])
        if first == 0:
            print("SELFTEST FAILED: check_no_skips accepted a failing test")
            return 1
        if second == 0:
            print("SELFTEST FAILED: check_asset_versions accepted a broken token")
            return 1
        print("selftest: check_no_skips refused the failing test, check_asset_versions refused the "
              "broken token")
        return 0
    finally:
        restore(page)


if __name__ == "__main__":
    sys.exit(main())
