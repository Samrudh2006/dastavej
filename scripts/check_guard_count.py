#!/usr/bin/env python3
"""The guard floor is a number three files have to agree on, and nothing read it.

`scripts/check_all.json` carries the floor (25). `GUARDS.md` states it for a reader. The actual
number is what `check_all` prints, which is one per `scripts/check_*.py` plus the test suite. Those
three drifted apart silently: the floor was raised to 25 while this doc did not exist, and before
that a guard could be added without the floor moving - which is the direction that matters, because
a floor below the real count is a floor that lets a guard be deleted.

    python3 scripts/check_guard_count.py
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
DOC = os.path.join(ROOT, "GUARDS.md")
STATED = re.compile(r"floor is \*\*(\d+)\*\*")


def actual() -> int:
    """What check_all actually runs: ask it, rather than counting the directory again.

    The first version counted `scripts/check_*.py` and got one too many, because that pattern
    matches `check_all.py` itself, which check_all skips. A second count of the same thing is the
    same defect this guard exists to catch, so it asks the runner.
    """
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import check_all  # noqa: E402  (the runner owns the enumeration)
    return len(check_all.guards()) + 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--config", default=CONFIG, help="the guard config (default: scripts/check_all.json)")
    ap.add_argument("--doc", default=DOC, help="the document that states the floor (default: GUARDS.md)")
    args = ap.parse_args(argv)
    problems = []
    try:
        with open(args.config, encoding="utf-8") as fh:
            floor = int(json.load(fh).get("guard_floor", 0))
    except (OSError, ValueError) as exc:
        return _fail(["cannot read the guard floor from %s: %s" % (args.config, exc)])
    count = actual()
    if floor != count:
        problems.append("check_all.json says the floor is %d, the repository has %d guards plus the "
                        "suite: raise the floor when you add a guard" % (floor, count - 1))
    try:
        with open(args.doc, encoding="utf-8") as fh:
            stated = STATED.search(fh.read())
    except OSError as exc:
        problems.append("cannot read %s: %s" % (args.doc, exc))
        stated = None
    if stated is None:
        problems.append("%s does not state the floor as `floor is **N**`, so a reader has no number "
                        "to check" % os.path.basename(args.doc))
    elif int(stated.group(1)) != floor:
        problems.append("%s says the floor is %s, check_all.json says %d"
                        % (os.path.basename(args.doc), stated.group(1), floor))
    return _fail(problems) if problems else _ok(count, floor)


def _ok(count: int, floor: int) -> int:
    print("%d guards plus the suite, floor %d, and GUARDS.md states the same floor" % (count - 1, floor))
    return 0


def _fail(problems: list) -> int:
    for p in problems:
        print("PROBLEM " + p)
    return 1


if __name__ == "__main__":
    sys.exit(main())
