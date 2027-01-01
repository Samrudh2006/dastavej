#!/usr/bin/env python3
"""Every generated file has to be what its generator would write, on every landing.

A generator's `--check` form is the only thing that can tell a stale generated file from a fresh
one, and until 1 January 2027 this gate ran none of them: `check_all.py` runs `scripts/check_*.py`
and the renderers are not those. So `results/figures.json`, the README's Measured table, the
page's measured panel, the inline data blocks, the sample report and GUARDS.md's rendered sentence
could each go stale on a landing and nothing would say so - the guards-fail harness runs them, but
against a copy with a fault planted, which proves they can fail, not that the tree is current.

This runs each generator's `--check` against the tree as it stands. A generator that offers a
`--check` and disagrees with the tree is a file that is about to land stale, and it is named with
the line the generator printed.

The list is discovered, not typed: a renderer added tomorrow is checked tomorrow. The one
exemption is a generator whose check cannot run in this interpreter at all, and it has to say why.

    python3 scripts/check_generators_current.py
    python3 scripts/check_generators_current.py --list   # what it found and would run
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = os.path.join(ROOT, "scripts")
# both spellings in this repository: an argparse flag, and a bare `if "--check" in sys.argv`
CHECK_FLAG = re.compile(r"""["']--check["']""")
FLOOR = 5

# A generator whose --check cannot run here, with the reason and where its output is checked
# instead. An exemption that names a script which no longer exists is a problem, so the list
# cannot outlive what it excuses.
EXEMPT = {
    "build_record.py": "its --check runs as check_build_record.py inside this gate; it also needs "
                       "the commit it names to be in the clone, which a copy of the tree does not carry",
    "case_chart.py": "needs matplotlib, which this gate's interpreter does not carry; the chart it "
                     "writes is compared with the corpus by check_page_figures.py",
}


def generators() -> list:
    found = []
    for name in sorted(os.listdir(SCRIPTS)):
        if not name.endswith(".py") or name.startswith("check_"):
            continue
        path = os.path.join(SCRIPTS, name)
        with open(path, encoding="utf-8") as fh:
            if CHECK_FLAG.search(fh.read()):
                found.append(name)
    return found


def run(script: str) -> tuple:
    done = subprocess.run([sys.executable, os.path.join(SCRIPTS, script), "--check"], cwd=ROOT,
                          capture_output=True, text=True, timeout=300)
    output = ((done.stdout or "") + (done.stderr or "")).strip().splitlines()
    return done.returncode, (output[-1] if output else "(printed nothing)")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--list", action="store_true", help="print what it found and stop")
    args = parser.parse_args(argv)

    found = generators()
    if len(found) < FLOOR:
        print("CANNOT DECIDE only %d generator(s) offer --check; this check reads at least %d, so it "
              "is not looking at the scripts it was written for" % (len(found), FLOOR))
        return 3

    problems = []
    for script in sorted(EXEMPT):
        if script not in found:
            problems.append("the exemption names %s, which is not a generator offering --check: an "
                            "exemption has to outlive what it excuses or not be there" % script)
        elif len(EXEMPT[script]) < 20:
            problems.append("the exemption for %s carries no reason" % script)

    checked = exempt = 0
    for script in found:
        if script in EXEMPT:
            exempt += 1
            continue
        if args.list:
            print("%s --check" % script)
            continue
        try:
            code, last = run(script)
        except subprocess.TimeoutExpired:
            problems.append("%s --check did not finish in five minutes" % script)
            continue
        checked += 1
        if code != 0:
            problems.append("%s --check exits %d: %s" % (script, code, last[:200]))

    if args.list:
        return 0

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): a generated file is not what its generator would write, so a stale "
              "file is about to land" % len(problems))
        return 1
    print("%d generator(s) offer --check: %d checked against this tree and current, %d exempt (%s)"
          % (len(found), checked, exempt, "; ".join(sorted(EXEMPT)) or "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
