#!/usr/bin/env python3
"""Every limit the README states must name the thing that makes it true.

The Limits section was eighteen sentences with evidence scattered through them and nothing holding
them together. Each now names its holder - a test function in `tests/`, a guard under `scripts/`, or
a page script that drives the served page - and this fails if a named holder stops existing, which is
how a limit quietly becomes an assertion again.

Adapted from chainfish `7ecdc50`, whose checker knew only `test_` names and `.py` paths. That shape
is chainfish's evidence; this repository's is mostly harness checks and page scripts, and a checker
that could not name them would have forced half these limits to be marked untested when they are not.

    python3 scripts/check_limits_backed.py
    python3 scripts/check_limits_backed.py --self-test
"""
from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
TESTS = os.path.join(ROOT, "tests")
HEADING = "### Limits"
NEXT = "### Guards"
UNTESTED = re.compile(r"`untested - (.+?)`", re.S)
# A limit with no holder yet is stated, not hidden, and counted. The number only goes down, by a
# commit that lowers it, so the direction is recorded rather than remembered.
MAX_UNTESTED = 1  # adoption 2026-12-30: 2, then the seal-twice test landed; Windows/Termux left


def suite() -> str:
    out = []
    for name in sorted(os.listdir(TESTS)):
        if name.endswith(".py"):
            with open(os.path.join(TESTS, name), encoding="utf-8") as fh:
                out.append(fh.read())
    return "".join(out)


def section(readme: str) -> str:
    start = readme.find(HEADING)
    end = readme.find(NEXT, start)
    return readme[start:end] if start >= 0 else ""


def problems(readme: str, tests: str) -> list:
    out = []
    body = section(readme)
    if not body:
        return ["the README has no %s section" % HEADING.strip("# ")]
    table = re.search(r"\*\*How each of these is checked\.\*\*(.*?)(?=\n### |\Z)", body, re.S)
    if not table:
        return ["the Limits section does not map each limit to its evidence"]
    rows = re.findall(r"^\| ([^|]+) \| ([^|]+) \|$", table.group(1), re.M)
    rows = [r for r in rows if r[0].strip().lower() != "limit"]
    limits = [l for l in re.findall(r"^- (.+)$", body, re.M)]
    if len(rows) < len(limits):
        out.append("%d limits but %d rows in the evidence table" % (len(limits), len(rows)))
    untested = 0
    for limit, evidence in rows:
        if UNTESTED.search(evidence):
            untested += 1
        for name in re.findall(r"`([^`]+)`", evidence):
            if name.startswith("test_"):
                if ("def %s(" % name) not in tests:
                    out.append("the table names %s, which is not in the test suite" % name)
            elif name.startswith("scripts/") or name.endswith((".py", ".mjs")):
                if not os.path.exists(os.path.join(ROOT, name)):
                    out.append("the table names %s, which is not on disk" % name)
    if untested > MAX_UNTESTED:
        out.append("%d limits have no holder, and the ratchet allows %d" % (untested, MAX_UNTESTED))
    out.append("limits: %d claims, %d held, %d untested (max %d)"
               % (len(rows), len(rows) - untested, untested, MAX_UNTESTED))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--self-test", action="store_true",
                    help="prove the checker rejects a missing test and a missing script")
    args = ap.parse_args(argv)
    with open(README, encoding="utf-8") as fh:
        readme = fh.read()
    tests = suite()
    found = problems(readme, tests)
    bad = [line for line in found if not line.startswith("limits: ")]
    for line in found:
        print(line, file=sys.stderr if line in bad else sys.stdout)
    if bad:
        return 1
    if not args.self_test:
        return 0
    # mutate inside the Limits section, not the first matching name in the README: the README
    # names scripts all over it, and a mutation that lands outside the table is accepted for the
    # right reason and proves nothing about this checker
    body = section(readme)
    mutations = [
        ("a test name that does not exist",
         re.sub(r"`(test_[a-z0-9_]+)`", "`test_a_test_that_does_not_exist`", body)),
        ("a script path that does not exist",
         re.sub(r"`(scripts/[a-z0-9_]+\.(?:py|mjs))`", "`scripts/a_script_that_does_not_exist.py`",
                body)),
    ]
    for label, text in mutations:
        if text == body:
            print("self-test: the mutation changed nothing (%s), so it proves nothing" % label,
                  file=sys.stderr)
            return 1
        mutated = readme.replace(body, text)
        rejected = [l for l in problems(mutated, tests) if not l.startswith("limits: ")]
        if not rejected:
            print("self-test: %s was accepted, so the branch is not written" % label,
                  file=sys.stderr)
            return 1
        print("self-test: rejected %s - %s" % (label, rejected[0]))
    print("self-test: the mapping passes, and a missing test or script fails")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
