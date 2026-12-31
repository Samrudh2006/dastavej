#!/usr/bin/env python3
"""A count that moves must be explained against the previous count, not against a remembered one.

A lane wrote a new test file over a path that already existed, and thirteen tests of the fetch
boundary went with it. Nothing failed: the suite ran, the count guard ran, and both agreed with the
tree, because the tree was self-consistent. What noticed was arithmetic in a report, twenty minutes
later, by a person.

The lesson is not "count more carefully". It is that the number to compare against is the one the
last commit held, and a difference needs a name. This guard reads both - the count in the working
tree and the count at HEAD - and refuses a difference that results/test-counts.json does not explain:

    {"count": 114, "reason": "five tests for the content comparison"}

Every entry is a count that has been true, in order. A change means appending the new count with the
reason it moved; a drop means saying what was removed. A count compared to a number in somebody's
head is not a check, and an unexplained movement is a red.

    python3 scripts/check_test_count_delta.py
    python3 scripts/check_test_count_delta.py --tests tests --ledger results/test-counts.json
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FUNC = re.compile(r"^\s*def (test_\w+)\s*\(", re.M)


def count_in_tree(tests: str) -> int:
    names = set()
    for path in sorted(glob.glob(os.path.join(ROOT, tests, "test_*.py"))):
        with open(path, encoding="utf-8") as fh:
            for match in FUNC.finditer(fh.read()):
                names.add((os.path.basename(path), match.group(1)))
    return len(names)


def count_at_head(tests: str) -> int | None:
    listed = subprocess.run(["git", "-C", ROOT, "ls-tree", "-r", "--name-only", "HEAD", tests + "/"],
                            capture_output=True, text=True)
    if listed.returncode != 0 or not listed.stdout.strip():
        return None
    names = set()
    for path in listed.stdout.split():
        if not os.path.basename(path).startswith("test_") or not path.endswith(".py"):
            continue
        shown = subprocess.run(["git", "-C", ROOT, "show", "HEAD:%s" % path],
                               capture_output=True, text=True)
        if shown.returncode != 0:
            continue
        for match in FUNC.finditer(shown.stdout):
            names.add((os.path.basename(path), match.group(1)))
    return len(names)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--tests", default="tests")
    ap.add_argument("--ledger", default=os.path.join("results", "test-counts.json"))
    args = ap.parse_args(argv)

    now = count_in_tree(args.tests)
    head = count_at_head(args.tests)
    try:
        with open(os.path.join(ROOT, args.ledger), encoding="utf-8") as fh:
            entries = json.load(fh)
    except OSError as exc:
        print("CANNOT DECIDE no ledger at %s: %s" % (args.ledger, exc))
        return 3
    except json.JSONDecodeError as exc:
        print("PROBLEM %s is not JSON: %s" % (args.ledger, exc))
        return 1
    if not entries:
        print("PROBLEM %s holds no counts, so no count can be explained" % args.ledger)
        return 1

    last = entries[-1]
    problems = []
    if int(last.get("count", -1)) != now:
        problems.append("the tree holds %d test(s) and the last entry in %s says %s"
                        % (now, args.ledger, last.get("count")))
    if head is not None and head != now:
        reason = str(last.get("reason", "")).strip()
        if not reason:
            problems.append("the count moved %d -> %d and the entry that explains it has no reason"
                            % (head, now))
        if len(entries) >= 2 and int(entries[-2].get("count", -1)) != head:
            problems.append("the count at HEAD is %d and the entry before the last one says %s, so "
                            "the chain does not say what the previous count was"
                            % (head, entries[-2].get("count")))
        for entry in entries:
            if not str(entry.get("reason", "")).strip():
                problems.append("an entry for %s has no reason" % entry.get("count"))

    if problems:
        for problem in problems:
            print("PROBLEM " + problem)
        print("%d problem(s): a test count moved without being explained" % len(problems))
        return 1
    if head is None:
        print("%d tests in the tree; no commit to compare against" % now)
    elif head == now:
        print("%d tests now, %d at HEAD, no change" % (now, head))
    else:
        print("%d tests now, %d at HEAD, explained: %s" % (now, head, last.get("reason")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
