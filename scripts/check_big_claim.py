#!/usr/bin/env python3
"""The 200 MB section must not quote a hash or a timing as if either were fixed.

`check_big_case.mjs` builds a fresh case each run, and that case carries its own
timestamp, so its report_sha256 is different every time. Writing one of those hashes
into FACTS.md or the README makes the documentation wrong the moment it is saved: a
reader runs the command, gets a different hash, and concludes the claim failed. The
same goes for the timings, which move with the machine.

The claim that holds is the equality, so that is what the copy has to say. This reads
the section and the README bullet and fails if either has a fixed hash in it.

    python3 scripts/check_big_claim.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HASH = re.compile(r"\b[0-9a-f]{16,}\b")


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    facts = read(os.path.join(ROOT, "FACTS.md"))
    readme = read(os.path.join(ROOT, "README.md"))
    problems = []

    start = facts.find("### A 200 MB case")
    if start < 0:
        problems.append("FACTS.md no longer has the 200 MB section: nothing to hold to this")
        section = ""
    else:
        rest = facts[start + 4:]
        end = rest.find("\n### ")
        section = rest[:end] if end >= 0 else rest
        for token in HASH.findall(section):
            problems.append("FACTS.md's 200 MB section quotes a fixed hash (%s...), and the hash changes every run"
                            % token[:16])
        if "same hash" not in section:
            problems.append("FACTS.md's 200 MB section does not say the hash is the same on both sides")

    bullet = [line for line in readme.splitlines() if "200 MB" in line and line.startswith("- ")]
    if not bullet:
        problems.append("README.md has no 200 MB bullet: nothing to hold to this")
    for line in bullet:
        for token in HASH.findall(line):
            problems.append("README.md's 200 MB bullet quotes a fixed hash (%s...), and the hash changes every run"
                            % token[:16])

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("the 200 MB claim is stated as the equality, with no fixed hash in FACTS.md or README.md")
    return 0


if __name__ == "__main__":
    sys.exit(main())
