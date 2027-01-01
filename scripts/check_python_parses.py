#!/usr/bin/env python3
"""Every Python file in this repository has to parse, and a copied file is the case that bites.

On 1 January 2027 scripts/quiet_git.py arrived from soc-suite over the network with its nested
indentation flattened to one space. Nothing noticed until a guard imported it, and then the
failure surfaced as "the guard fails on a clean copy" - a message about the harness, not about
the file. A file that does not parse is not a subtle fault: it is a file no Python in the
repository can run, and the only reason it reached a gate is that the gate imports files
lazily, in the order the guards happen to run.

So: every tracked Python file is parsed, and a file that does not parse is reported with its
path and the line the parser stopped on. The count is printed either way, and a walk that finds
fewer files than this repository has is a cannot-decide rather than a pass.

    python3 scripts/check_python_parses.py
"""

from __future__ import annotations

import ast
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SKIP = {".git", "__pycache__", "work", "build", "node_modules", ".mypy_cache", ".pytest_cache"}
FLOOR = 20


def python_files(root: str) -> list:
    found = []
    for here, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP)
        for name in sorted(names):
            if name.endswith(".py"):
                found.append(os.path.relpath(os.path.join(here, name), root))
    return found


def main() -> int:
    files = python_files(ROOT)
    if len(files) < FLOOR:
        print("CANNOT DECIDE only %d Python file(s) were found; this check reads at least %d, so it is "
              "not looking at the repository it was written for" % (len(files), FLOOR))
        return 3
    problems = []
    for path in files:
        full = os.path.join(ROOT, path)
        try:
            with open(full, encoding="utf-8") as fh:
                source = fh.read()
        except OSError as exc:
            problems.append("%s could not be read: %s" % (path, exc))
            continue
        try:
            ast.parse(source, filename=path)
        except SyntaxError as exc:
            problems.append("%s does not parse: line %s: %s" % (path, exc.lineno, exc.msg))
    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): a Python file in this repository cannot be imported by any Python it "
              "carries" % len(problems))
        return 1
    print("%d Python file(s) parse" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
