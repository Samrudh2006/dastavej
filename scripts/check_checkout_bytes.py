#!/usr/bin/env python3
"""Keep the byte-exact checkout true: `.gitattributes` pins it, and this holds the pin.

`* -text` is the decision that makes every byte comparison in this repository a
content comparison on every platform. A decision in one file is easy to lose: the
next person who wants CRLF in their checkout edits the attribute, or a file lands
with CRLF in it anyway from a tool that does not read git config, and then the
guards that compare bytes start reading the wrong ones:

    check_worktree_matches_index.py   the working tree against the index blob
    check_staged.py                   the staged blob against what a commit would carry
    scripts/served_build.py           the served page against a commit's blob
    scripts/stamp_assets.py           the asset hashes the page asks for

So this fires both ways: the attribute must say `-text` for everything, and no
tracked text file may carry a CRLF. It reads git when git can answer and walks
the tree otherwise, because the mutation harness hands a guard a copy with no
`.git` and a guard that examines nothing there would pass over nothing.
"""

from __future__ import annotations

import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ATTR = os.path.join(ROOT, ".gitattributes")
SKIP_DIRS = {".git", "__pycache__", "node_modules", ".pytest_cache"}


def tracked() -> list:
    """Tracked paths from git when there is a repository, the tree otherwise."""
    out = subprocess.run(["git", "ls-files", "-z"], cwd=ROOT, capture_output=True)
    if out.returncode == 0 and out.stdout:
        return [p.decode("utf-8", "surrogateescape") for p in out.stdout.split(b"\0") if p]
    found = []
    for base, dirs, files in os.walk(ROOT):
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS]
        for name in files:
            found.append(os.path.relpath(os.path.join(base, name), ROOT))
    return found


def is_text(data: bytes) -> bool:
    if b"\0" in data[:8192]:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def main() -> int:
    problems = []
    try:
        with open(ATTR, encoding="utf-8") as fh:
            rules = [line.split("#")[0].strip() for line in fh]
    except OSError:
        rules = []
    if "* -text" not in rules:
        problems.append(
            ".gitattributes does not carry `* -text`: a checkout may convert line endings, and "
            "check_worktree_matches_index.py, check_staged.py, served_build.py and "
            "stamp_assets.py then compare bytes that are not the file's")

    crlf = []
    counted = 0
    for path in tracked():
        full = os.path.join(ROOT, path)
        if not os.path.isfile(full):
            continue
        with open(full, "rb") as fh:
            data = fh.read()
        if not is_text(data):
            continue
        counted += 1
        if b"\r\n" in data:
            crlf.append(path)
    for path in crlf[:10]:
        problems.append("%s carries CRLF, and the byte comparisons assume the file is the blob" % path)
    if len(crlf) > 10:
        problems.append("%d more file(s) carry CRLF" % (len(crlf) - 10))

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the checkout is not byte-exact" % len(problems))
        return 1
    print("%d tracked text files, none with a CRLF, and .gitattributes pins `* -text`" % counted)
    return 0


if __name__ == "__main__":
    sys.exit(main())
