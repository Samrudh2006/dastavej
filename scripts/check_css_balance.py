#!/usr/bin/env python3
"""Every stylesheet closes the blocks it opens, and nothing else.

A stray `}` is invisible in review and in the browser: the parser skips ahead to
the next rule it can parse, so the one rule after the stray brace silently never
applies. That is exactly how the chain table's "hide the empty note" rule
disappeared - the rule was in style.css, Chrome never parsed it, and every other
guard passed because the page still looked right.

    python3 scripts/check_css_balance.py
    python3 scripts/check_css_balance.py --style /tmp/broken.css   # what the self-test does
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def scan(text: str):
    """Yield (line, char) for every brace outside a comment or a quoted string."""
    i, line = 0, 1
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "\n":
            line += 1
            i += 1
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            if end < 0:
                return  # unterminated comment: nothing after it parses either
            line += text.count("\n", i, end)
            i = end + 2
        elif ch in "\"'":
            quote = ch
            i += 1
            while i < n and text[i] != quote:
                if text[i] == "\\":
                    i += 1
                if i < n and text[i] == "\n":
                    line += 1
                i += 1
            i += 1
        elif ch in "{}":
            yield line, ch
            i += 1
        else:
            i += 1


def check(path: str) -> list:
    text = open(path, encoding="utf-8").read()
    problems = []
    depth = 0
    for line, ch in scan(text):
        if ch == "{":
            depth += 1
        else:
            depth -= 1
            if depth < 0:
                problems.append("%s line %d closes a block that was never opened: the rule after it "
                                "is skipped by every browser" % (os.path.relpath(path, ROOT), line))
                return problems
    if depth > 0:
        problems.append("%s ends with %d block(s) still open" % (os.path.relpath(path, ROOT), depth))
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--style", action="append", default=None,
                    help="stylesheet to check; default: style.css and docs/**/*.css")
    args = ap.parse_args(argv)
    paths = args.style or [os.path.join(ROOT, "style.css")]
    if not args.style:
        for base, _dirs, files in os.walk(os.path.join(ROOT, "docs")):
            paths += [os.path.join(base, f) for f in files if f.endswith(".css")]
    problems = []
    for p in paths:
        if not os.path.exists(p):
            problems.append("%s is missing" % p)
            continue
        problems += check(p)
    if problems:
        for p in problems:
            print("PROBLEM %s" % p, file=sys.stderr)
        return 1
    total = sum(open(p, encoding="utf-8").read().count("{") for p in paths)
    print("ok   %d stylesheet(s) balanced, %d blocks opened and closed" % (len(paths), total))
    return 0


if __name__ == "__main__":
    sys.exit(main())
