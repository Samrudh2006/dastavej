#!/usr/bin/env python3
"""Every table that stacks on a phone labels every cell it stacks.

Below 640px the page turns a wide table into a list, one line per cell, each line
prefixed by the column name from the cell's data-label. A cell without one prints
its value with no heading - an unlabelled fragment, which is why the workbench's
tables were left scrolling in their box instead of stacked. This guard holds the
two halves together: if style.css stacks a table, every cell in it carries a
label.

    python3 scripts/check_stacked_tables.py
    python3 scripts/check_stacked_tables.py --page /tmp/broken.html   # what the self-test does
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def tables(html: str):
    for m in re.finditer(r"<table\b([^>]*)>(.*?)</table>", html, re.S):
        attrs, body = m.group(1), m.group(2)
        tid = re.search(r'id="([^"]+)"', attrs)
        if tid:
            yield tid.group(1), body


def stacked_ids(style: str) -> set:
    """Table ids whose cells the stylesheet prefixes with their data-label."""
    return set(re.findall(r"#([\w-]+)\s+td::before\s*\{\s*content:\s*attr\(data-label\)", style))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=os.path.join(ROOT, "index.html"))
    ap.add_argument("--style", default=os.path.join(ROOT, "style.css"))
    args = ap.parse_args(argv)
    html = open(args.page, encoding="utf-8").read()
    style = open(args.style, encoding="utf-8").read()
    stacked = stacked_ids(style)
    problems = []
    checked = 0
    for tid, body in tables(html):
        if tid not in stacked:
            continue
        cells = re.findall(r"<td\b([^>]*)>", body)
        checked += 1
        missing = [i + 1 for i, a in enumerate(cells) if "data-label" not in a]
        if missing:
            problems.append("#%s stacks on a phone but %d of its %d cells carry no data-label "
                            "(cells %s): they print as unlabelled values"
                            % (tid, len(missing), len(cells), ", ".join(map(str, missing[:6]))))
    if not checked:
        problems.append("no table in the page is stacked by the stylesheet: either the rules are "
                        "gone or the ids changed, and a phone gets a clipped table again")
    if problems:
        for p in problems:
            print("PROBLEM %s" % p, file=sys.stderr)
        return 1
    print("ok   %d stacked table(s), every cell labelled" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
