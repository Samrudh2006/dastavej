#!/usr/bin/env python3
"""Every drawing of numbers on the page has a readable version for a phone.

Both charts are drawings of text: an SVG with a viewBox of 640 or 720 units,
painted about 310px wide at a 390 viewport, which turns a 13px label into
6.9px. The picture loads, nothing overflows and the numbers are right, so no
size, overflow or contrast check can see it; the rating did, at 6.9px.

The fix is a table of the same numbers shown below 700px while the drawing is
hidden. This guard holds the two halves together: the rows must exist, must
carry every row the picture was drawn from, and the stylesheet must still hide
the drawing at that width. Without it the fallback drifts the moment the
corpus changes and the page goes back to 6.9px silently.

    python3 scripts/check_chart_fallback.py
    python3 scripts/check_chart_fallback.py --page /tmp/broken.html   # what the self-test does
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
STYLE = os.path.join(ROOT, "style.css")
CHART = os.path.join(ROOT, "docs", "img", "dastavej-case-chart.json")
MEMORY = {"202 MB of heap", "18.6 MB peak resident set"}


def rows_of(html: str) -> list:
    """Every table row the fallbacks print, as (name, value) pairs."""
    out = []
    for block in re.findall(r'<div class="chart-fallback">(.*?)</div>', html, re.S):
        for cell_a, cell_b in re.findall(r"<td[^>]*>(.*?)</td>\s*<td[^>]*>(.*?)</td>", block, re.S):
            out.append((re.sub(r"<[^>]+>", "", cell_a).strip(), re.sub(r"<[^>]+>", "", cell_b).strip()))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE)
    ap.add_argument("--style", default=STYLE)
    args = ap.parse_args(argv)
    html = open(args.page, encoding="utf-8").read()
    style = open(args.style, encoding="utf-8").read()
    with open(CHART, encoding="utf-8") as fh:
        chart = json.load(fh)

    problems = []
    printed = rows_of(html)
    if len(printed) < 2:
        problems.append("no chart fallback rows in the page: a phone gets the drawing and nothing else")

    wanted = {r["name"]: "{:,}".format(r["bytes"]) for r in chart["rows"]}
    printed_chart = dict(printed)
    for name, value in wanted.items():
        if name not in printed_chart:
            problems.append("the fallback is missing %s, which the drawing shows" % name)
        elif printed_chart[name] != value:
            problems.append("the fallback says %s is %s bytes, the drawing was made from %s"
                            % (name, printed_chart[name], value))
    for name in printed_chart:
        if name not in wanted and name not in ("the tab", "dastavej.py verify"):
            problems.append("the fallback prints %r, which is not in the drawing's data" % name)

    missing_memory = MEMORY - set(printed_chart.values())
    if missing_memory:
        problems.append("the memory fallback is missing %s" % ", ".join(sorted(missing_memory)))

    if not re.search(r"@media \(max-width: 700px\)", style):
        problems.append("style.css has no 700px breakpoint, so nothing swaps the drawing for the rows")
    elif not re.search(r"@media \(max-width: 700px\)[^}]*\{[^@]*figure\.chart picture[^{]*\{\s*display:\s*none", style, re.S):
        problems.append("the 700px breakpoint does not hide figure.chart picture, so a phone still gets 6.9px labels")

    if problems:
        for p in problems:
            print("PROBLEM %s" % p, file=sys.stderr)
        return 1
    print("ok   %d fallback rows, every one matching the data the drawings were made from"
          % len(printed))
    return 0


if __name__ == "__main__":
    sys.exit(main())
