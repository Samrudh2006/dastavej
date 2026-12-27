#!/usr/bin/env python3
"""The tamper table's phone hint has to match the table it describes.

The table is five columns wide and a phone is 390, so two of those columns start off-screen and the
panel scrolls under them. The hint under it tells the reader that, and it is only shown under the
breakpoint. Both halves of that are easy to break without noticing: add a column and the hint's
number becomes a lie, move the CSS and it either shows on a desktop where the table fits, or stops
showing on the phone where it is needed. Neither failure throws, so this reads the three files and
compares them.

    python3 scripts/check_mobile_hint.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
CSS = os.path.join(ROOT, "style.css")
JS = os.path.join(ROOT, "app.js")
WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8}


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    page, css, js = read(PAGE), read(CSS), read(JS)
    problems = []

    hint = re.search(r'<p[^>]*id="tamper-hint"[^>]*>(.*?)</p>', page, re.S)
    if not hint:
        problems.append("index.html has no #tamper-hint: the table scrolls on a phone with nothing saying so")
        text = ""
    else:
        text = hint.group(1).strip()

    header = re.search(r'id="tamper-table"[^>]*>\s*</table>', page) or re.search(r'"<tr><th>Scenario</th>.*?</tr>"', js, re.S)
    row = re.search(r'"<tr><th>Scenario</th>.*?</tr>"', js, re.S)
    columns = row.group(0).count("<th") if row else 0
    if not columns:
        problems.append("app.js no longer writes the tamper table's header row: nothing to compare the hint with")
    else:
        word = re.search(r"\b(one|two|three|four|five|six|seven|eight)\b\s+columns", text.lower())
        said = WORDS[word.group(1)] if word else None
        if said is None:
            problems.append("the hint does not say how many columns there are")
        elif said != columns:
            problems.append("the hint says %s columns, the table has %d" % (said, columns))

    # hidden by default, shown under the breakpoint, and the breakpoint is the one the rest of the page uses
    if not re.search(r"#tamper-hint[^{]*\{[^}]*display:\s*none", css):
        problems.append("style.css does not hide #tamper-hint by default: it would show on a desktop where the table fits")
    shown = re.search(r"@media\s*\(max-width:\s*(\d+)px\)\s*\{[^}]*#tamper-hint[^}]*display:\s*block", css, re.S)
    if not shown:
        problems.append("style.css never shows #tamper-hint under the mobile breakpoint: a phone reader is not told the table scrolls")
    elif shown.group(1) != "760":
        problems.append("the hint switches on at %spx, not the page's 760px breakpoint" % shown.group(1))

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("the tamper table has %d columns, the phone hint says %d, and it shows only under 760px"
          % (columns, said))
    return 0


if __name__ == "__main__":
    sys.exit(main())
