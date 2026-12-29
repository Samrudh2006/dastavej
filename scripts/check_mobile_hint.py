#!/usr/bin/env python3
"""The phone facts a table on this page depends on: it stacks with labels, or it scrolls and says so.

The page carries wide tables and a phone is 390. Two shapes work. A table that stacks turns each
row into a labelled block, one line per cell, each line prefixed by the column name the renderer
wrote into that cell's data-label - so a cell with no label prints as an unlabelled fragment. A
table that does not stack has to fit inside its panel or scroll there, and a reader has to be told
which. Both are easy to break without noticing: a renderer that stops writing data-label, a stacking
rule that moves out of the breakpoint, a hint that shows on a desktop where the table fits or stops
showing on the phone where it is needed. None of them throws.

This reads the three files and compares them. What it cannot see is the rendered page: whether the
labels actually land on the cells a browser draws, and whether a table really fits at 390, are
measured by the browser - check_widths.mjs loads a case at six widths and fails on a table wider
than the box it sits in.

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


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def media_block(css: str, width: int) -> str:
    """The body of every `@media (max-width: Npx)` block, concatenated."""
    out = []
    for m in re.finditer(r"@media\s*\(max-width:\s*(\d+)px\)\s*\{", css):
        if int(m.group(1)) != width:
            continue
        depth, i = 1, m.end()
        while i < len(css) and depth:
            if css[i] == "{":
                depth += 1
            elif css[i] == "}":
                depth -= 1
            i += 1
        out.append(css[m.end():i - 1])
    return "\n".join(out)


def main() -> int:
    page, css, js = read(PAGE), read(CSS), read(JS)
    problems = []

    # 1. the tamper table stacks under the breakpoint the other wide tables use
    phone = media_block(css, 640)
    if not re.search(r"#tamper-table\s+td::before\s*\{\s*content:\s*attr\(data-label\)", phone):
        problems.append("style.css does not stack #tamper-table under 640px: on a phone the panel "
                        "scrolls and the Found and Result columns start off-screen")
    if not re.search(r"#tamper-table\s+th\b[^{]*\{[^}]*display:\s*none", phone):
        problems.append("style.css keeps #tamper-table's header row on a phone: the column names "
                        "print above a table that is no longer laid out in columns")
    if 'id="tamper-hint"' in page or re.search(r"#tamper-hint", css):
        problems.append("#tamper-hint is still on the page: it tells a reader to scroll a table "
                        "that now stacks, and a hint for a scroll that no longer happens is a lie")

    # 2. every cell the renderer writes carries the label the stacking rule prints
    row = re.search(r'"<tr><td[^;]*?t\.detected[^;]*?"', js, re.S)
    if not row:
        problems.append("app.js no longer writes the tamper table's rows: nothing to check the labels against")
    else:
        cells = row.group(0).count("<td")
        labels = row.group(0).count("data-label=")
        if labels != cells:
            problems.append("app.js writes %d tamper cells and %d data-labels: %d cell(s) would print "
                            "with no column name on a phone" % (cells, labels, cells - labels))

    # 3. the table that does still scroll keeps a hint that shows only where it is needed
    manifest_hint = re.search(r'<p[^>]*id="demo-manifest-hint"[^>]*>(.*?)</p>', page, re.S)
    if not manifest_hint:
        problems.append("index.html has no #demo-manifest-hint: the manifest table scrolls on a phone "
                        "with nothing saying so")
    elif not re.search(r"#demo-manifest-hint[^{]*\{[^}]*display:\s*none", css):
        problems.append("style.css does not hide #demo-manifest-hint by default: it would show on a "
                        "desktop where the table fits")
    else:
        shown = re.search(r"@media\s*\(max-width:\s*(\d+)px\)\s*\{[^}]*#demo-manifest-hint[^}]*display:\s*block", css, re.S)
        if not shown:
            problems.append("style.css never shows #demo-manifest-hint under the mobile breakpoint: a "
                            "phone reader is not told the table scrolls")
        elif shown.group(1) != "760":
            problems.append("the hint switches on at %spx, not the page's 760px breakpoint" % shown.group(1))

    # 4. long tokens in inline code have to be allowed to break, or a URL pushes a 320px page sideways
    code_rule = re.search(r"[^}]*\.sub code[^{]*\{[^}]*\}", css)
    if not code_rule:
        problems.append("style.css has no rule for .sub code: nothing sets how a URL in the copy behaves")
    elif "overflow-wrap: anywhere" not in code_rule.group(0):
        problems.append(".sub code does not carry overflow-wrap: anywhere, so a long URL overflows a narrow page")

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("the tamper table stacks under 640px with a label on all %d of its cells, the manifest hint "
          "shows only under 760px, and long code wraps" % (row.group(0).count("<td") if row else 0))
    return 0


if __name__ == "__main__":
    sys.exit(main())
