#!/usr/bin/env python3
"""A button that loads a shipped case has to point at a file that is there.

The page now offers two one-click buttons: they fetch a zip from the page's own
docs/downloads folder and open it in the tab. A renamed or deleted download turns that
click into a fetch error in front of a stranger, and nothing in the Python guards would
notice, because the path lives inside demo.js. This reads every docs/downloads/*.zip path
demo.js names, requires each to exist and be a non-empty zip, and requires the page to
carry the buttons that use them.

    python3 scripts/check_sample_buttons.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read(rel: str) -> str:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    js = read("demo.js")
    page = read("index.html")
    problems = []

    paths = sorted(set(re.findall(r"docs/downloads/[A-Za-z0-9._-]+\.zip", js)))
    if not paths:
        problems.append("demo.js names no download to load, so the buttons this checks are gone")
    for rel in paths:
        full = os.path.join(ROOT, rel)
        if not os.path.exists(full):
            problems.append("demo.js names %s and there is no such file" % rel)
            continue
        with open(full, "rb") as fh:
            head = fh.read(4)
            size = os.path.getsize(full)
        if head[:2] != b"PK":
            problems.append("%s is not a zip (starts with %r)" % (rel, head))
        if size < 200:
            problems.append("%s is %d bytes, too small to hold a case" % (rel, size))

    for button in ("case-sample-web", "case-sample-phish"):
        if ('id="%s"' % button) not in page:
            problems.append("the page has no #%s button, so one of the shipped cases has no click" % button)
        if button not in js:
            problems.append("demo.js does not wire #%s" % button)

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("%d shipped case(s) named by demo.js exist and open, and both buttons are wired: %s"
          % (len(paths), ", ".join(paths)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
