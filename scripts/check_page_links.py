#!/usr/bin/env python3
"""Every link on the page has to lead somewhere a visitor can read.

The nav carried `href="FACTS.md"` and `href="README.md"`. GitHub Pages serves a .md file as
`text/markdown`, so a visitor clicking "facts" got raw markdown in the browser (or a download),
not the rendered page the link promised. Nothing read the page's links, so nothing could go red.

Two rules, both about the live site rather than the repository:

  1. No same-origin link or src may end in .md or .markdown: Pages serves those as plain text.
     Point at the GitHub-rendered view instead, where the file is a page.
  2. Every same-origin link or src has to exist on disk, so a renamed file cannot leave a 404
     behind a link that looks fine in the markup.

    python3 scripts/check_page_links.py
    python3 scripts/check_page_links.py --page /tmp/broken.html   # what the self-test does
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")

# href/src="..." with a single or double quote; anchors, mailto, tel and absolute URLs are skipped
LINK = re.compile(r'(?:href|src)\s*=\s*"([^"]+)"')


def targets(html: str) -> list:
    found = []
    for value in LINK.findall(html):
        if value.startswith(("#", "mailto:", "tel:", "data:", "javascript:")):
            continue
        if re.match(r"^[a-z]+://", value, re.I) or value.startswith("//"):
            continue
        found.append(value)
    return found


# the header's "use now" is the first control a stranger meets. It pointed at #try, an anchor,
# so the click scrolled and the reader still had to find the button that runs: two presses where
# every other page in the set takes one. ?run=1 lands on the page already computing a verdict.
USE_NOW = re.compile(r'<a[^>]+href\s*=\s*"([^"]*)"[^>]*>\s*use now\s*</a>', re.I)


def use_now_problems(html: str) -> list:
    out = []
    found = USE_NOW.findall(html)
    if not found:
        return ["the header has no 'use now' link: this guard would pass on nothing"]
    for value in found:
        if value.startswith("#"):
            out.append(f"the 'use now' link is {value}, an anchor: the click scrolls and the reader "
                       "still has to press a second control. Point it at ?run=1")
        elif "run=1" not in value:
            out.append(f"the 'use now' link is {value}, which does not run anything: point it at ?run=1")
    return out


def problems(html: str, page_dir: str) -> list:
    out = []
    links = targets(html)
    if not links:
        return ["the page has no same-origin links at all: this guard would pass on nothing"]
    for value in links:
        path = value.split("#", 1)[0].split("?", 1)[0]
        if not path:
            continue
        if path.lower().endswith((".md", ".markdown")):
            out.append(f"{value} is markdown: GitHub Pages serves it as text/markdown, so a visitor gets "
                       "raw source. Point at the GitHub-rendered view instead")
            continue
        if not os.path.exists(os.path.join(page_dir, path)):
            out.append(f"{value} is not on disk: the link would 404")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE, help="the page to read (default: index.html)")
    args = ap.parse_args(argv)
    with open(args.page, encoding="utf-8") as fh:
        html = fh.read()
    found = problems(html, os.path.dirname(os.path.abspath(args.page))) + use_now_problems(html)
    for p in found:
        print("PROBLEM " + p)
    print("%d same-origin link(s) read" % len(targets(html)))
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
