#!/usr/bin/env python3
"""Every id on the page is unique, and every id the scripts reach for exists.

`document.getElementById` returns the first match, so a second element with the same id is
invisible to the script and every later read or write lands on the wrong element. That is how the
MISP download button stopped reading "MISP event": a paragraph further down the page carried the
same id, the script wrote the attribute count into the button, and the button became a sentence.
Nothing throws - the click handler still fires - so the only way to catch it is to read the file.

The other half is the same failure from the other side: `el("some-id")` on an id the page does not
have returns null, and a null check that only guards half the branch leaves the element silently
unfilled. This lists the ids the scripts ask for and fails on any the page does not carry.

    python3 scripts/check_duplicate_ids.py
    python3 scripts/check_duplicate_ids.py --page /tmp/broken.html   # what the self-test does
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCRIPTS = ("app.js", "demo.js", "mech.js")


def ids_in_page(page: str) -> list:
    return re.findall(r'\bid="([^"]+)"', page)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=os.path.join(ROOT, "index.html"))
    ap.add_argument("--scripts-dir", default=ROOT)
    args = ap.parse_args(argv)
    page = open(args.page, encoding="utf-8").read()
    ids = ids_in_page(page)
    problems = []

    seen = {}
    for i in ids:
        seen[i] = seen.get(i, 0) + 1
    dupes = sorted((i, n) for i, n in seen.items() if n > 1)
    for i, n in dupes:
        problems.append('id "%s" appears %d times: getElementById returns the first, so a script '
                        "writing to it changes the wrong element" % (i, n))

    wanted = set()
    for name in SCRIPTS:
        path = os.path.join(args.scripts_dir, name)
        if not os.path.exists(path):
            continue
        js = open(path, encoding="utf-8").read()
        wanted |= set(re.findall(r'\bel\("([\w-]+)"\)', js))
        wanted |= set(re.findall(r'getElementById\("([\w-]+)"\)', js))
        wanted |= set(re.findall(r"getElementById\('([\w-]+)'\)", js))
    have = set(ids)
    missing = sorted(wanted - have)
    for i in missing:
        problems.append('a script asks for id "%s" and index.html does not carry it: the element is '
                        "null and whatever the script would have written there is silently lost" % i)

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("%d ids on the page, all unique; %d asked for by %s, all present"
          % (len(ids), len(wanted), ", ".join(SCRIPTS)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
