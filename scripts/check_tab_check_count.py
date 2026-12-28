#!/usr/bin/env python3
"""The number of checks the page says it runs has to be the number it runs.

The page said nine of ten and the README said all ten. The tab implements the signature check
too - it verifies an HMAC seal against the passphrase the reader types - and only an Ed25519 seal
comes back unverified, because that needs the public key rather than a passphrase. So the page was
understating the tab and disagreeing with the README on the same day.

This counts the checks in the two implementations, requires them to be the same set, and requires
the page and the README to say that number.

    python3 scripts/check_tab_check_count.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORDS = {1: "one", 2: "two", 3: "three", 4: "four", 5: "five", 6: "six", 7: "seven", 8: "eight",
         9: "nine", 10: "ten", 11: "eleven", 12: "twelve"}


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    sys.path.insert(0, ROOT)
    import dastavej

    cli = set(dastavej.FINDINGS)
    demo = set(re.findall(r'"(DSV-\d{3})":\s*"', read(os.path.join(ROOT, "demo.js"))))
    problems = []
    if demo != cli:
        problems.append("demo.js implements %s, the CLI implements %s" % (sorted(demo), sorted(cli)))
    count = len(cli)
    word = WORDS.get(count)
    if not word:
        problems.append("the tool has %d checks, which this guard has no word for" % count)
        word = str(count)

    page = read(os.path.join(ROOT, "index.html"))
    if not re.search(r"All %s of the tool's checks run in this tab" % word, page, re.I):
        problems.append("the page does not say that all %s of the tool's checks run in the tab" % word)

    readme = read(os.path.join(ROOT, "README.md"))
    if not re.search(r"all %s checks over a case you hand it" % word, readme, re.I):
        problems.append("the README does not say the tab runs all %s checks over a case you hand it" % word)

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("both sides implement %d checks (%s), and the page and the README both say %s"
          % (count, ", ".join(sorted(cli)), word))
    return 0


if __name__ == "__main__":
    sys.exit(main())
