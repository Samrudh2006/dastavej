#!/usr/bin/env python3
"""The number of checks the page says it runs, and the words it uses for them.

The page said nine of ten and the README said all ten. The tab implements the signature check
too - it verifies an HMAC seal against the passphrase the reader types - and only an Ed25519 seal
comes back unverified, because that needs the public key rather than a passphrase. So the page was
understating the tab and disagreeing with the README on the same day.

This counts the checks in the two implementations, requires them to be the same set, and requires
the page and the README to say that number.

It also compares the words: the page's title for each check has to be the tool's title, and its
severity the tool's severity. The page's whole claim is that its report is the tool's report, and
report_sha256 is taken over those words - the page said "File in the case that the manifest does
not record" where the tool says "File in the case folder that ...", which is one word and a
different hash for exactly the case a reader is most likely to hand it: their own folder with a
file the manifest does not list. No fixture had an unrecorded file, so nothing compared them.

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


def titles_block(source: str, name: str) -> str:
    """The body of demo.js's TITLES or SEVERITY map, so the words can be compared."""
    match = re.search(r"var %s = \{(.*?)\n  \};" % name, source, re.S)
    if not match:
        raise SystemExit("PROBLEM demo.js has no %s map: the words cannot be compared" % name)
    return match.group(1)


def main() -> int:
    sys.path.insert(0, ROOT)
    import dastavej

    cli = set(dastavej.FINDINGS)
    demo = set(re.findall(r'"(DSV-\d{3})":\s*"', read(os.path.join(ROOT, "demo.js"))))
    problems = []
    if demo != cli:
        problems.append("demo.js implements %s, the CLI implements %s" % (sorted(demo), sorted(cli)))
    page_titles = dict(re.findall(r'"(DSV-\d{3})":\s*"([^"]*)"', titles_block(read(os.path.join(ROOT, "demo.js")), "TITLES")))
    cli_titles = {key: value["title"] for key, value in dastavej.FINDINGS.items()}
    for key in sorted(cli_titles):
        if page_titles.get(key) != cli_titles[key]:
            problems.append("demo.js titles %s as %r, the CLI says %r" % (key, page_titles.get(key), cli_titles[key]))
    page_severity = dict(re.findall(r'"(DSV-\d{3})":\s*"([^"]*)"', titles_block(read(os.path.join(ROOT, "demo.js")), "SEVERITY")))
    cli_severity = {key: value["severity"] for key, value in dastavej.FINDINGS.items()}
    for key in sorted(cli_severity):
        if page_severity.get(key) != cli_severity[key]:
            problems.append("demo.js calls %s %r, the CLI says %r" % (key, page_severity.get(key), cli_severity[key]))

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
    print("both sides implement %d checks (%s), the page and the README both say %s, and the page's "
          "titles and severities are the tool's" % (count, ", ".join(sorted(cli)), word))
    return 0


if __name__ == "__main__":
    sys.exit(main())
