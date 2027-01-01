#!/usr/bin/env python3
"""The comparison table quoted three other companies, and two of the quotes were paraphrases.

The page sets dastavej beside Autopsy, FTK and OpenText Forensic. Its sentence under that
table says "these are the four that matter, each measured or stated in FACTS.md" - and
FACTS.md said nothing about any of the three. Worse, two of the cells put words inside
quotation marks that the vendor does not write: Exterro writes "combining eDiscovery,
Digital Forensics, and Data Governance into a single, defensible platform" where the page
said "combines eDiscovery, Digital Forensics, and Data Governance", and OpenText writes
"over 36,000 devices" where the page said "36,000+ device profiles". A reader who followed
the link found different words than the ones the page had just attributed to them.

Quoting a person or a company is the same class of claim as a number: it is right once and
drifts, and no guard was reading it. So:

  * every quoted phrase in the comparison table has to appear verbatim in FACTS.md, which
    records the words, the page they were read from and the date;
  * every row has to be backed - the tool named in FACTS.md - so a fourth tool cannot be
    added to the table with nothing behind it;
  * the sentence under the table may claim FACTS.md covers the rows only when every row
    is in there.

    python3 scripts/check_compare_provenance.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
FACTS = os.path.join(ROOT, "FACTS.md")
TABLE = re.compile(r'<table[^>]*id="compare-table".*?</table>', re.S)
ROW = re.compile(r"<tr[^>]*>(.*?)</tr>", re.S)
CELL = re.compile(r"<td[^>]*>(.*?)</td>", re.S)
TAG = re.compile(r"<[^>]+>")
QUOTED = re.compile(r'"([^"<>]{12,200})"')
CLAIM = re.compile(r"each\s+measured\s+or\s+stated\s+in\s+FACTS\.md", re.I)
# a quoted phrase is prose when it has several words; an id, a URL or a label is not
WORDS = re.compile(r"\w+\s+\w+\s+\w+\s+\w+")


def plain(fragment: str) -> str:
    return re.sub(r"\s+", " ", TAG.sub(" ", fragment)).strip()


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    with open(FACTS, encoding="utf-8") as fh:
        facts = re.sub(r"\s+", " ", fh.read())

    table = TABLE.search(page)
    if not table:
        print("CANNOT DECIDE index.html carries no compare-table to read")
        return 3
    rows = ROW.findall(table.group(0))
    if len(rows) < 2:
        print("CANNOT DECIDE the compare-table holds %d row(s); it is not the table this check reads"
              % len(rows))
        return 3

    problems = []
    tools, quotes = [], []
    for row in rows:
        cells = CELL.findall(row)
        if not cells:
            continue                      # the header row
        tool = plain(cells[0])
        tools.append(tool)
        first_word = tool.split()[0]
        if first_word.lower() not in facts.lower():
            problems.append("the %s row is in the table and %s says nothing about it, so the sentence "
                            "under the table cannot be true of that row" % (tool, "FACTS.md"))
        for quoted in QUOTED.findall(row):
            if quoted.startswith("http") or not WORDS.search(quoted):
                continue
            quotes.append(quoted)
            if re.sub(r"\s+", " ", quoted) not in facts:
                problems.append("%s is quoted from %s and does not appear in FACTS.md: a reader "
                                "following the link finds other words" % (quoted, tool))

    if not quotes:
        print("CANNOT DECIDE the compare-table quotes nobody; this check reads the table's quotes")
        return 3

    claim = CLAIM.search(plain(page[table.end():table.end() + 4000]))
    if claim and problems:
        problems.append("the sentence under the table says every row is stated in FACTS.md, and %d "
                        "row(s) are not" % len(problems))

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the comparison table attributes words or figures that FACTS.md does not "
              "hold" % len(problems))
        return 1
    print("the comparison table's %d rows are all in FACTS.md, and its %d quoted phrase(s) appear there "
          "verbatim: %s" % (len(tools), len(quotes), "; ".join(q[:40] for q in quotes)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
