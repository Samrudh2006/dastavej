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
  * the limits section's own sentence ("these are the four that matter") has to count the
    items the list actually holds, and may claim FACTS.md for them only when FACTS.md has a
    section for them.

That last rule was written against the wrong sentence first: a search of the page after the
comparison table found "these are the four that matter" in the NEXT section and compared four
tools with a word about four limits. The counts happened to agree, which is the worst kind of
pass - it would have gone red the day somebody added a fifth tool, for the wrong reason.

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
COUNTED = re.compile(r"these are the (\w+) that matter", re.I)
LIMITS = re.compile(r'<section[^>]*id="limits".*?</section>', re.S)
COUNT_WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
               "ten", "eleven", "twelve"]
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

    # The sentence that counts the limits lives in the limits section, not under this table: a
    # search of the page after the table picked it up once and compared four tools with a word
    # about four limits, which is the fault this file exists to catch, one level up.
    limits = LIMITS.search(page)
    if not limits:
        print("CANNOT DECIDE index.html carries no limits section, so the sentence that counts the "
              "limits cannot be read")
        return 3
    items = len(re.findall(r"<li[^>]*>", limits.group(0)))
    if items < 2:
        print("CANNOT DECIDE the limits section lists %d item(s); it is not the list this check reads"
              % items)
        return 3
    counted = COUNTED.search(plain(limits.group(0)))
    if not counted:
        print("CANNOT DECIDE the limits section no longer says how many limits it lists, so the "
              "count it states cannot be compared with its items")
        return 3
    said = counted.group(1).lower()
    if said != COUNT_WORDS[items]:
        problems.append("the limits section says %s limits matter; it lists %d" % (said, items))
    if CLAIM.search(plain(limits.group(0))) and "What this does not prove" not in facts:
        problems.append("the limits section says each limit is stated in FACTS.md, and FACTS.md has no "
                        "section for them")

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the comparison table attributes words or figures that FACTS.md does not "
              "hold" % len(problems))
        return 1
    print("the comparison table's %d rows are all in FACTS.md and its %d quoted phrase(s) appear there "
          "verbatim (%s); the limits section lists %d limit(s) and says %s"
          % (len(tools), len(quotes), "; ".join(q[:40] for q in quotes), items, said))
    return 0


if __name__ == "__main__":
    sys.exit(main())
