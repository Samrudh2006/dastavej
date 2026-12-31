#!/usr/bin/env python3
"""The chart's alt text says which file is largest and which smallest, and both were wrong.

The bar chart's alt read "ca-certificates.crt is the largest at 298,740 bytes and
hosts the smallest at 34 bytes" while the table beside it listed dpkg.log at
951,276 first and hosts at 40 last. A screen reader, a text browser or a search
engine got three wrong numbers from the sentence that exists to replace the
picture - and nothing read it, because a figure's alt text is the one place on a
page that looks like prose and claims to be data.

So: the alt must state the largest, the smallest and the total, and all three are
compared with the corpus on disk and with the recorded run.

    python3 scripts/check_chart_alt.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
CORPUS = os.path.join(ROOT, "bench", "corpus")
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")
CLAIM = re.compile(r"(\S+) is the largest at ([\d,]+) bytes and (\S+) the smallest at ([\d,]+) bytes, "
                   r"([\d,]+) bytes in total")


def numbers(text: str) -> int:
    return int(text.replace(",", ""))


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    claim = CLAIM.search(page)
    if not claim:
        print("PROBLEM index.html carries no chart alt text stating the largest, the smallest and the "
              "total")
        return 1
    biggest, biggest_bytes, smallest, smallest_bytes, total = claim.groups()

    sizes = {}
    for name in sorted(os.listdir(CORPUS)):
        path = os.path.join(CORPUS, name)
        if os.path.isfile(path):
            sizes[name] = os.path.getsize(path)
    if not sizes:
        print("CANNOT DECIDE no corpus files under bench/corpus")
        return 3

    with open(MEASUREMENT, encoding="utf-8") as fh:
        recorded = json.load(fh)["intake"]["bytes"]

    true_biggest = max(sizes, key=sizes.get)
    true_smallest = min(sizes, key=sizes.get)
    problems = []
    if biggest != true_biggest:
        problems.append("the alt says %s is the largest; %s is, at %d bytes"
                        % (biggest, true_biggest, sizes[true_biggest]))
    if numbers(biggest_bytes) != sizes[true_biggest]:
        problems.append("the alt says the largest is %s bytes; it is %d"
                        % (biggest_bytes, sizes[true_biggest]))
    if smallest != true_smallest:
        problems.append("the alt says %s is the smallest; %s is, at %d bytes"
                        % (smallest, true_smallest, sizes[true_smallest]))
    if numbers(smallest_bytes) != sizes[true_smallest]:
        problems.append("the alt says the smallest is %s bytes; it is %d"
                        % (smallest_bytes, sizes[true_smallest]))
    if numbers(total) != recorded:
        problems.append("the alt says %s bytes in total; the recorded run says %d"
                        % (total, recorded))
    if sum(sizes.values()) != recorded:
        problems.append("the corpus sums to %d bytes; the recorded run says %d"
                        % (sum(sizes.values()), recorded))

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the alt text describes a different corpus from the one on disk"
              % len(problems))
        return 1
    print("the chart alt names %s (%d bytes) as largest and %s (%d bytes) as smallest, %d bytes in "
          "total, all matching the corpus" % (true_biggest, sizes[true_biggest], true_smallest,
                                              sizes[true_smallest], recorded))
    return 0


if __name__ == "__main__":
    sys.exit(main())
