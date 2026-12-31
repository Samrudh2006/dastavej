#!/usr/bin/env python3
"""A timestamp on the page is for a reader, not a machine.

The measured panel printed "Run 2026-12-28T20:39:35Z." into prose: the
measurement's own field, concatenated straight into a sentence. It is honest and
it is unreadable, and the same shape will come back the next time a timestamp is
added - a sealed_at, a created_at - because the field is right there and printing
it is one concatenation.

So a timestamp field may not be passed to esc() or concatenated into display
text. It goes through a formatter, which in this repository means utcStamp(): the
date written out, the zone named, and the value still the measurement's own.

    python3 scripts/check_page_dates.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
FIELD = r"(?:generated|sealed_at|created_at|updated_at|timestamp|drawn_at)"
# esc(m.generated) - escaped and printed as it comes
ESCAPED = re.compile(r"esc\(\s*[A-Za-z_$][\w$.]*\." + FIELD + r"\s*\)")
# "... " + m.generated + " ..." - concatenated into a sentence
JOINED = re.compile(r"\+\s*[A-Za-z_$][\w$.]*\." + FIELD + r"\s*\+")


def scripts() -> list:
    found = []
    for pattern in ("*.js", "docs/**/*.js"):
        found.extend(glob.glob(os.path.join(ROOT, pattern), recursive=True))
    return sorted(set(found))


def main() -> int:
    files = scripts()
    if not files:
        print("CANNOT DECIDE no shipped script to read")
        return 3
    problems = []
    for path in files:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        for pattern, what in ((ESCAPED, "escaped straight onto the page"),
                              (JOINED, "concatenated into a sentence")):
            for match in pattern.finditer(text):
                line = text[:match.start()].count("\n") + 1
                problems.append("%s:%d prints a raw timestamp (%s): %s"
                                % (os.path.relpath(path, ROOT), line, what, match.group(0).strip()))
    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): a timestamp reaches the page without a formatter" % len(problems))
        return 1
    print("%d shipped script(s) read, every timestamp goes through a formatter" % len(files))
    return 0


if __name__ == "__main__":
    sys.exit(main())
