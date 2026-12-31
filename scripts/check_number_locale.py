#!/usr/bin/env python3
"""A number the page prints must not change shape with the reader's locale.

`toLocaleString()` with no locale formats with the browser's own locale. In an
en-IN browser the page printed "12,70,643 bytes" for a figure the page's static
text, the README and FACTS all state as "1,270,643" - the same quantity in two
groupings, decided by who is reading. A visitor in en-US never sees it, which is
why it survived: the leg nobody runs.

So: every shipped script pins the locale it formats with, and this guard refuses
a locale-dependent call. `toLocaleString("en-US")` is fine; `toLocaleString()`,
`Intl.NumberFormat()` without a locale and `new Date().toLocaleDateString()` are
not.

    python3 scripts/check_number_locale.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# a call with an empty argument list: no locale, so the browser decides
UNPINNED = re.compile(r"\.toLocale(?:String|DateString|TimeString)\(\s*\)")
# an Intl formatter built with no locale argument
UNPINNED_INTL = re.compile(r"Intl\.(?:NumberFormat|DateTimeFormat|Collator)\(\s*\)")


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
    checked = 0
    for path in files:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        checked += 1
        for match in UNPINNED.finditer(text):
            line = text[:match.start()].count("\n") + 1
            problems.append("%s:%d formats a number with the reader's locale (%s)"
                            % (os.path.relpath(path, ROOT), line, match.group(0)))
        for match in UNPINNED_INTL.finditer(text):
            line = text[:match.start()].count("\n") + 1
            problems.append("%s:%d builds a formatter with no locale (%s)"
                            % (os.path.relpath(path, ROOT), line, match.group(0)))
    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): a number's grouping depends on the reader" % len(problems))
        return 1
    print("%d shipped script(s) read, every number formatted with a pinned locale" % checked)
    return 0


if __name__ == "__main__":
    sys.exit(main())
