#!/usr/bin/env python3
"""A count of two is "2 findings", not "2 finding(s)".

The page pluralises properly in most places - "1 artefact" / "9 artefacts" - and
then dropped to "finding(s)" in the report line the page builds and in the sample
report block it renders. A placeholder is the copy admitting it does not know the
number, when the number is right there in the same sentence.

So: no quoted string in a shipped script, and no prose in index.html, may carry
"(s)". A variable called `s` is not this - the rule reads inside quotes in
scripts, and in markup only a word that starts after a space, which is where
prose puts it and where a call like appendChild(s) does not.

    python3 scripts/check_no_plural_placeholder.py
"""

from __future__ import annotations

import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# a whole quoted string, escapes and all
STRING = re.compile(r'"(?:[^"\\\n]|\\.)*"|\'(?:[^\'\\\n]|\\.)*\'')
PLACEHOLDER = re.compile(r"[A-Za-z]\(s\)")
IN_TEXT = re.compile(r"(?<= )[A-Za-z]{3,}\(s\)")


def files() -> list:
    found = [os.path.join(ROOT, "index.html")]
    for pattern in ("*.js", "docs/**/*.js"):
        found.extend(glob.glob(os.path.join(ROOT, pattern), recursive=True))
    return [p for p in sorted(set(found)) if os.path.isfile(p)]


def main() -> int:
    scanned = files()
    if not scanned:
        print("CANNOT DECIDE nothing to read")
        return 3
    problems = []
    for path in scanned:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
        rel = os.path.relpath(path, ROOT)
        if path.endswith(".html"):
            for match in IN_TEXT.finditer(text):
                line = text[:match.start()].count("\n") + 1
                problems.append("%s:%d says %s where the number is known"
                                % (rel, line, text[max(0, match.start() - 30):match.end() + 10].strip()))
            continue
        for string in STRING.finditer(text):
            if not PLACEHOLDER.search(string.group(0)):
                continue
            line = text[:string.start()].count("\n") + 1
            problems.append("%s:%d says %s where the number is known"
                            % (rel, line, string.group(0)[:80]))
    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): a plural placeholder where the count is known" % len(problems))
        return 1
    print("%d file(s) read, no plural placeholder in any quoted string" % len(scanned))
    return 0


if __name__ == "__main__":
    sys.exit(main())
