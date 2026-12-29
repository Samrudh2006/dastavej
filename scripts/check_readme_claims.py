#!/usr/bin/env python3
"""Numbers in the README have to be numbers the repository still has.

The README carried a "tests: 15" badge while the suite grew, and a sentence that
counted the same tests in words. Neither was read by anything, so neither could
go red when it stopped being true. This reads both from the tests themselves.

    python3 scripts/check_readme_claims.py
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
BADGE = re.compile(r"badge/tests-(\d+)-")
# the same number is written twice in the badge tag: the shields.io URL and the
# alt text beside it. The guard read only the URL, so the alt could say anything -
# it did, 54 beside a URL reading 53, and the guard was green on the pair.
ALT = re.compile(r'alt="tests: (\d+)"')
WORDS = {
    "one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8,
    "nine": 9, "ten": 10, "eleven": 11, "twelve": 12, "thirteen": 13, "fourteen": 14,
    "fifteen": 15, "sixteen": 16, "seventeen": 17, "eighteen": 18, "nineteen": 19,
    "twenty": 20, "twenty-one": 21, "twenty-two": 22, "twenty-three": 23, "twenty-four": 24,
    "twenty-five": 25, "twenty-six": 26, "twenty-seven": 27, "twenty-eight": 28,
    "twenty-nine": 29, "thirty": 30, "forty": 40, "forty-one": 41, "forty-two": 42,
    "forty-three": 43, "forty-four": 44, "forty-five": 45, "fifty": 50, "sixty": 60,
    "seventy": 70, "eighty": 80, "ninety": 90,
}
# "fifty-three" and friends: a spoken count written as tens-units. Added when the
# suite passed fifty and the table above had no entry for it, which failed the
# guard on a true sentence rather than a false one.
for _tens, _value in (("twenty", 20), ("thirty", 30), ("forty", 40), ("fifty", 50),
                      ("sixty", 60), ("seventy", 70), ("eighty", 80), ("ninety", 90)):
    for _units, _add in (("one", 1), ("two", 2), ("three", 3), ("four", 4), ("five", 5),
                         ("six", 6), ("seven", 7), ("eight", 8), ("nine", 9)):
        WORDS.setdefault(_tens + "-" + _units, _value + _add)
# the spoken count may be more than one word: at a hundred it reads "of the one hundred and
# one tests". The pattern used to stop at the first hyphenated word, so a count written that way
# matched nothing and the guard reported zero spoken counts and stayed green.
SPOKEN = re.compile(r"of the ([a-z\- ]+?) tests", re.I)


def test_functions() -> int:
    total = 0
    for path in sorted(glob.glob(os.path.join(ROOT, "tests", "test_*.py"))):
        with open(path, encoding="utf-8") as fh:
            total += len(re.findall(r"^\s*def test_", fh.read(), re.M))
    return total


UNITS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine",
         "ten", "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen",
         "seventeen", "eighteen", "nineteen"]
TENS = ["", "", "twenty", "thirty", "forty", "fifty", "sixty", "seventy", "eighty", "ninety"]


def spoken(number: int) -> str:
    """The count as the README writes it in words: 78 -> "seventy-eight", 101 -> "one hundred and one"."""
    if number < 20:
        return UNITS[number]
    if number < 100:
        tens, units = divmod(number, 10)
        return TENS[tens] + ("-" + UNITS[units] if units else "")
    if number < 1000:
        hundreds, rest = divmod(number, 100)
        return UNITS[hundreds] + " hundred" + (" and " + spoken(rest) if rest else "")
    raise SystemExit("this README check does not write %d in words; add it first" % number)


def read_spoken(phrase: str):
    """The number a spoken count names, or None: "ninety-six" -> 96, "one hundred and one" -> 101."""
    phrase = phrase.strip().lower()
    if phrase in WORDS:
        return WORDS[phrase]
    m = re.fullmatch(r"([a-z\-]+) hundred(?: and ([a-z\-]+))?", phrase)
    if m:
        hundreds = WORDS.get(m.group(1))
        if hundreds is None or hundreds > 9:
            return None
        rest = m.group(2)
        if not rest:
            return hundreds * 100
        tail = WORDS.get(rest)
        if tail is None or tail > 99:
            return None
        return hundreds * 100 + tail
    return None


def rewrite(text: str, actual: int) -> str:
    """Set the badge url, the badge alt and the spoken count to the real number.

    Adding a test used to mean editing three places in the README and one literal in
    check_generators.py by hand, and every miss turned a green push red for a reason that
    had nothing to do with the change. --write does the three here; the meta-guard reads
    the badge itself now, so there is no fourth place.
    """
    text = BADGE.sub("badge/tests-%d-" % actual, text)
    text = ALT.sub('alt="tests: %d"' % actual, text)
    return SPOKEN.sub(lambda m: "of the %s tests" % spoken(actual), text)


def main(argv=None) -> int:
    # --readme lets a caller point this at a broken copy: the generator meta-guard
    # breaks a number in a temp copy and requires this to reject it
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--readme", default=README, help="the README to check (default: README.md)")
    ap.add_argument("--write", action="store_true",
                    help="set the badge url, badge alt and spoken count to the real number first")
    args = ap.parse_args(argv)
    with open(args.readme, encoding="utf-8") as fh:
        text = fh.read()
    actual = test_functions()
    if args.write:
        rewritten = rewrite(text, actual)
        if rewritten != text:
            with open(args.readme, "w", encoding="utf-8") as fh:
                fh.write(rewritten)
            print("wrote %d test functions into %s" % (actual, os.path.basename(args.readme)))
            text = rewritten
    problems = []

    badges = BADGE.findall(text)
    if not badges:
        problems.append("the README has no tests badge, so this check would pass on nothing")
    for claimed in badges:
        if int(claimed) != actual:
            problems.append("the badge says %s tests, tests/ holds %d" % (claimed, actual))
    alts = ALT.findall(text)
    if not alts:
        problems.append("the badge has no alt text with a count, so the visible label is unchecked")
    for claimed in alts:
        if int(claimed) != actual:
            problems.append("the badge alt says %s tests, tests/ holds %d" % (claimed, actual))
    if len(set(badges + alts)) > 1:
        problems.append("the badge carries more than one number: url %s, alt %s" % (badges, alts))

    if not SPOKEN.findall(text):
        problems.append("the README does not say the count in words, so the prose count is unchecked")
    for word in SPOKEN.findall(text):
        claimed = read_spoken(word)
        if claimed is None:
            problems.append("cannot read the test count %r as a number" % word)
        elif claimed != actual:
            problems.append("the text says %s tests, tests/ holds %d" % (word, actual))

    for p in problems:
        print("PROBLEM " + p)
    print("%d test functions in tests/, %d badge url(s), %d badge alt(s), %d spoken count(s)"
          % (actual, len(badges), len(alts), len(SPOKEN.findall(text))))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
