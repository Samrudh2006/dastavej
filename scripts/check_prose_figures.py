#!/usr/bin/env python3
"""A number in the prose said where it was measured, and nothing held it to that.

GUARDS.md's first line is "Every number in this repository that a reader could check is
produced by something that runs". That is true of the measured panel, the finding table
and the byte table, which are rendered from results/. It was not true of the paragraph
that warns a reader about memory: "74 MB for a 20 MB zip and 124 MB for a 40 MB zip,
measured in Chrome on 29 December 2026" - a figure from one afternoon in a browser, with
no recorded run behind it, no entry in results/figures.json, and no guard that would
notice it going stale. It read exactly like the 202 MB and 18.6 MB figures beside it,
which are re-measured on every push.

So the page now states which kind of number it is, and this reads it:

  * every sentence in the prose that says where its figures were measured ("measured on",
    "measured in", "MB measured", "measured once") is read for numbers with a unit;
  * a number there is held when results/figures.json publishes it - the figures a guard
    derives from a run - or when the sentence says it was measured once and is not
    re-measured, which is what makes a one-off measurement honest rather than a promise;
  * a number that is neither is a claim no run and no guard holds, and fails.

The count is printed either way, so a sentence that quietly loses its figures is a number
that moves rather than a check that keeps passing on less.

    python3 scripts/check_prose_figures.py
"""

from __future__ import annotations

import json
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
FIGURES = os.path.join(ROOT, "results", "figures.json")

SCRIPT = re.compile(r"<script.*?</script>|<style.*?</style>", re.S)
TAG = re.compile(r"<[^>]+>")
ENTITY = re.compile(r"&[a-z]+;")
# where the prose says its figures came from
PROVENANCE = re.compile(r"measured\s+(?:on|in)\b|\bMB\s+measured\b|measured\s+once", re.I)
MEASURED_ONCE = ("measured once", "not re-measured")
FIGURE = re.compile(r"([\d][\d,]*(?:\.\d+)?)\s*(bytes|KB|MB|GB|ms)\b")
UNIT = re.compile(r"([\d][\d,]*(?:\.\d+)?)\s*(bytes|KB|MB|GB|ms)\b")
# the check refuses to pass on a page that has lost the sentences it reads
FLOOR_SENTENCES = 3
FLOOR_FIGURES = 6


def prose_of(page: str) -> str:
    page = SCRIPT.sub(" ", page)
    page = TAG.sub(" ", page)
    page = ENTITY.sub(" ", page)
    return re.sub(r"\s+", " ", page)


def sentences(text: str) -> list:
    # a full stop followed by a space and a capital is a sentence break here; a path like
    # dastavej.py stays inside its sentence because the letter after the stop is lower case.
    return [s.strip() for s in re.split(r"(?<=[.!?])\s+(?=[A-Z(])", text) if s.strip()]


def value_of(number: str) -> float:
    return float(number.replace(",", ""))


def published(figures: list) -> list:
    out = []
    for figure in figures:
        found = UNIT.search(str(figure.get("value", "")))
        if found:
            out.append((value_of(found.group(1)), found.group(2)))
    return out


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    with open(FIGURES, encoding="utf-8") as fh:
        figures = json.load(fh).get("figures") or []
    held = published(figures)
    if not held:
        print("CANNOT DECIDE results/figures.json publishes no figure with a unit to compare against")
        return 3

    claimed = [s for s in sentences(prose_of(page)) if PROVENANCE.search(s)]
    if len(claimed) < FLOOR_SENTENCES:
        print("CANNOT DECIDE only %d sentence(s) in the prose say where their figures were measured; "
              "this check reads at least %d and will not pass on a page that lost them"
              % (len(claimed), FLOOR_SENTENCES))
        return 3

    problems = []
    total = backed = marked = 0
    for sentence in claimed:
        found = FIGURE.findall(sentence)
        total += len(found)
        if all(phrase in sentence.lower() for phrase in MEASURED_ONCE):
            marked += len(found)
            continue
        for number, unit in found:
            if (value_of(number), unit) in held:
                backed += 1
                continue
            problems.append("%s %s is quoted in a sentence that says where it was measured, and "
                            "results/figures.json publishes no such figure - back it with a recorded "
                            "run or say it was measured once: %r"
                            % (number, unit, sentence[:200]))
    if total < FLOOR_FIGURES:
        print("CANNOT DECIDE the measured sentences carry only %d figure(s); this check reads at least "
              "%d, so it is not looking at the prose it was written for" % (total, FLOOR_FIGURES))
        return 3

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the page states a measurement that no run and no guard holds" % len(problems))
        return 1
    print("%d sentence(s) say where their figures were measured, carrying %d figure(s): %d published in "
          "results/figures.json, %d stated as measured once, 0 unowned"
          % (len(claimed), total, backed, marked))
    return 0


if __name__ == "__main__":
    sys.exit(main())
