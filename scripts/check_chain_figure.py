#!/usr/bin/env python3
"""The hero chain drawing told a screen reader "eight entries" while it drew seven.

The drawing is an inline SVG: seven entry boxes numbered zero to six, the link into
entry four broken, and a brass seal closing the set. Its `<title>` read "Eight manifest
entries, one of them rewritten" - the seal counted as an entry - so the first sentence a
screen reader, a text browser or a search engine gets from that figure was a count the
picture beside it does not show. The `<desc>`, the `<figcaption>` and the walk animation
in hero.js all agree with the picture; only the title disagreed, and nothing read it.

An SVG title is the same place as a figure's alt text: it looks like prose and claims to
be data, and no page guard reads inside it.

So every statement the figure makes about its own content is compared with the content:

  * the `<title>` count word against the entry boxes actually drawn;
  * the `<desc>` "zero to N" against the last entry drawn;
  * the `<desc>` and the `<figcaption>` ordinal against the entry the broken link points
    into, taken from where the break is drawn and from the one box marked in the alarm
    colour, which must be the same box;
  * the number of intact links drawn before the break against that entry's index;
  * the walk animation's link count in hero.js against the links the picture draws before
    the break, because the animation walks "the three links before the break" and nothing
    ties that 3 to the drawing.

    python3 scripts/check_chain_figure.py
"""

from __future__ import annotations

import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
HERO = os.path.join(ROOT, "hero.js")
TAG = re.compile(r"<[^>]+>")
BLOCK = re.compile(r'<rect x="([\d.]+)"[^>]*stroke="(#[0-9a-fA-F]{6})"[^>]*/>\s*<text[^>]*>([^<]*)</text>')
WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
         "eleven", "twelve", "thirteen", "fourteen", "fifteen", "sixteen"]


def text_of(fragment: str) -> str:
    return re.sub(r"\s+", " ", TAG.sub(" ", fragment)).strip()


def ordinal(value: int) -> str:
    return WORDS[value] if 0 <= value < len(WORDS) else str(value)


def cannot_decide(what: str) -> int:
    print("CANNOT DECIDE " + what)
    return 3


def main() -> int:
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    figure = re.search(r'<svg[^>]*aria-labelledby="chain-title chain-desc".*?</svg>', page, re.S)
    if not figure:
        return cannot_decide("index.html carries no chain figure with a chain-title and a chain-desc")
    svg = figure.group(0)
    title = re.search(r"<title[^>]*>(.*?)</title>", svg, re.S)
    desc = re.search(r"<desc[^>]*>(.*?)</desc>", svg, re.S)
    blocks = re.search(r'<g class="chain-blocks".*?</g>', svg, re.S)
    links = re.search(r'<g class="chain-links".*?</g>', svg, re.S)
    broken = re.search(r'<g class="chain-break">.*?</g>', svg, re.S)
    caption = re.search(r"<figcaption[^>]*>(.*?)</figcaption>", page[page.find(svg):], re.S)
    for name, found in (("<title>", title), ("<desc>", desc), ("the entry boxes", blocks),
                        ("the links", links), ("the break", broken), ("the figcaption", caption)):
        if not found:
            return cannot_decide("the chain figure has no %s to compare the drawing with" % name)
    title, desc, caption = text_of(title.group(1)), text_of(desc.group(1)), text_of(caption.group(1))

    drawn = BLOCK.findall(blocks.group(0))
    entries = [(float(x), colour.lower(), label.strip()) for x, colour, label in drawn
               if label.strip().isdigit()]
    if not entries:
        return cannot_decide("the chain figure draws no numbered entry boxes")
    labels = [label for _, _, label in entries]
    problems = []
    if labels != [str(i) for i in range(len(entries))]:
        problems.append("the entry boxes are labelled %s; the figure counts %d entries, so they run "
                        "zero to %d" % (", ".join(labels), len(entries), len(entries) - 1))

    # where the break is drawn decides which entry it points into: the first box to its right.
    jag = re.search(r'<path class="jag" d="([^"]+)"', broken.group(0))
    if not jag:
        return cannot_decide("the break is drawn with no jagged path, so its position cannot be read")
    xs = [float(v) for v in re.findall(r"-?\d+(?:\.\d+)?", jag.group(1))]
    if not xs:
        return cannot_decide("the break's jagged path carries no coordinates")
    right = [entry for entry in entries if entry[0] >= max(xs)]
    if not right:
        return cannot_decide("no entry box is drawn to the right of the break")
    by_place = int(right[0][2])

    colours = [colour for _, colour, _ in entries]
    marked = [int(label) for _, colour, label in entries if colours.count(colour) == 1]
    if len(marked) != 1:
        problems.append("the drawing marks %s entry as rewritten; exactly one is the point of the "
                        "figure" % ("no" if not marked else "more than one"))
        marked_entry = by_place
    else:
        marked_entry = marked[0]
        if marked_entry != by_place:
            problems.append("the break is drawn into entry %d but the entry marked as rewritten is %d"
                            % (by_place, marked_entry))

    counted = re.search(r"(\w+)\s+manifest entries", title)
    if not counted:
        problems.append("the figure's title states no count of manifest entries: %r" % title)
    else:
        said = counted.group(1).lower()
        if said != ordinal(len(entries)):
            problems.append("the title says %s manifest entries; the figure draws %d entry boxes and a "
                            "seal" % (said, len(entries)))

    span = re.search(r"zero to (\w+)", desc)
    if not span:
        problems.append("the description does not say which entries are linked: %r" % desc)
    elif span.group(1).lower() != ordinal(len(entries) - 1):
        problems.append("the description links entries zero to %s; the figure draws %d entries, so the "
                        "last is %s" % (span.group(1), len(entries), ordinal(len(entries) - 1)))

    for where, sentence in (("description", desc), ("caption", caption)):
        named = re.search(r"entry (%s)\b" % "|".join(WORDS), sentence, re.I)
        if not named:
            problems.append("the %s names no entry as the rewritten one: %r" % (where, sentence))
        elif named.group(1).lower() != ordinal(marked_entry):
            problems.append("the %s says entry %s was rewritten; the figure marks entry %d"
                            % (where, named.group(1), marked_entry))

    before = links.group(0)[:links.group(0).find(broken.group(0))]
    intact = len(re.findall(r"<path", before))
    if intact != marked_entry - 1:
        problems.append("%d intact links are drawn before the break; a break into entry %d has %d"
                        % (intact, marked_entry, marked_entry - 1))

    with open(HERO, encoding="utf-8") as fh:
        hero = fh.read()
    walk = re.search(r"for \(i = 0; i < (\d+); i\+\+\)", hero)
    if not walk:
        return cannot_decide("hero.js carries no walk loop, so the animation's link count cannot be read")
    if int(walk.group(1)) != intact:
        problems.append("the walk animation walks %s links; the figure draws %d intact links before the "
                        "break" % (walk.group(1), intact))

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the chain figure's own words describe a drawing other than the one it "
              "carries" % len(problems))
        return 1
    print("the chain figure draws %d entries, zero to %s, the link into entry %d broken and marked, %d "
          "intact links before it, and its title, description, caption and walk animation all say so"
          % (len(entries), ordinal(len(entries) - 1), marked_entry, intact))
    return 0


if __name__ == "__main__":
    sys.exit(main())
