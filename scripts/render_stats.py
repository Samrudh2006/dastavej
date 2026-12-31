#!/usr/bin/env python3
"""Write the measured panel into the markup, so it is not blank without JavaScript.

The panel under "Measured" was an empty div that app.js filled from
results/measurement.json. With JavaScript off - a script blocker, a slow
connection, a reader, a crawler - that band was blank under a paragraph promising
"every figure below is written by measure.py". The figures are static facts of the
committed run, so they belong in the markup, the same way the sample report does.

app.js still renders the same four cards when it runs; this is the floor under it,
not a replacement.

    python3 scripts/render_stats.py            # rewrite the panel
    python3 scripts/render_stats.py --check    # fail if it has drifted

check_all.py picks this up automatically because it knows a --check mode.
"""

from __future__ import annotations

import argparse
import html
import json
import math
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
MEASUREMENT = os.path.join(ROOT, "results", "measurement.json")
START = "<!-- stats:start -->"
END = "<!-- stats:end -->"
OPEN = '<div class="stats" id="stats">'
CLOSE = "</div>"


def esc(value) -> str:
    return html.escape(str(value), quote=True)


def js_round(value: float) -> int:
    """Math.round, not Python's round: banker's rounding would print 0 for 0.5 where the page
    prints 1, and the two would disagree on exactly the values nobody looks at."""
    return int(math.floor(value + 0.5))


def cards(m: dict) -> list:
    """The four cards app.js renders, from the same numbers, in the same words."""
    return [
        (m["intake"]["artefacts"],
         "real artefacts intaked and sealed (%s bytes)" % format(m["intake"]["bytes"], ",")),
        (m["clean"]["findings"],
         "findings on the untouched case, same report hash on a second run"),
        ("%d/%d" % (m["tampering"]["detected"], m["tampering"]["scenarios"]),
         "tamper scenarios detected, each in its own copy"),
        ("%d ms" % js_round(m["clean"]["seconds"] * 1000), "to verify the sealed case"),
    ]


def render() -> str:
    with open(MEASUREMENT, encoding="utf-8") as fh:
        m = json.load(fh)
    parts = []
    for number, label in cards(m):
        parts.append('<div class="stat"><div class="n">%s</div><div class="l">%s</div></div>'
                     % (esc(number), esc(label)))
    return OPEN + "\n      ".join(parts) + CLOSE


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE)
    ap.add_argument("--check", action="store_true",
                    help="exit 1 when the panel in the page is not what results/ says")
    args = ap.parse_args(argv)

    with open(args.page, encoding="utf-8") as fh:
        text = fh.read()
    start = text.find(START)
    end = text.find(END)
    if start < 0 or end < 0:
        print("PROBLEM %s has no measured panel to fill" % os.path.basename(args.page))
        return 1
    have = text[start + len(START):end]
    want = render()

    if not args.check:
        with atomic_io.writing(args.page) as fh:
            fh.write(text[:start] + START + "\n    " + want + "\n    " + END + text[end + len(END):])
        print("wrote the measured panel into %s" % os.path.basename(args.page))
        return 0

    if have.strip() != want.strip():
        print("PROBLEM the measured panel in %s is not what results/measurement.json says; run "
              "python3 scripts/render_stats.py" % os.path.basename(args.page))
        return 1
    print("the measured panel carries four cards, matching results/measurement.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
