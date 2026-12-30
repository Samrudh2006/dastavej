#!/usr/bin/env python3
"""Write the README's Measured table from results/figures.json, and check it has not drifted.

The prose above the table says what the numbers mean. The table says where each one comes from,
one row per figure, with the file and the key inside it - so a reader can open the file and a
machine can check the row. It is generated rather than typed: a hand-written table is a second
copy of figures.json, and a second copy is the thing that goes stale.

    python3 scripts/render_readme_measured.py            # write the table into README.md
    python3 scripts/render_readme_measured.py --check     # fail if README.md's table differs

`scripts/readme_numbers_report.py` reads the rows back and resolves each one against the file it
names; this generator is what gives it something to read.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
README = os.path.join(ROOT, "README.md")
FIGURES = os.path.join(ROOT, "results", "figures.json")
START = "<!-- measured:start -->"
END = "<!-- measured:end -->"
HEADER = [
    "| Figure | Value | Read from | How it is produced |",
    "| --- | --- | --- | --- |",
]


def rows() -> list[str]:
    with open(FIGURES, encoding="utf-8") as fh:
        figures = json.load(fh)["figures"]
    out = []
    for entry in figures:
        keys = entry.get("keys") or []
        source = "`%s`" % entry["file"]
        if keys:
            source += " -> " + ", ".join("`%s`" % k for k in keys)
        note = (entry.get("note") or "").strip().replace("|", "\\|")
        out.append("| %s | %s | %s | %s |" % (entry["name"], entry["value"], source, note))
    return out


def block() -> str:
    return "\n".join([START] + HEADER + rows() + [END])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="fail instead of writing")
    args = ap.parse_args(argv)

    with open(README, encoding="utf-8") as fh:
        text = fh.read()
    if START not in text or END not in text:
        print("README.md has no %s ... %s markers, so there is nowhere to write the table" % (START, END))
        return 1
    head, rest = text.split(START, 1)
    _, tail = rest.split(END, 1)
    wanted = block()
    current = START + rest.split(END, 1)[0] + END

    if args.check:
        if current.strip() != wanted.strip():
            print("the README's Measured table is not what results/figures.json says: run "
                  "python3 scripts/render_readme_measured.py")
            return 1
        print("the README's Measured table matches results/figures.json: %d rows" % len(rows()))
        return 0

    with atomic_io.writing(README) as fh:
        fh.write(head + wanted + tail)
    print("wrote %d rows into README.md's Measured table" % len(rows()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
