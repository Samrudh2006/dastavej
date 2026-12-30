#!/usr/bin/env python3
"""The count in GUARDS.md is rendered from the guard's own output, not typed.

GUARDS.md quoted the log line of `scripts/check_staged.py` with the number it printed the day it was
written - 147 - while the tree had grown to 154. A number typed into prose is a claim nothing holds:
it is right once and drifts the next time a file is added, and a reader who runs the guard sees a
different figure with no way to tell which of the two is the mistake.

So the number is produced. This runs the guard, reads the count out of its own output, and writes the
sentence between two markers in GUARDS.md. `--check` re-runs the guard and fails when the sentence in
the file disagrees, which is what makes it a guard rather than a convenience.

    python3 scripts/render_guard_facts.py            # rewrite the block
    python3 scripts/render_guard_facts.py --check    # fail when the block is stale
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC = os.path.join(ROOT, "GUARDS.md")
GUARD = os.path.join(ROOT, "scripts", "check_staged.py")
BEGIN = "<!-- guard-facts:begin -->"
END = "<!-- guard-facts:end -->"


def rendered() -> str:
    """The sentence, built from what the guard actually printed."""
    out = subprocess.run([sys.executable, GUARD], cwd=ROOT, capture_output=True, text=True)
    text = (out.stdout or "") + (out.stderr or "")
    # two shapes, both from the same guard: a clean tree prints "N tracked file(s) examined", a tree
    # with work in it prints "M of N tracked file(s) differ". The fact this renders is how many files
    # the guard looked at, so both give the same answer and neither depends on the tree being clean.
    found = re.search(r"(\d+) tracked file\(s\) examined", text)
    if found:
        n = int(found.group(1))
    else:
        counted = re.search(r"\d+ of (\d+) tracked file\(s\) differ", text)
        if not counted:
            raise SystemExit(
                "GUARD FACTS: check_staged.py printed no count, so this line cannot be rendered from it. "
                "Its output was:\n" + text.strip()
            )
        n = int(counted.group(1))
    return (
        BEGIN + "\n"
        f"`check_staged.py` examined **{n}** tracked files against their index blobs. The number is the\n"
        "tree's, so it is rendered from the guard's own output by `scripts/render_guard_facts.py`, and\n"
        "`--check` fails when this sentence and the guard disagree.\n"
        + END
    )


def main() -> int:
    want = rendered()
    with open(DOC, encoding="utf-8") as fh:
        doc = fh.read()
    if BEGIN not in doc or END not in doc:
        print("GUARD FACTS: GUARDS.md has no guard-facts block to fill", file=sys.stderr)
        return 1
    start = doc.index(BEGIN)
    stop = doc.index(END) + len(END)
    have = doc[start:stop]
    if "--check" in sys.argv[1:]:
        if have.strip() == want.strip():
            print("ok   the count in GUARDS.md is the one check_staged.py printed")
            return 0
        print("GUARD FACTS: GUARDS.md disagrees with the guard's own output", file=sys.stderr)
        print("  in the file: " + " ".join(have.split())[:160], file=sys.stderr)
        print("  from the guard: " + " ".join(want.split())[:160], file=sys.stderr)
        return 1
    with atomic_io.writing(DOC) as fh:
        fh.write(doc[:start] + want + doc[stop:])
    print("rendered: " + " ".join(want.split())[:120])
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
