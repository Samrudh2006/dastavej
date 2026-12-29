#!/usr/bin/env python3
"""A flag the docs name has to be a flag something in this repository accepts.

The roadmap promised `seal --sign-key` while the docs already documented it, and the reverse
happens just as quietly: a README that names `--fail-on-high` when the tool spells it `--fail-on`,
or a flag that was renamed and left in the prose. A reader who types what the docs say gets a usage
error, and nothing in this repository read the flags in its own prose.

So: every `--flag` named in README.md, FACTS.md or GUARDS.md has to be accepted by something here -
the tool's argparse, a node harness's args.indexOf, or a shell script's case branch. All three are
read: a wrapper's flag is as real as the tool's, and a guard that only looks at Python and Node
reports a document as wrong when the document is right. Flags that belong to another repository's tool are named in
ALLOWED with the reason, so an exception is a decision rather than a gap.

    python3 scripts/check_doc_flags.py
    python3 scripts/check_doc_flags.py --docs README.md   # what the self-test does
"""

from __future__ import annotations

import argparse
import glob
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOCS = ("README.md", "FACTS.md", "GUARDS.md")
FLAG = re.compile(r"(--[a-z][a-z-]+)")
# Flags named in the docs that no script here accepts, each with the reason it is still correct.
# Empty on purpose: every flag the three documents name is accepted by the tool or by a harness, so
# there is nothing to excuse. The shape is {"--flag": "why it is right anyway"} - an entry here is a
# decision with a reason, not a gap, and an entry nothing names is reported as a note.
ALLOWED = {}


def accepted() -> set:
    """Every --flag any argparse in this repository accepts."""
    found = set()
    paths = [os.path.join(ROOT, "dastavej.py")] + sorted(glob.glob(os.path.join(ROOT, "scripts", "*.py")))
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        found.update(re.findall(r'add_argument\(\s*"(--[a-z][a-z-]+)"', text))
    for path in glob.glob(os.path.join(ROOT, "scripts", "*.mjs")):
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        # the node harnesses read their flags by hand: args.indexOf("--url")
        found.update(re.findall(r'indexOf\("(--[a-z][a-z-]+)"\)', text))
    for path in glob.glob(os.path.join(ROOT, "scripts", "*.sh")):
        with open(path, encoding="utf-8", errors="replace") as handle:
            text = handle.read()
        # a shell script takes its flags in a case statement, one branch per accepted form:
        #     --log) LOG=$2; shift 2 ;;
        #     -h|--help) ...
        # Only the branch labels count, not every --word in the file: a flag that appears in a
        # comment or inside a command line is not a flag the script accepts, and reading those
        # would let a documented flag pass because someone wrote it down twice.
        found.update(re.findall(r'(?:^|\|)\s*(--[a-z][a-z-]+)\s*\)', text, re.M))
    return found


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--docs", nargs="*", default=list(DOCS))
    args = ap.parse_args(argv)
    known = accepted()
    problems = []
    named = 0
    seen = set()
    for name in args.docs:
        path = name if os.path.isabs(name) else os.path.join(ROOT, name)
        try:
            with open(path, encoding="utf-8") as handle:
                text = handle.read()
        except OSError as exc:
            problems.append("cannot read %s: %s" % (name, exc))
            continue
        for flag in sorted(set(FLAG.findall(text))):
            named += 1
            seen.add(flag)
            if flag in known or flag in ALLOWED:
                continue
            problems.append("%s names %s, which no argparse, harness or shell script in this "
                            "repository accepts: a reader who types it gets a usage error" % (name, flag))
    for problem in problems:
        print("PROBLEM " + problem)
    unused = sorted(flag for flag in ALLOWED if flag not in seen)
    if unused:
        # a declaration nothing needs is a decision nobody can check any more
        print("note: %s declared with a reason but no document names it now"
              % ", ".join(unused))
    print("%d flag(s) named in %d document(s), %d accepted here, %d declared with a reason"
          % (named, len(args.docs), len(known), len(ALLOWED)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
