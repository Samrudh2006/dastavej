#!/usr/bin/env python3
"""A roadmap item that is already shipped is a claim about the future that was false when written.

The roadmap promised "a public-key signature beside the HMAC" while the Limits section documented
`seal --sign-key` and `verify --public-key` as working. Nothing compared the two, and GUARDS.md
carries the rule ("check the roadmap against the limits - the same list in two tenses") with nothing
enforcing it. This enforces the part that can be checked mechanically:

  1. every roadmap bullet starts with a tag: [open], [partial] or [refused];
  2. an [open] bullet may not name a flag or a subcommand the tool already has - that is the
     shipped-work defect, and it is exactly detectable;
  3. a [partial] bullet must say what landed and what remains, because a half-done item that reads
     as open invites the same work twice and a half-done item that reads as done is a lie;
  4. a [refused] bullet must point at where the reason is written (a file in this repository), so
     "we decided not to" is never just a phrase in a README.

    python3 scripts/check_roadmap_vs_limits.py
    python3 scripts/check_roadmap_vs_limits.py --readme /tmp/README.md   # what the self-test does
"""

from __future__ import annotations

import argparse
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TAG = re.compile(r"^-\s*\[(open|partial|refused)\]\s*(.+)$", re.I)
FLAG = re.compile(r"--[a-z][a-z-]+")
LINK = re.compile(r"\]\(([^)]+)\)")


def shipped(flag: str, source: str) -> bool:
    """Is this flag one the tool accepts today?"""
    return re.search(r'add_argument\(\s*"%s"' % re.escape(flag), source) is not None


def subcommands(source: str) -> list:
    return re.findall(r'sub\.add_parser\(\s*"([a-z]+)"', source)


def roadmap(readme: str) -> list:
    start = readme.find("### Roadmap")
    if start < 0:
        return []
    body = readme[start + len("### Roadmap"):]
    end = body.find("\n## ")
    if end >= 0:
        body = body[:end]
    items = []
    for line in body.splitlines():
        if not line.strip():
            continue
        items.append(line.rstrip())
    return items


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--readme", default=os.path.join(ROOT, "README.md"))
    ap.add_argument("--source", default=os.path.join(ROOT, "dastavej.py"))
    args = ap.parse_args(argv)
    with open(args.readme, encoding="utf-8") as fh:
        readme = fh.read()
    with open(args.source, encoding="utf-8") as fh:
        source = fh.read()
    problems = []
    items = roadmap(readme)
    if not items:
        print("PROBLEM the README has no Roadmap section: this guard would pass on nothing")
        return 1
    verbs = subcommands(source)
    for line in items:
        if not line.startswith("-"):
            continue
        m = TAG.match(line)
        if not m:
            problems.append("a roadmap item carries no [open]/[partial]/[refused] tag, so nothing "
                            "can tell shipped work from a plan: %s" % line[:70])
            continue
        tag, body = m.group(1).lower(), m.group(2)
        if tag == "open":
            for flag in FLAG.findall(body):
                if shipped(flag, source):
                    problems.append("%s is on the roadmap as [open], but the tool already accepts "
                                    "%s: move it to Limits" % (flag, flag))
            for verb in verbs:
                if re.search(r"\b%s\b" % re.escape(verb), body):
                    problems.append("the roadmap item is [open] and names %r, which is already a "
                                    "subcommand: move it to Limits" % verb)
        elif tag == "partial":
            if not re.search(r"\b(landed|landed,)\b", body, re.I) or not re.search(
                    r"\b(left|remains|not yet|needs)\b", body, re.I):
                problems.append("a [partial] roadmap item has to say what landed and what remains: "
                                "%s" % body[:70])
        else:
            links = [p for p in LINK.findall(body) if not p.startswith("http")]
            if not links:
                problems.append("a [refused] roadmap item has to point at the file that gives the "
                                "reason: %s" % body[:70])
            for path in links:
                if not os.path.exists(os.path.join(ROOT, path.split("#")[0])):
                    problems.append("the [refused] item points at %s, which is not in the "
                                    "repository" % path)
    for p in problems:
        print("PROBLEM " + p)
    print("%d roadmap item(s) read, %d tagged, %d subcommand(s) known"
          % (len([i for i in items if i.startswith("-")]),
             len([i for i in items if TAG.match(i)]), len(verbs)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
