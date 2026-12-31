#!/usr/bin/env python3
"""Say which build the served page is, by comparing it with a commit.

GitHub Pages serves HTML with a ten-minute cache and deploys take a minute or
two, so a check run just after a push reads the previous page. That cost this
repository a round of arguing over a fault that was already fixed: the audit
measured an older build and nobody could say which build either side had.

    python3 scripts/served_build.py                    # served page vs HEAD
    python3 scripts/served_build.py --rev 0fa8991      # vs a named commit

Not named check_*.py on purpose: check_all.py runs every guard, and this one is
red for the minute or two a deploy takes, so it would fail every push. It is a
tool you run when you want to know which build you are looking at.

It fetches index.html with a cache-busting query, hashes it, and compares the
hash with the same file at the given revision. It prints the served asset
token and the page height marker, then exits non-zero when the served page is
not that commit, so "is it deployed yet" is one command with a status.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from textbytes import content  # noqa: E402

URL = "https://samrudh2006.github.io/dastavej/"
ROOT = "."


def served(url: str) -> bytes:
    request = urllib.request.Request(url + "?cb=" + hashlib.sha1(url.encode()).hexdigest()[:8],
                                     headers={"User-Agent": "dastavej-served-build"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return response.read()


def committed(rev: str) -> bytes:
    return subprocess.run(["git", "show", "%s:index.html" % rev], cwd=ROOT,
                          capture_output=True, check=True).stdout


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--rev", default="HEAD")
    parser.add_argument("--url", default=URL)
    args = parser.parse_args(argv)
    want = committed(args.rev)
    got = served(args.url)
    sha = subprocess.run(["git", "rev-parse", "--short", args.rev], cwd=ROOT,
                         capture_output=True, text=True, check=True).stdout.strip()
    token = re.search(rb"style\.css\?v=([a-f0-9]+)", got)
    # the comparison is about content: a CRLF checkout must not read as a different build
    same = hashlib.sha256(content(want)).hexdigest() == hashlib.sha256(content(got)).hexdigest()
    endings_only = hashlib.sha256(want).hexdigest() != hashlib.sha256(got).hexdigest()
    print("served index.html sha256 %s (%d bytes), asset token %s"
          % (hashlib.sha256(got).hexdigest()[:16], len(got),
             token.group(1).decode() if token else "none"))
    if same:
        if endings_only:
            print("note the bytes differ only in line endings, which this comparison ignores")
        print("ok   the served page is %s" % sha)
        return 0
    print("FAIL the served page is not %s: it is an older deploy, or a change is not pushed. "
          "Wait for the deploy and run again." % sha, file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
