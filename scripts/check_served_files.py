#!/usr/bin/env python3
"""Every path the page fetches at runtime is served, checked over HTTP and not from the tree.

A check that reads the repository cannot see a hosting rule. On 1 January 2027 gumpu's Use now
fetched `data/index/_techniques.json`: committed, present, hashed in the build record, and 404
on the served site, because GitHub Pages runs Jekyll and Jekyll excludes every path beginning
with an underscore. Every check on the tree passed and the control was broken for as long as it
had existed. "The file is in the commit" and "the server hands the file over" are two facts,
and only the second one is the page working.

So this reads the paths the page actually fetches and asks the deployed site for each one:

    python3 scripts/check_served_files.py                      # against the served site
    python3 scripts/check_served_files.py --url http://127.0.0.1:8765/
    python3 scripts/check_served_files.py --list                # the paths, for the gate

`--list` exists for `check_runtime_fetches.py`, which fails when the page fetches a path this
file does not name: a fetch nobody verifies is exactly the gumpu fault waiting to happen again.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request

ROOT = "."
PAGE = "index.html"
SCRIPTS = ("app.js", "demo.js", "mech.js", "hero.js")
URL = "https://samrudh2006.github.io/dastavej/"

# Every path the page asks the server for at runtime: the build record, the three files it
# renders from, and the two cases it offers for download. The case files inside a dropped
# folder (case.json, manifest.json, seal.json, witness.json) are the reader's own bytes and
# never touch this server, so they are not here.
SERVED = [
    "build.json",
    "results/checks-index.json",
    "results/measurement.json",
    "results/sample-verify.json",
    "docs/downloads/phish-case.zip",
    "docs/downloads/web-case.zip",
]

FETCH = re.compile(r"""fetch\(\s*["']([^"'?]+)""")
# A fetch whose URL is a variable is invisible to the regex above - app.js fetches its three
# files through load(id, url) - so any path-shaped literal in the scripts counts as a candidate.
# A bare file name (case.json, manifest.json, witness.json) is a file inside the reader's own
# dropped folder and never reaches this server, which is why a served path has a slash in it.
PATHISH = re.compile(r"""["']((?:[\w.-]+/)+[\w.-]+\.(?:json|zip)|build\.json)["']""")


def fetched() -> list:
    """Every path the page's scripts fetch, in order, without duplicates."""
    seen = []
    for name in (PAGE,) + SCRIPTS:
        try:
            with open(name, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            continue
        for path in FETCH.findall(text) + PATHISH.findall(text):
            if path.startswith("http") or path.startswith("data:") or path.startswith("docs/img/"):
                continue
            if path not in seen:
                seen.append(path)
    return seen


def get(url: str) -> tuple:
    request = urllib.request.Request(url + ("&" if "?" in url else "?") + "cb=" +
                                     hashlib.sha1(url.encode()).hexdigest()[:8],
                                     headers={"User-Agent": "dastavej-served-files"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except Exception as exc:                                   # noqa: BLE001 - the message is the finding
        return 0, str(exc).encode()


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=URL)
    parser.add_argument("--list", action="store_true", help="print the paths this file verifies")
    args = parser.parse_args(argv)

    if args.list:
        for path in SERVED:
            print(path)
        return 0

    problems = []
    checked = 0
    for path in SERVED:
        status, body = get(args.url + path)
        checked += 1
        if status != 200:
            problems.append("%s answers %s from %s" % (path, status or "no response", args.url))
            continue
        if path.endswith(".json"):
            try:
                json.loads(body.decode("utf-8"))
            except (ValueError, UnicodeDecodeError) as exc:
                problems.append("%s answers 200 and is not JSON: %s" % (path, exc))
    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s): the page fetches a path the server does not hand over" % len(problems))
        return 1
    # The scope is in the sentence: this asks whether the paths a page fetches are served, and a
    # page the site has never deployed still answers 200 for every one of them. served_build.py
    # answers the other question, comparing the served page with a commit.
    print("%d runtime path(s) answer 200 from %s, and the JSON ones parse; this does not check "
          "whether the deploy is current, only that these paths are served" % (checked, args.url))
    return 0


if __name__ == "__main__":
    sys.exit(main())
