#!/usr/bin/env python3
"""The page's asset URLs have to carry the hash of the asset they load.

GitHub Pages serves every file with `cache-control: max-age=600`, and a browser
that already has style.css or demo.js keeps it for that long. A push that
changes an asset therefore does not reach a returning reader for up to ten
minutes, and nothing in the page said which version it wanted. A stale script
against a new page is the worst kind of bug here: the page looks current and the
code behind it is yesterday's.

So each local asset is requested as `file.js?v=<first 8 hex of its SHA-256>`. A
changed file is a changed URL, which no cache can answer from yesterday. The
token is not kept by hand: this guard recomputes it from the file on disk and
fails when the page disagrees, so a commit that edits an asset without updating
its URL is red rather than quietly stale.

    python3 scripts/check_asset_versions.py
    python3 scripts/check_asset_versions.py --page /tmp/broken.html   # the self-test
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
ASSET = re.compile(r'(?:src|href)="([^"?#]+\.(?:css|js|zip))(?:\?v=([0-9a-f]*))?(?:[?#][^"]*)?"')


def digest(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:8]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE)
    # the assets are resolved against the repository, not against the page's own
    # directory, so a broken copy of the page in a temp folder is still checked
    # against the files that actually ship
    ap.add_argument("--root", default=ROOT)
    args = ap.parse_args(argv)

    if not os.path.exists(args.page):
        print("no page at %s" % args.page)
        return 1
    with open(args.page, encoding="utf-8") as fh:
        html = fh.read()

    base = args.root
    seen = 0
    problems = []
    for name, token in ASSET.findall(html):
        if name.startswith(("http://", "https://", "//", "data:")):
            continue
        path = os.path.join(base, name.split("#")[0].split("?")[0])
        if not os.path.exists(path):
            continue  # check_assets.py owns missing files; this guard owns the token
        seen += 1
        expected = digest(path)
        if not token:
            problems.append("%s is loaded with no ?v= token: a cached copy can outlive a fix" % name)
        elif token != expected:
            problems.append("%s is requested as v=%s, the file on disk hashes to %s"
                            % (name, token, expected))

    if not seen:
        print("no local .css or .js referenced by the page: this check would pass on nothing")
        return 1

    for p in problems:
        print("PROBLEM " + p)
    print("%d assets, %d with a token that does not match the file" % (seen, len(problems)))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
