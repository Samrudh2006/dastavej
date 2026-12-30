#!/usr/bin/env python3
"""Rewrite the page's asset URLs to carry the current hash of each asset.

Run this after editing style.css, app.js, demo.js, mech.js or a download, then commit both
files together. scripts/check_asset_versions.py is what makes forgetting it a red
build rather than a page that serves yesterday's script to a returning reader.

    python3 scripts/stamp_assets.py          # rewrite index.html in place
    python3 scripts/stamp_assets.py --check   # say what is stale, change nothing
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAGE = os.path.join(ROOT, "index.html")
REF = re.compile(r'((?:src|href)=")([^"?#]+\.(?:css|js|zip))(?:\?v=[0-9a-f]*)?(")')


def digest(path: str) -> str:
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:8]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--page", default=PAGE)
    ap.add_argument("--check", action="store_true", help="report stale tokens, write nothing")
    args = ap.parse_args(argv)

    with open(args.page, encoding="utf-8") as fh:
        html = fh.read()

    stale = []

    def replace(match):
        lead, name, tail = match.groups()
        if name.startswith(("http://", "https://", "//", "data:")):
            return match.group(0)
        path = os.path.join(ROOT, name)
        if not os.path.exists(path):
            return match.group(0)
        token = digest(path)
        if match.group(0) != "%s%s?v=%s%s" % (lead, name, token, tail):
            stale.append(name)
        return "%s%s?v=%s%s" % (lead, name, token, tail)

    updated = REF.sub(replace, html)
    if args.check:
        for name in stale:
            print("stale %s" % name)
        print("%d asset URL(s) would change" % len(stale))
        return 1 if stale else 0
    if updated != html:
        with atomic_io.writing(args.page) as fh:
            fh.write(updated)
    print("%d asset URL(s) restamped" % len(stale))
    return 0


if __name__ == "__main__":
    sys.exit(main())
