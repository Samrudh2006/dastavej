#!/usr/bin/env python3
"""Every recent commit must be his, as author and as committer.

    python3 scripts/check_commit_identity.py [count]

Fails when git cannot resolve an identity at all, rather than skipping: an
unresolvable identity is exactly the case that produces a bad commit.
"""

from __future__ import annotations

import re
import subprocess
import sys

ALLOWED_NAMES = {"Venkata Satya Samrudh Dwivedula", "Samrudh2006"}
ALLOWED_EMAIL = "samrudhdwivedula12@gmail.com"
BOT_COMMITTER = ("GitHub", "noreply@github.com")
BAD = re.compile(r"instinct|copilot|agent@|\[bot\]|dependabot|github-actions", re.I)


def main() -> int:
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 30
    try:
        out = subprocess.run(["git", "log", "-n", str(count), "--format=%an\t%ae\t%cn\t%ce\t%h"],
                             capture_output=True, text=True, check=True).stdout
    except Exception as exc:
        print("cannot read git history: %s" % exc)
        return 1
    rows = [line.split("\t") for line in out.strip().splitlines() if line.strip()]
    if not rows:
        print("no commits read: the guard would pass on nothing")
        return 1
    bad = []
    for an, ae, cn, ce, sha in rows:
        if an not in ALLOWED_NAMES or ae != ALLOWED_EMAIL:
            bad.append("%s author %s <%s>" % (sha, an, ae))
        if (cn, ce) != BOT_COMMITTER and (cn not in ALLOWED_NAMES or ce != ALLOWED_EMAIL):
            bad.append("%s committer %s <%s>" % (sha, cn, ce))
        for field in (an, ae, cn, ce):
            if BAD.search(field):
                bad.append("%s carries an agent or bot name: %s" % (sha, field))
    for b in bad:
        print("BAD " + b)
    print("%d commits read, %d with a wrong identity" % (len(rows), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
