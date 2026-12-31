#!/usr/bin/env python3
"""Every recent commit must be his, as author and as committer.

    python3 scripts/check_commit_identity.py [count]

Every commit is read unless a count is given: a window that stops short of the
session it is protecting reports a number that reads like coverage.

Exits 3 when git cannot resolve an identity at all, rather than skipping: an
unresolvable identity is exactly the case that produces a bad commit, and "I could
not look" is not the same verdict as "it is wrong".
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

ALLOWED_NAMES = {"Venkata Satya Samrudh Dwivedula", "Samrudh2006"}
# Four commits from 29 December 2026 carry his name at a non-GitHub address, from a
# commit run that passed -c user.name/-c user.email over a correct clone config. They
# are his commits with a wrong address, not agent commits, and main's decision was to
# leave them rather than rewrite pushed history. Named by SHA so anything new is still
# red: an allowance by pattern would hide the next one.
KNOWN_WRONG_ADDRESS = {"e28b05d", "b492b36", "0fa8991", "48eb8a6"}
ALLOWED_EMAIL = "samrudhdwivedula12@gmail.com"
BOT_COMMITTER = ("GitHub", "noreply@github.com")
BAD = re.compile(r"instinct|copilot|agent@|\[bot\]|dependabot|github-actions", re.I)


def shallow_clone(root: str = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))) -> bool:
    """Whether this clone has a truncated history.

    A guard that reads history has to know when it cannot see it. On 2026-12-31 four lanes
    found a checkout at the default depth running this kind of check: it read one commit and
    printed a green line, which is a true number and a false claim.
    """
    out = subprocess.run(["git", "-C", root, "rev-parse", "--is-shallow-repository"],
                         capture_output=True, text=True)
    return out.stdout.strip() == "true"


def main() -> int:
    # No window by default: a fixed 30 meant tonight's earliest commits fell out of
    # the guard's view while it still printed a count that looked like coverage. Pass
    # a number to read only the most recent ones.
    count = int(sys.argv[1]) if len(sys.argv) > 1 else None
    if shallow_clone():
        print("REFUSED: this clone is shallow, so the history this check reads is a window of "
              "it. A shallow clone answers with the commits it has and reads green while "
              "seeing one. Fetch the full history - actions/checkout with fetch-depth: 0, or "
              "git fetch --unshallow - and run again.", file=sys.stderr)
        return 3
    argv = ["git", "log", "--format=%an\t%ae\t%cn\t%ce\t%h"]
    if count is not None:
        argv[3:3] = ["-n", str(count)]
    try:
        out = subprocess.run(argv, capture_output=True, text=True, check=True).stdout
    except Exception as exc:
        # exit 3: the question could not be asked. Calling an unreadable history a wrong identity
        # would be a false accusation, and a caller that retries has to be able to tell the two apart.
        print("cannot read git history: %s" % exc)
        return 3
    rows = [line.split("\t") for line in out.strip().splitlines() if line.strip()]
    if not rows:
        print("no commits read: the guard would pass on nothing")
        return 1
    bad = []
    for an, ae, cn, ce, sha in rows:
        if sha in KNOWN_WRONG_ADDRESS:
            continue
        if an not in ALLOWED_NAMES or ae != ALLOWED_EMAIL:
            bad.append("%s author %s <%s>" % (sha, an, ae))
        if (cn, ce) != BOT_COMMITTER and (cn not in ALLOWED_NAMES or ce != ALLOWED_EMAIL):
            bad.append("%s committer %s <%s>" % (sha, cn, ce))
        for field in (an, ae, cn, ce):
            if BAD.search(field):
                bad.append("%s carries an agent or bot name: %s" % (sha, field))
    for b in bad:
        print("BAD " + b)
    if bad:
        # NOT "no identity is configured": in this environment a clone with no local identity
        # inherits `Instinct Agent <agent@instinct.com>` from /etc/gitconfig, so the machine does
        # answer and its answer is the agent. A refusal that said "nothing is configured" would
        # misdescribe the state, and this file's job is to describe it. /etc/gitconfig also carries
        # core.hooksPath=/dev/null through GIT_CONFIG_PARAMETERS, so no hook runs either: the
        # identity has to be pinned where the commit happens, not only in .git/config.
        print("a commit made in this clone now would carry the identity above, not his. Fix it in the")
        print("clone, or pin it for the command (the environment wins over every config file):")
        print("  git config user.name '%s'" % sorted(ALLOWED_NAMES)[0])
        print("  git config user.email '%s'" % ALLOWED_EMAIL)
        print("  GIT_AUTHOR_NAME=... GIT_AUTHOR_EMAIL=... GIT_COMMITTER_NAME=... "
              "GIT_COMMITTER_EMAIL=... git commit ...")
        print("  git commit --amend --reset-author --no-edit")
    print("%d commits read, %d with a wrong identity" % (len(rows), len(bad)))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
