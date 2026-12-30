#!/usr/bin/env bash
# Commit as the repository's owner, with the identity set here instead of typed.
#
#   scripts/commit.sh -m "message"
#   scripts/commit.sh -F /tmp/message.txt
#
# Why this exists: every git command in this environment runs with core.hooksPath=/dev/null, and a
# command-line config beats .git/config, so the pre-commit hook never runs here. That leaves the
# commit identity to whatever the person typing remembers, which is how a committer-name typo
# reaches a remote. This sets GIT_AUTHOR_NAME, GIT_AUTHOR_EMAIL, GIT_COMMITTER_NAME and
# GIT_COMMITTER_EMAIL itself, refuses if the repository's configured identity is somebody else (a
# commit made without this script would use that one), runs the same staged-file check the hook
# runs, commits, and reads the commit back to prove what landed.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT" || exit 2

NAME="Venkata Satya Samrudh Dwivedula"
EMAIL="samrudhdwivedula12@gmail.com"

if [ $# -eq 0 ]; then sed -n '2,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi

configured_name=$(git config --get user.name || true)
configured_email=$(git config --get user.email || true)
if [ "$configured_name" != "$NAME" ] || [ "$configured_email" != "$EMAIL" ]; then
  echo "commit.sh: this repository is configured to commit as \"$configured_name <$configured_email>\"," >&2
  echo "           which is not \"$NAME <$EMAIL>\". A commit made here without this script would" >&2
  echo "           carry that name. Fix it with:" >&2
  echo "             git config user.name \"$NAME\" && git config user.email \"$EMAIL\"" >&2
  exit 1
fi

if [ -z "$(git diff --cached --name-only)" ]; then
  echo "commit.sh: nothing is staged, so there is nothing to commit" >&2
  exit 2
fi

# the same check the hook runs, run here because the hook does not run here
python3 scripts/check_staged.py --intends-all || exit $?

export GIT_AUTHOR_NAME="$NAME" GIT_AUTHOR_EMAIL="$EMAIL"
export GIT_COMMITTER_NAME="$NAME" GIT_COMMITTER_EMAIL="$EMAIL"

# the hook is opt-in here: GIT_CONFIG_PARAMETERS sets core.hooksPath=/dev/null and a later -c
# beats it, so this is the one place that turns .githooks back on for the commit itself
git -c core.hooksPath=.githooks commit "$@" || exit $?

# read it back: the four fields are the claim, and a commit that does not match it is not this one
# read back one field at a time: a name has spaces in it, so splitting a single
# "name <email>" line on whitespace reads the name as two fields
an=$(git log -1 --format='%an'); ae=$(git log -1 --format='%ae')
cn=$(git log -1 --format='%cn'); ce=$(git log -1 --format='%ce')
if [ "$an|$ae" != "$NAME|$EMAIL" ] || [ "$cn|$ce" != "$NAME|$EMAIL" ]; then
  echo "commit.sh: the commit that landed carries \"$an <$ae>\" authored, \"$cn <$ce>\" committed" >&2
  exit 1
fi
echo "committed $(git rev-parse --short HEAD): $an <$ae>"
