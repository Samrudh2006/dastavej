#!/usr/bin/env bash
# Commit as the repository's owner, with the identity set here instead of typed.
#
#   scripts/commit.sh -m "message"
#   scripts/commit.sh -F /tmp/message.txt
#   scripts/commit.sh --push -m "message"     # commit, push, and confirm the sha reached origin
#
# Two ways a landing goes wrong that this script is now shaped around. A commit that cannot be
# pushed is a commit on disk that is not on the remote, which is a worse state than no commit at
# all: the tree looks landed and nothing is. So it proves it can WRITE before staging anything -
# `git push --dry-run`, not `git ls-remote`, because a read of a public repository needs no
# credential and passes with none. And after a push it reads the remote's sha back rather than
# trusting the push's exit status.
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
cd "$ROOT" || exit 3  # cannot even start: not a usage error

NAME="Venkata Satya Samrudh Dwivedula"
EMAIL="samrudhdwivedula12@gmail.com"

PUSH=0
PREFLIGHT=1
while [ $# -gt 0 ]; do
  case "$1" in
    --push) PUSH=1; shift ;;
    --no-preflight) PREFLIGHT=0; shift ;;
    *) break ;;
  esac
done

if [ $# -eq 0 ]; then sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2; fi

# The branch is named once here. Every push and every read below names it: `git push origin HEAD`
# pushes a ref literally called HEAD, which the remote rejects ("Did you mean to create a new
# branch by pushing to 'HEAD:refs/heads/HEAD'?"), so the preflight refused every commit in a
# clone whose credential and fast-forward state were both fine. Measured 2 Jan 2027.
branch=$(git rev-parse --abbrev-ref HEAD)
# A detached HEAD has no branch to push to, and `git push origin HEAD:HEAD` produces a hint about
# "HEAD:refs/heads/HEAD" that reads like a credential problem. Say what it is instead.
if [ "$branch" = "HEAD" ]; then
  echo "commit.sh: this clone is on a detached HEAD, so there is no branch to push to." >&2
  echo "           Check out the branch you mean first: git switch main" >&2
  exit 1
fi

if [ "$PREFLIGHT" = "1" ]; then
  # a dry-run push proves the credential, not that the push will be accepted: it is rejected as a
  # non-fast-forward if origin has moved, and that rejection arrives AFTER the commit exists. On
  # 2026-12-31 a commit landed from another lane between commit and push for exactly this reason.
  if ! git fetch -q origin 2>&1; then
    echo "commit.sh: could not fetch origin, so this clone cannot tell whether the remote has moved" >&2
    exit 1
  fi
  if git rev-parse --verify -q "origin/$branch" >/dev/null; then
    if ! git merge-base --is-ancestor "origin/$branch" HEAD; then
      echo "commit.sh: origin/$branch has commits this clone does not, so a commit here would be" >&2
      echo "           rejected as a non-fast-forward after it existed. Rebase first:" >&2
      echo "             git rebase origin/$branch" >&2
      exit 1
    fi
  fi
  if ! dry=$(git push --dry-run origin "HEAD:$branch" 2>&1); then
    echo "commit.sh: this clone cannot push to origin, so committing now would leave a commit that" >&2
    echo "           is not on the remote. git said:" >&2
    printf '%s\n' "$dry" | tail -3 | sed 's/^/             /' >&2
    echo "           Fix the credential first, or pass --no-preflight to commit offline on purpose." >&2
    exit 1
  fi
fi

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
# The lane stages; this line is what makes that staging true. git add skips a file whose stat
# the index remembers (this box sets core.checkStat=false) and skips an assume-unchanged path
# whatever its bytes are, so check_staged can refuse work the lane did stage. index_repair
# compares the index blob with the hash of the bytes on disk and stages what differs, so a
# refusal below means the repair failed rather than that the lane should run this again.
python3 scripts/index_repair.py || exit $?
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
sha=$(git rev-parse HEAD)
echo "committed ${sha:0:7}: $an <$ae>"

if [ "$PUSH" = "1" ]; then
  if ! git push origin "HEAD:$branch"; then
    # the commit exists and the push did not. Say that, with the sha, instead of exiting like a run
    # that produced nothing: a refusal that is not true makes the next run do the work twice.
    echo "commit.sh: the commit exists on this clone only - ${sha:0:7} - and the push failed above." >&2
    echo "           origin has not got it. Re-run the push; do not re-commit." >&2
    exit 3
  fi
  landed=$(git ls-remote origin "refs/heads/$branch" | awk '{print $1}')
  if [ "$landed" != "$sha" ]; then
    echo "commit.sh: pushed $sha, but origin/HEAD reads $landed: the commit is not on the remote" >&2
    exit 1
  fi
  echo "pushed ${sha:0:7}, and origin/HEAD reads the same sha"
fi
