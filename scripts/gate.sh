#!/usr/bin/env bash
# The repository's gate, as one command that keeps its own exit code.
#
#   scripts/gate.sh                     # one run, exactly what CI runs; exit code is check_all's
#   scripts/gate.sh --log /tmp/gate.log # same, with the log somewhere you can tail -f
#   scripts/gate.sh --batch 60          # for a shell with a hard timeout: one batch, then continue
#
# Why this exists: `check_all.py | tail` takes its exit status from tail, so a failing gate looks
# like a success and a red commit goes through. The runner's output is redirected to a file, never
# piped, and its status is captured on the line after it runs.
#
# --batch N runs the gate under `timeout N`. If the timeout fires, the guards that already went
# green are recorded in the state file and the next invocation resumes after them; exit 75 means
# "batch ended, run it again". Any other status is the gate's own, and the first non-zero one is
# what this script exits with: a guard that fails stops the run and its code is the answer.
set -uo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
PY=${DASTAVEJ_PYTHON:-python3}
LOG=${DASTAVEJ_GATE_LOG:-${TMPDIR:-/tmp}/dastavej-gate.log}
BATCH=0
STATE=""

while [ $# -gt 0 ]; do
  case "$1" in
    --log) LOG=$2; shift 2 ;;
    --batch) BATCH=$2; shift 2 ;;
    --state) STATE=$2; shift 2 ;;
    -h|--help) sed -n '2,20p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "gate.sh: unknown argument $1" >&2; exit 2 ;;
  esac
done

if [ -z "$STATE" ] && [ "$BATCH" != "0" ]; then
  STATE=$(mktemp -t dastavej-gate-state-XXXXXX)
fi

cd "$ROOT" || exit 3  # cannot even start: not a usage error

run_gate() {
  if [ -n "$STATE" ]; then
    "$PY" scripts/check_all.py --state "$STATE" >>"$LOG" 2>&1
  else
    "$PY" scripts/check_all.py >>"$LOG" 2>&1
  fi
  return $?
}

if [ "$BATCH" = "0" ]; then
  : >"$LOG"
  run_gate
  rc=$?
  echo "gate: exit $rc, log $LOG"
  exit $rc
fi

if [ ! -s "$STATE" ]; then : >"$LOG"; else echo "gate: resuming, log $LOG" >>"$LOG"; fi
timeout "$BATCH" "$PY" scripts/check_all.py --state "$STATE" >>"$LOG" 2>&1
rc=$?
if [ "$rc" = "124" ]; then
  echo "gate: batch ended after ${BATCH}s, guards so far in $STATE - run gate.sh again to continue"
  exit 75
fi
echo "gate: exit $rc, log $LOG"
exit "$rc"
