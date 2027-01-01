#!/usr/bin/env python3
"""Land a change through this lane's gate, not just through the push script.

commit.sh pushes. It does not run the guard suite, so a change that breaks a guard
reaches CI - and a reader - before it reaches the person who made it. This runs the
lane's gate first (scripts/land.json names it), refuses on any failure, and only
then pushes.

    python3 scripts/land.py "message" --dry-run        # gate only, nothing pushed
    python3 scripts/land.py "message"                  # gate, then commit and push
    python3 scripts/land.py "message" --skip check_cli_memory "runs on CI only"

A skipped guard has to be named with a reason in scripts/land_skip.json, and the
run prints every skip it honoured: a gate that quietly runs less than it says is
the fault this exists to prevent.

Exit codes: 0 landed or dry-run passed, 1 refused (a guard failed), 2 usage.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import quiet_git  # noqa: E402  (the environment every git command runs with, children included)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "land.json")
FAIL_LINE = re.compile(r"^FAIL\s+(.+?)\s*$")


def resolve(value: str) -> str:
    """A config value with $VARS expanded from the environment, empty if unset."""
    if not isinstance(value, str):
        return value
    out = os.path.expandvars(value)
    return "" if out.startswith("$") else out


PLACEHOLDERS = {"-", "wip", "tmp", "temp", "test", "probe", "fix", "update", "changes", "asdf"}


def message_problem(message: str) -> str:
    """Why this message is not one to put on a public repository, or "" if it is.

    The identity fields were read back and the subject line was not, which is how this lane
    published a commit called "-" and had to rewrite it. The subject is checked here, before the
    gate runs, so the answer is a refusal rather than a force-push.
    """
    subject = (message.strip().splitlines() or [""])[0].strip()
    if not subject:
        return "the commit message is empty"
    if subject.lower() in PLACEHOLDERS:
        return "the commit message %r is a placeholder" % subject
    if len(subject) < 10 or " " not in subject:
        return ("the commit message %r is not a sentence: a reader of the log needs to know what "
                "changed" % subject)
    return ""


def load(path: str) -> dict:
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def environment(cfg: dict) -> dict:
    env = quiet_git.env()
    for key, value in (cfg.get("gate_env") or {}).items():
        resolved = resolve(value)
        if key == "DASTAVEJ_PYTHON" and not resolved:
            resolved = sys.executable
        if resolved:
            env[key] = resolved
        else:
            env.pop(key, None)
    return env


def quiet_clone() -> str:
    """gc.auto=0 and maintenance.auto=false in this clone, as a backstop to the environment.

    quiet_git.env() covers every git command this landing and its guards start, children
    included. A clone somebody runs by hand has no such environment, so the config carries the
    same two settings - and the values are read back, because a setting that was not written is
    a landing that can read a pack while a repack writes it, which leaves a repository that
    looks fine until it does not. Returns the line to print, or "" when the clone cannot be
    configured.
    """
    for key, value in quiet_git.QUIET:
        done = subprocess.run(["git", "config", key, value], cwd=ROOT, capture_output=True,
                              text=True, env=quiet_git.env())
        if done.returncode != 0:
            print("REFUSED: could not write %s into this clone: %s"
                  % (key, (done.stderr or "").strip()), file=sys.stderr)
            return ""
    read = {}
    for key, _ in quiet_git.QUIET:
        done = subprocess.run(["git", "config", "--get", key], cwd=ROOT, capture_output=True,
                              text=True, env=quiet_git.env())
        read[key] = done.stdout.strip()
    wrong = ["%s=%r" % (k, v) for k, v in read.items() if v != dict(quiet_git.QUIET)[k]]
    if wrong:
        print("REFUSED: this clone did not keep the quiet-git settings (%s), so a landing here can "
              "read a pack while a repack writes it" % ", ".join(wrong), file=sys.stderr)
        return ""
    return "background repack off in this clone: " + ", ".join(
        "%s=%s" % (k, v) for k, v in sorted(read.items()))


def skipped(cfg: dict) -> dict:
    path = cfg.get("skip_file")
    if not path:
        return {}
    full = os.path.join(ROOT, path)
    if not os.path.exists(full):
        return {}
    return load(full)


def gate(cfg: dict, env: dict) -> tuple:
    command = [resolve(part) or part for part in cfg["gate"]]
    # an unset $DASTAVEJ_PYTHON resolves to the literal name, so check for the $ rather than for an
    # empty string: running "$DASTAVEJ_PYTHON" gives a PermissionError, not a gate
    if command[0].startswith("$") or command[0] in ("", "python3"):
        command[0] = sys.executable
    proc = subprocess.run(command, cwd=ROOT, capture_output=True, text=True, env=env)
    output = (proc.stdout or "") + (proc.stderr or "")
    failed = [m.group(1) for m in (FAIL_LINE.match(line) for line in output.splitlines()) if m]
    return proc.returncode, failed, output


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("message", help="the commit message")
    ap.add_argument("paths", nargs="*", help="paths to stage before the gate runs")
    ap.add_argument("--dry-run", action="store_true", help="run the gate and stop")
    ap.add_argument("--skip", action="append", default=[], metavar="GUARD",
                    help="skip a guard, which must carry a reason in land_skip.json")
    ap.add_argument("--timeout", type=int, default=0)
    args = ap.parse_args(argv)

    if args.paths:
        staged = subprocess.run(["git", "add", "--"] + args.paths, cwd=ROOT, capture_output=True,
                                text=True, env=quiet_git.env())
        if staged.returncode != 0:
            print("REFUSED: could not stage %s: %s" % (args.paths, (staged.stderr or "").strip()),
                  file=sys.stderr)
            return 2

        # git's stat cache calls a file unmodified when its size and whole-second mtime match the
        # index entry, and a renderer that rewrote a page moments before the gate is exactly that
        # case: check_staged then compares the disk with a blob git never updated and fails on a
        # file git reports as clean, which is how two landings here were refused over README.md.
        # Pin each listed path to the bytes on disk, with the mode git already has for it, so the
        # gate and the commit read the same file.
        for path in args.paths:
            blob = subprocess.run(["git", "hash-object", "-w", "--", path], cwd=ROOT,
                                  capture_output=True, text=True, env=quiet_git.env())
            if blob.returncode != 0:
                print("REFUSED: could not hash %s: %s" % (path, (blob.stderr or "").strip()),
                      file=sys.stderr)
                return 2
            listed = subprocess.run(["git", "ls-files", "-s", "--", path], cwd=ROOT,
                                    capture_output=True, text=True, env=quiet_git.env())
            mode = listed.stdout.split()[0] if listed.stdout.strip() else "100644"
            pinned = subprocess.run(["git", "update-index", "--cacheinfo",
                                     "%s,%s,%s" % (mode, blob.stdout.strip(), path)],
                                    cwd=ROOT, capture_output=True, text=True, env=quiet_git.env())
            if pinned.returncode != 0:
                print("REFUSED: could not pin %s to the bytes on disk: %s"
                      % (path, (pinned.stderr or "").strip()), file=sys.stderr)
                return 2

    message = args.message
    if message == "-":
        # the same convention commit.sh uses: "-" means the message is on stdin. Without this,
        # `land.py - < msg` commits a message that is literally "-", which is how this lane
        # published one.
        message = sys.stdin.read()
        if not message.strip():
            print("REFUSED: the message on stdin is empty", file=sys.stderr)
            return 2

    problem = message_problem(message)
    if problem:
        print("REFUSED: %s" % problem, file=sys.stderr)
        return 2

    cfg = load(CONFIG)
    quiet = quiet_clone()
    if not quiet:
        return 3
    print("land: " + quiet)
    env = environment(cfg)
    print("land: gate %s" % " ".join(cfg["gate"]))
    print("land: python %s" % env.get("DASTAVEJ_PYTHON", "(unset)"))
    print("land: cli    %s" % (env.get("DASTAVEJ_CLI") or "(unset)"))

    declared = skipped(cfg)
    for guard in args.skip:
        if guard not in declared:
            print("REFUSED: --skip %s has no reason in %s" % (guard, cfg.get("skip_file")),
                  file=sys.stderr)
            return 2
    for guard, reason in declared.items():
        print("land: skipping %s - %s" % (guard, reason))

    code, failed, output = gate(cfg, env)
    if code != 0:
        for line in output.splitlines():
            if line.startswith(("FAIL", "PROBLEM", "REFUSED")):
                print("  " + line, file=sys.stderr)
        names = ", ".join(failed) if failed else "the gate exited %d" % code
        print("REFUSED: %d guard(s) failed: %s" % (len(failed) or 1, names), file=sys.stderr)
        return 1
    tail = [line for line in output.splitlines() if "checks ran" in line or "all guards pass" in line]
    for line in tail:
        print("land: " + line.strip())

    if args.dry_run:
        print("land: dry run, nothing committed or pushed")
        return 0

    command = [resolve(part) or part for part in cfg["push"]]
    if command[0].startswith("$"):
        print("REFUSED: the push command's first word is unset in the environment", file=sys.stderr)
        return 2
    done = subprocess.run(command, cwd=ROOT, input=message, text=True, env=env)
    if done.returncode != 0:
        print("land: the push failed with %d; the gate had passed" % done.returncode, file=sys.stderr)
        return done.returncode
    print("land: pushed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
