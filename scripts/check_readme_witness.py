#!/usr/bin/env python3
"""Run the witness commands the README tells a reader to run.

The README says an independent witness is one command per line: keygen, witness, verify. Nobody
ran those three lines as written. They are copy, and copy about a security procedure is the kind
that goes wrong quietly: a renamed flag, a missing argument, and the reader's first attempt fails
on their machine while the page still promises it works.

So this takes the block out of the README, makes a case to point it at, and runs the commands as
written, with only the two paths replaced - the seed's and the case's - because a guard cannot
write to a reader's home directory. If the flags or the order change and stop working, this fails.

    python3 scripts/check_readme_witness.py
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "dastavej.py")


def read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def main() -> int:
    readme = read(os.path.join(ROOT, "README.md"))
    heading = readme.find("**A witness that is actually independent.**")
    if heading < 0:
        print("PROBLEM README.md no longer has the independent-witness section")
        return 1
    block = re.search(r"```bash\n(.*?)```", readme[heading:], re.S)
    if not block:
        print("PROBLEM the witness section has no bash block to run")
        return 1
    commands = [line.strip() for line in block.group(1).splitlines()
                if line.strip() and not line.strip().startswith("#")]
    if len(commands) < 3:
        print("PROBLEM the witness block has %d command(s), expected keygen, witness and verify" % len(commands))
        return 1

    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        case = os.path.join(tmp, "my-case")
        seed = os.path.join(tmp, "my-witness.seed")
        subprocess.run([sys.executable, CLI, "init", case, "--case-id", "readme-witness"],
                       check=True, capture_output=True)
        exhibit = os.path.join(tmp, "exhibit-a.txt")
        with open(exhibit, "w", encoding="utf-8") as fh:
            fh.write("exhibit a\n")
        subprocess.run([sys.executable, CLI, "add", case, exhibit], check=True, capture_output=True)
        subprocess.run([sys.executable, CLI, "seal", case], check=True, capture_output=True)

        for raw in commands:
            line = raw.replace("~/my-witness.seed", seed).replace("my-case", case)
            if "dastavej.py" not in line:
                problems.append("a line in the witness block is not a dastavej.py command: " + raw)
                continue
            parts = shlex.split(line, comments=True)
            if not parts:
                continue
            if parts[0] in ("python3", "python"):
                parts = parts[1:]
            result = subprocess.run([sys.executable] + parts, capture_output=True, text=True)
            if result.returncode != 0:
                problems.append("`%s` exits %d: %s" % (raw, result.returncode,
                                                       (result.stderr or result.stdout).strip()[:200]))
            elif " verify " in " " + line + " " and "witness record: verified" not in result.stdout:
                # a verify of a path that is not there can still exit 0 with a finding, so the
                # documented verify line has to say what the section promises it says
                problems.append("the documented verify line does not print a verified witness record: "
                                + result.stdout.strip()[:200])
        if not problems:
            final = subprocess.run([sys.executable, CLI, "verify", case], capture_output=True, text=True)
            if "witness record: verified" not in final.stdout:
                problems.append("after the documented commands the case does not report a verified witness: "
                                + final.stdout.strip()[:200])

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        return 1
    print("the %d commands in the README's witness block run as written and leave a verified witness record"
          % len(commands))
    return 0


if __name__ == "__main__":
    sys.exit(main())
