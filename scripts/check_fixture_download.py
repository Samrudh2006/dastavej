#!/usr/bin/env python3
"""The case the page offers for download has to verify, and print what the page says.

A worked example is the cheapest way to show what a tool is for, and the easiest
thing in a repository to let rot: a fixture changes, the page keeps quoting the old
root, and the reader's first command prints something that does not match the
sentence they just read. So the zip is opened here, extracted, verified by the
tool, and the numbers the page promises are read back out of index.html and
compared with what the tool actually printed.

    python3 scripts/check_fixture_download.py
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "docs", "downloads", "web-case.zip")
PAGE = os.path.join(ROOT, "index.html")
README = os.path.join(ROOT, "README.md")
FACTS = os.path.join(ROOT, "FACTS.md")
# the first artefact the page's "change one byte" button picks (lowest path) and how it
# changes it: byte 0 xor 0xff, with the manifest left alone
FIRST_ARTEFACT = os.path.join("artefacts", "0001_notes.txt")
REQUIRED = {"case.json", "manifest.jsonl", "seal.json"}


def reports() -> tuple:
    """The two reports this guard holds the page to: the case as shipped, and the same case with
    one byte changed, extracted and verified the way this guard does it.

    A function rather than a block inside main so the harness can ask what the guard compares
    against instead of restating it.
    """
    problems = []
    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(ZIP) as z:
            names = set(z.namelist())
            z.extractall(tmp)
        missing = REQUIRED - names
        if missing:
            problems.append("the zip has no %s" % ", ".join(sorted(missing)))
        if not [n for n in names if n.startswith("artefacts/")]:
            problems.append("the zip has no artefacts")

        result = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py"),
                                 "verify", tmp, "--json"], capture_output=True, text=True)
        if result.returncode != 0:
            print("the tool refuses the case the page offers: " + (result.stderr or result.stdout)[-400:])
            return 1
        body = json.loads(result.stdout)

        # the second number the page's hero quotes is a failure it caught: the same case with
        # one byte changed, as the "change one byte" button changes it. Reproduced here so the
        # README cannot go on advertising a hash the tool stopped printing.
        tampered = os.path.join(tmp, "tampered")
        shutil.copytree(tmp, tampered)
        first = os.path.join(tampered, FIRST_ARTEFACT)
        with open(first, "r+b") as fh:
            byte = fh.read(1)
            fh.seek(0)
            fh.write(bytes([byte[0] ^ 0xFF]))
        changed = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py"),
                                  "verify", tampered, "--json"], capture_output=True, text=True)
        if changed.returncode != 0:
            print("the tool refuses the case after one byte changed: "
                  + (changed.stderr or changed.stdout)[-400:])
            return 1
        tampered_body = json.loads(changed.stdout)
    return body, tampered_body, problems


def main() -> int:
    if not os.path.exists(ZIP):
        print("no docs/downloads/web-case.zip: the page offers a download that is not there")
        return 1
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    if "docs/downloads/web-case.zip" not in page:
        print("index.html no longer links the fixture: nothing to check it against")
        return 1

    problems = []
    body, tampered_body, extraction = reports()
    problems.extend(extraction)

    if body["verdict"] != "intact" or body["counts"]["findings"]:
        problems.append("the downloaded case reports %s with %s finding(s)"
                        % (body["verdict"], body["counts"]["findings"]))

    # the numbers the page promises, read from the page itself
    root_short = body["seal_root"][:16]
    hash_short = body["report_sha256"][:16]
    if root_short not in page:
        problems.append("the page does not print the root the case actually has (%s...)" % root_short)
    if hash_short not in page:
        problems.append("the page does not print the report hash the case actually has (%s...)" % hash_short)
    if "verdict: intact" not in page:
        problems.append("the page does not tell the reader to expect verdict: intact")

    if tampered_body["verdict"] == "intact":
        problems.append("one byte changed in %s still verifies intact: the page's second button "
                        "would show a clean pass where it promises DSV-001" % FIRST_ARTEFACT)
    if not any(f.get("check") == "DSV-001" and f.get("artefact") == "0001_notes.txt"
               for f in tampered_body["findings"]):
        problems.append("one byte changed in %s does not raise DSV-001 naming it" % FIRST_ARTEFACT)
    tampered_short = tampered_body["report_sha256"][:16]

    # both hashes are quoted in the README, and the tampered one in FACTS as well. Nothing read
    # them: the page's numbers are compared live by the harness, but a prose quote moves only when
    # someone edits it, so it is the sentence that goes stale after a report-wording change.
    for path, label in ((README, "README"), (FACTS, "FACTS")):
        with open(path, encoding="utf-8") as fh:
            prose = fh.read()
        # paragraph by paragraph, and only the ones about this case: the phishing case quotes a
        # hash of its own, and that one belongs to check_phish_case.py
        for para in re.split(r"\n\s*\n", prose):
            if not re.search(r"web-case|0001_notes", para):
                continue
            for quoted in re.findall(r"report[_ ]sha256\s*`?([0-9a-f]{16})", para):
                if quoted != hash_short:
                    problems.append("%s quotes report sha256 %s..., the tool prints %s..."
                                    % (label, quoted, hash_short))
            for quoted in re.findall(r"report\s+`([0-9a-f]{16})", para):
                if quoted != tampered_short:
                    problems.append("%s quotes the tampered report %s..., the tool prints %s..."
                                    % (label, quoted, tampered_short))

    for problem in problems:
        print("PROBLEM " + problem)
    print("the offered case verifies: %d artefacts, root %s..., report %s..., and the page prints both; "
          "one byte changed gives %s... as README and FACTS quote it"
          % (body["artefacts"], root_short, hash_short, tampered_short))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
