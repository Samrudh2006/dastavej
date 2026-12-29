#!/usr/bin/env python3
"""The real-data case has to stay real, and the page's three sentences about it have to stay true.

The phishing case is the one artefact here that is not ours: it is a message from a public
corpus, published under a licence that asks to be credited. Two things can go wrong that no
other guard would catch. The bytes could stop being the corpus's bytes, and the page could go
on describing an email it no longer ships. So this extracts the zip, checks the email's hash
against the hash recorded for the corpus block, verifies the case, flips one byte in a copy to
confirm the page's tamper sentence still holds and the seal root does not move, and reads the
root, the report hash, the source URL and the licence name back out of index.html.

    python3 scripts/check_phish_case.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ZIP = os.path.join(ROOT, "docs", "downloads", "phish-case.zip")
PAGE = os.path.join(ROOT, "index.html")
EMAIL = "artefacts/0001_wamu-2005-02-11.eml"
# the block this artefact was taken from, as published: phishing0.mbox, block 106, mbox framing removed
CORPUS_SHA256 = "d5b69ac49e1a262aeb79515afd2b5e2666c12f1829235dd9e0a6527ce3b1afa2"
SOURCE_URL = "monkey.org/~jose/phishing"
LICENCE = "CC-BY-4.0"
REQUIRED = {"case.json", "manifest.jsonl", "seal.json", "witness.json", EMAIL, "artefacts/0002_SOURCE.md"}
# the witness key that signed this root; its private half is deliberately not in this repository
WITNESS_PUBKEY = "679dfa4549531beb1b631d2261af416203168020cd6e649ecbae42a2ac016ba6"


def verify(path):
    result = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py"), "verify", path, "--json"],
                            capture_output=True, text=True)
    if result.returncode != 0:
        raise SystemExit("the tool refuses a case this repository ships: "
                         + (result.stderr or result.stdout)[-400:])
    return json.loads(result.stdout)


def main():
    if not os.path.exists(ZIP):
        print("no docs/downloads/phish-case.zip: the page offers a real case that is not there")
        return 1
    with open(PAGE, encoding="utf-8") as fh:
        page = fh.read()
    problems = []
    if "docs/downloads/phish-case.zip" not in page:
        problems.append("index.html no longer links the phishing case")
    for token, what in ((SOURCE_URL, "the corpus URL"), (LICENCE, "the licence name")):
        if token not in page:
            problems.append("the page does not name %s the case ships under" % what)

    with tempfile.TemporaryDirectory() as tmp:
        with zipfile.ZipFile(ZIP) as z:
            names = set(z.namelist())
            z.extractall(tmp)
        missing = REQUIRED - names
        if missing:
            problems.append("the zip has no %s" % ", ".join(sorted(missing)))
        else:
            shipped = hashlib.sha256(open(os.path.join(tmp, EMAIL), "rb").read()).hexdigest()
            if shipped != CORPUS_SHA256:
                problems.append("the shipped email is not the corpus block any more: %s..., recorded %s..."
                                % (shipped[:16], CORPUS_SHA256[:16]))

        body = verify(tmp)
        root = body["seal_root"]
        report = body["report_sha256"]
        if body["verdict"] != "intact" or body["counts"]["findings"]:
            problems.append("the shipped phishing case reports %s with %s finding(s)"
                            % (body["verdict"], body["counts"]["findings"]))

        # the witness: verified, and the key the record carries is the one this guard knows
        witness = body.get("witness") or {}
        if witness.get("status") != "verified":
            problems.append("the witness record does not verify (%s)" % (witness.get("status") or "absent"))
        try:
            record = json.load(open(os.path.join(tmp, "witness.json"), encoding="utf-8"))
        except (OSError, ValueError) as exc:
            record = {}
            problems.append("witness.json is unreadable: %s" % exc)
        if record and record.get("public_key") != WITNESS_PUBKEY:
            problems.append("witness.json carries a different public key (%s...)"
                            % str(record.get("public_key"))[:16])
        if record and record.get("root") != root:
            problems.append("witness.json signs a different root than the seal has")

        # the page's tamper sentence: one byte changes the verdict, not the seal root
        bad = os.path.join(tmp, "tampered")
        shutil.copytree(tmp, bad, ignore=shutil.ignore_patterns("tampered"))
        target = os.path.join(bad, EMAIL)
        blob = bytearray(open(target, "rb").read())
        blob[0] = ord("X") if blob[0] != ord("X") else ord("Y")
        open(target, "wb").write(blob)
        altered = verify(bad)
        rules = [f.get("check") for f in altered.get("findings", [])]
        if altered["verdict"] == "intact":
            problems.append("a flipped byte in the email still verifies as intact")
        if "DSV-001" not in rules:
            problems.append("a flipped byte in the email does not raise DSV-001 (raised %s)" % (rules or "nothing"))
        if altered["seal_root"] != root:
            problems.append("a flipped byte moved the seal root, which the page says it does not")

    # a committed seed that derives this witness's public key would let anyone re-make the signature.
    # the demo fixture's seed is published on purpose and is a different key, so compare keys, not filenames.
    sys.path.insert(0, ROOT)
    import dastavej_ed25519 as ed
    for dirpath, _dirs, files in os.walk(ROOT):
        if "/.git" in dirpath or "/node_modules" in dirpath:
            continue
        for name in files:
            if not name.endswith(".seed"):
                continue
            path = os.path.join(dirpath, name)
            try:
                seed = open(path, "rb").read()
                derived = ed.public_key(seed[:32]).hex()
            except Exception:
                continue
            if derived == WITNESS_PUBKEY:
                problems.append("a seed that re-makes this witness signature is committed at %s"
                                % os.path.relpath(path, ROOT))

    if root[:16] not in page:
        problems.append("the page does not print the root the case actually has (%s...)" % root[:16])
    if report[:16] not in page:
        problems.append("the page does not print the report hash the case actually has (%s...)" % report[:16])

    for problem in problems:
        print("PROBLEM " + problem)
    if problems:
        print("%d problem(s) with the phishing case or the page's account of it" % len(problems))
        return 1
    print("the phishing case is the corpus's bytes, verifies intact (%d artefacts, root %s..., report %s...), "
          "carries a verified witness signature, and one flipped byte raises DSV-001 without moving the root"
          % (body["artefacts"], root[:16], report[:16]))
    return 0


if __name__ == "__main__":
    sys.exit(main())
