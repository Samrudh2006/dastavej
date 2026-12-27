#!/usr/bin/env python3
"""A case sealed in a browser tab has to verify with the tool itself.

The page at the project's URL seals whatever files the reader hands it, in the
browser, and hands the case back as a folder. That is only worth something if
the command-line tool accepts the result: a second implementation of the same
scheme is a claim until something checks it.

Two cases are committed, both unzipped exactly as the page produced them:

  bench/web-case/         sealed with no passphrase: unsigned
  bench/web-case-signed/  sealed with a passphrase; bench/web-case-signed.key
                          holds that passphrase, and the page's HMAC-SHA256 is
                          checked by the tool with verify --key

For each: dastavej.verify() reports intact with no findings, the entries carry
exactly the keys the tool writes, and the seal's manifest_sha256 is the hash of
the manifest bytes. The signed case must report its signature verified with the
committed key and DSV-009 with a wrong one. The unsigned case must carry no
signature, which is what the page can do without a passphrase, said out loud
rather than assumed.

It also proves it can fail: the unsigned case, with one byte changed in a copy,
must come back altered with DSV-001.

    python3 scripts/check_web_case.py
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dastavej  # noqa: E402

CASE = os.path.join(ROOT, "bench", "web-case")
SIGNED = os.path.join(ROOT, "bench", "web-case-signed")
SIGNED_KEY = os.path.join(ROOT, "bench", "web-case-signed.key")
WRONG_KEY = b"not the key this case was sealed with"
# what dastavej.cmd_add writes into every manifest entry
ENTRY_KEYS = {"seq", "artefact", "source", "sha256", "size", "added_at", "prev", "entry_hash"}


def read(path, mode="r"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


def check_case(name: str, folder: str, key: bytes = None) -> tuple:
    """Everything both committed cases have to satisfy. Returns (problems, entries, seal)."""
    problems = []
    for required in ("case.json", "manifest.jsonl", "seal.json"):
        if not os.path.exists(os.path.join(folder, required)):
            return ["%s/%s is missing: there is no browser-sealed case to check" % (name, required)], [], {}

    entries = dastavej.read_manifest(folder)
    seal = json.loads(read(os.path.join(folder, "seal.json")))
    if not entries:
        return ["%s/manifest.jsonl holds no entries" % name], [], seal

    # 1. the tool's own verify accepts the page's case
    report = dastavej.verify(folder, key)
    if report["verdict"] != "intact" or report["counts"]["findings"]:
        problems.append("dastavej.verify says %s with %d finding(s) on %s: %s"
                        % (report["verdict"], report["counts"]["findings"], name,
                           [f["check"] for f in report["findings"]]))

    # 2. the layout is the tool's, key for key
    for entry in entries:
        if set(entry) != ENTRY_KEYS:
            problems.append("%s entry %s carries %s, the tool writes %s"
                            % (name, entry.get("seq"), sorted(entry), sorted(ENTRY_KEYS)))
            break

    # 3. the seal covers the manifest bytes
    manifest_sha = hashlib.sha256(read(os.path.join(folder, "manifest.jsonl"), "rb")).hexdigest()
    if seal.get("manifest_sha256") != manifest_sha:
        problems.append("%s seal manifest_sha256 %s, the manifest hashes to %s"
                        % (name, str(seal.get("manifest_sha256"))[:16], manifest_sha[:16]))
    if seal.get("root") != entries[-1]["entry_hash"]:
        problems.append("%s seal root is not the last entry's hash" % name)

    # 4. the signature says what it is
    if key is None:
        if seal.get("signature"):
            problems.append("%s carries a signature but was sealed without a key" % name)
    else:
        signature = seal.get("signature") or {}
        if not signature:
            problems.append("%s was sealed with a key and carries no signature" % name)
        elif report.get("seal_signature") != "verified":
            problems.append("%s seal signature is %r with the committed key"
                            % (name, report.get("seal_signature")))
        wrong = dastavej.verify(folder, WRONG_KEY)
        if not any(f["check"] == "DSV-009" for f in wrong["findings"]):
            problems.append("%s: a wrong key did not produce DSV-009" % name)
    return problems, entries, seal


def main() -> int:
    if not os.path.exists(SIGNED_KEY):
        print("MISSING bench/web-case-signed.key: the signed case has no key to check it with")
        return 1
    key = read(SIGNED_KEY, "rb")

    problems, entries, seal = check_case("bench/web-case", CASE)
    signed_problems, signed_entries, signed_seal = check_case("bench/web-case-signed", SIGNED, key)
    problems += signed_problems

    # 4. the check can fail: one changed byte in a copy has to be caught
    with tempfile.TemporaryDirectory() as tmp:
        copy = os.path.join(tmp, "case")
        shutil.copytree(CASE, copy)
        first = sorted(os.listdir(os.path.join(copy, "artefacts")))[0]
        path = os.path.join(copy, "artefacts", first)
        data = bytearray(read(path, "rb"))
        data[0] ^= 0xFF
        with open(path, "wb") as fh:
            fh.write(bytes(data))
        broken = dastavej.verify(copy)
        codes = sorted({f["check"] for f in broken["findings"]})
        if broken["verdict"] == "intact" or "DSV-001" not in codes:
            problems.append("a changed byte in the browser-sealed case was not caught: %s" % codes)

    for p in problems:
        print("PROBLEM " + p)
    print("%d entries unsigned (root %s), %d entries signed (root %s), both verify intact; "
          "a wrong key gives DSV-009 on the signed one"
          % (len(entries), seal.get("root", "")[:16], len(signed_entries), signed_seal.get("root", "")[:16]))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
