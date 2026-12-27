#!/usr/bin/env python3
"""A case sealed in a browser tab has to verify with the tool itself.

The page at the project's URL seals whatever files the reader hands it, in the
browser, and hands the case back as a folder. That is only worth something if
the command-line tool accepts the result: a second implementation of the same
scheme is a claim until something checks it.

bench/web-case/ is such a case, unzipped exactly as the page produced it: the
manifest, the seal and two artefacts, sealed by the page in Chrome and committed
without being touched. This check does three things:

1. dastavej.verify() on it reports intact with no findings.
2. The entries carry exactly the keys the tool writes, so the page cannot drift
   into its own layout and still pass.
3. The seal's manifest_sha256 is the hash of the manifest bytes, and the seal is
   unsigned - which is what the page can do without a key, and is said out loud
   rather than left to be assumed.

It also proves it can fail: the same case, with one byte changed in a copy, must
come back altered with DSV-001.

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
# what dastavej.cmd_add writes into every manifest entry
ENTRY_KEYS = {"seq", "artefact", "source", "sha256", "size", "added_at", "prev", "entry_hash"}


def read(path, mode="r"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8"})) as fh:
        return fh.read()


def main() -> int:
    problems = []
    for name in ("case.json", "manifest.jsonl", "seal.json"):
        if not os.path.exists(os.path.join(CASE, name)):
            print("MISSING bench/web-case/%s: there is no browser-sealed case to check" % name)
            return 1

    entries = dastavej.read_manifest(CASE)
    seal = json.loads(read(os.path.join(CASE, "seal.json")))
    if not entries:
        print("bench/web-case/manifest.jsonl holds no entries")
        return 1

    # 1. the tool's own verify accepts the page's case
    report = dastavej.verify(CASE)
    if report["verdict"] != "intact" or report["counts"]["findings"]:
        problems.append("dastavej.verify says %s with %d finding(s) on the browser-sealed case: %s"
                        % (report["verdict"], report["counts"]["findings"],
                           [f["check"] for f in report["findings"]]))

    # 2. the layout is the tool's, key for key
    for entry in entries:
        if set(entry) != ENTRY_KEYS:
            problems.append("entry %s carries %s, the tool writes %s"
                            % (entry.get("seq"), sorted(entry), sorted(ENTRY_KEYS)))
            break

    # 3. the seal covers the manifest bytes, and says what it is
    manifest_sha = hashlib.sha256(read(os.path.join(CASE, "manifest.jsonl"), "rb")).hexdigest()
    if seal.get("manifest_sha256") != manifest_sha:
        problems.append("seal manifest_sha256 %s, the manifest hashes to %s"
                        % (str(seal.get("manifest_sha256"))[:16], manifest_sha[:16]))
    if seal.get("root") != entries[-1]["entry_hash"]:
        problems.append("seal root is not the last entry's hash")
    if seal.get("signature"):
        problems.append("the committed case carries a signature, but the page has no key to sign with")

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
    print("%d entries in the browser-sealed case, verify %s, %d findings, root %s, unsigned as the page can only be"
          % (len(entries), report["verdict"], report["counts"]["findings"], seal.get("root", "")[:16]))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
