#!/usr/bin/env python3
"""dastavej - a case evidence packer with a chain of custody that can be checked.

Intake hashes every artefact, records it in an append-only manifest where each
entry carries the hash of the entry before it, and seals the set with one root
hash. Verification re-hashes the files, re-walks the chain and compares both to
the seal, so it reports what changed and where, including a manifest that was
edited to match changed files.

    python3 dastavej.py init cases/2026-014 --case-id 2026-014 --examiner "Samrudh Dwivedula"
    python3 dastavej.py add cases/2026-014 disk.img notes.txt
    python3 dastavej.py seal cases/2026-014
    python3 dastavej.py verify cases/2026-014
    python3 dastavej.py report cases/2026-014 --format misp --out misp.json

Exit codes: 0 intact, 1 findings at or above --fail-on, 2 usage error.
Standard library only; Windows, Linux and Termux.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import secrets
import shutil
import sys
import time

VERSION = "1.1.0"
__version__ = VERSION  # single source: packaging reads this
GENESIS = "0" * 64
FINDINGS = {
    "DSV-001": {"title": "Artefact content changed since intake", "severity": "critical"},
    "DSV-002": {"title": "Artefact missing from the case", "severity": "critical"},
    "DSV-003": {"title": "File in the case folder that the manifest does not record", "severity": "high"},
    "DSV-004": {"title": "Manifest chain broken", "severity": "critical"},
    "DSV-005": {"title": "Seal does not match the manifest", "severity": "critical"},
    "DSV-006": {"title": "Manifest bytes differ from the sealed bytes", "severity": "critical"},
    "DSV-007": {"title": "Artefact sequence out of order", "severity": "high"},
    "DSV-008": {"title": "Case is unsealed", "severity": "low"},
    "DSV-009": {"title": "Seal signature missing or wrong", "severity": "critical"},
}
SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# every field verify() reads off a manifest entry; a manifest missing one is not
# one this tool wrote, and saying so beats dying on a KeyError
ENTRY_FIELDS = ("seq", "artefact", "sha256", "size", "prev", "entry_hash")


class Malformed(Exception):
    """The case folder is not a case: say which part and stop, do not guess."""


# ---------------------------------------------------------------------------
# Case layout
# ---------------------------------------------------------------------------

def paths(case_dir):
    return {
        "case": os.path.join(case_dir, "case.json"),
        "manifest": os.path.join(case_dir, "manifest.jsonl"),
        "seal": os.path.join(case_dir, "seal.json"),
        "artefacts": os.path.join(case_dir, "artefacts"),
    }


def sha256_file(path, block=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(block), b""):
            h.update(chunk)
    return h.hexdigest()


def canonical(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def seal_body(seal) -> bytes:
    """The bytes a signature covers: the seal without its own signature block."""
    body = {k: v for k, v in seal.items() if k != "signature"}
    return canonical(body).encode()


def sign_seal(seal, key: bytes) -> dict:
    """HMAC-SHA256 over the seal body with a key the examiner holds."""
    mac = hmac.new(key, seal_body(seal), hashlib.sha256).hexdigest()
    return {
        "scheme": "hmac-sha256",
        "mac": mac,
        "key_id": hashlib.sha256(key).hexdigest()[:16],
    }


def sign_seal_public(seal, seed: bytes) -> dict:
    """Ed25519 over the seal body: anyone can check it, only the seed can make it.

    An HMAC is symmetric, so the key that verifies can also forge. This is the
    signature for a case handed to someone who must be able to check it without
    holding anything of the examiner's.
    """
    import dastavej_ed25519 as ed

    public = ed.public_key(seed)
    return {
        "scheme": "ed25519",
        "public_key": public.hex(),
        "signature": ed.sign(seal_body(seal), seed, public).hex(),
    }


def read_key_bytes(path: str, size: int, what: str):
    """A key file, as raw bytes or as hex: whichever it is, it is checked by length."""
    key = read_key(path)
    if key is None:
        return None
    stripped = b"".join(key.split())
    if len(key) != size and len(stripped) == size * 2:
        try:
            key = bytes.fromhex(stripped.decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            sys.stderr.write(f"dastavej: {path} is neither {size} raw bytes nor {size * 2} hex characters\n")
            return None
    if len(key) != size:
        sys.stderr.write(f"dastavej: {path} is {len(key)} bytes and a {what} is {size}\n")
        return None
    return key


def entry_hash(entry) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(canonical(body).encode()).hexdigest()


def read_manifest(case_dir):
    path = paths(case_dir)["manifest"]
    entries = []
    if not os.path.exists(path):
        return entries
    with open(path, "r", encoding="utf-8") as fh:
        for number, line in enumerate(fh, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                entries.append(json.loads(line))
            except json.JSONDecodeError as exc:
                raise Malformed(f"manifest.jsonl line {number} is not JSON ({exc.msg})") from None
    return entries


def check_manifest(entries):
    """Refuse a manifest that is not one this tool wrote, by naming the entry."""
    for number, entry in enumerate(entries, start=1):
        if not isinstance(entry, dict):
            raise Malformed(f"manifest.jsonl entry {number} is not a JSON object")
        missing = [field for field in ENTRY_FIELDS if field not in entry]
        if missing:
            raise Malformed(
                f"manifest.jsonl entry {number} has no {', '.join(missing)}: "
                "this is not a manifest dastavej wrote"
            )


def write_manifest(case_dir, entries):
    path = paths(case_dir)["manifest"]
    with open(path, "w", encoding="utf-8") as fh:
        for entry in entries:
            fh.write(canonical(entry) + "\n")


def read_key(path):
    """The key bytes, or None after saying why not: an empty key signs nothing."""
    try:
        with open(path, "rb") as fh:
            key = fh.read()
    except OSError as exc:
        sys.stderr.write(f"dastavej: cannot read key {path}: {exc}\n")
        return None
    if not key:
        sys.stderr.write(f"dastavej: {path} is empty, and an empty key signs nothing\n")
        return None
    return key


def read_json(path, default=None, what=None):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except json.JSONDecodeError as exc:
        raise Malformed(f"{what or os.path.basename(path)} is not JSON ({exc.msg})") from None


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_init(args):
    layout = paths(args.case_dir)
    os.makedirs(layout["artefacts"], exist_ok=True)
    if os.path.exists(layout["case"]):
        sys.stderr.write(f"dastavej: {layout['case']} already exists\n")
        return 2
    case = {
        "case_id": args.case_id or os.path.basename(os.path.abspath(args.case_dir)),
        "examiner": args.examiner or "",
        "description": args.description or "",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": f"dastavej {VERSION}",
    }
    with open(layout["case"], "w", encoding="utf-8") as fh:
        json.dump(case, fh, indent=2)
        fh.write("\n")
    print(json.dumps({"case_dir": args.case_dir, "case_id": case["case_id"], "created": True}))
    return 0


def cmd_add(args):
    layout = paths(args.case_dir)
    case = read_json(layout["case"], what="case.json")
    if not case:
        sys.stderr.write("dastavej: run init first\n")
        return 2
    entries = read_manifest(args.case_dir)
    prev = entries[-1]["entry_hash"] if entries else GENESIS
    added = []
    for source in args.files:
        if not os.path.isfile(source):
            sys.stderr.write(f"dastavej: not a file: {source}\n")
            continue
        seq = len(entries) + 1
        name = f"{seq:04d}_{os.path.basename(source)}"
        target = os.path.join(layout["artefacts"], name)
        shutil.copy2(source, target)
        digest = sha256_file(target)
        entry = {
            "seq": seq,
            "artefact": name,
            "source": os.path.abspath(source),
            "sha256": digest,
            "size": os.path.getsize(target),
            "added_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "prev": prev,
        }
        entry["entry_hash"] = entry_hash(entry)
        entries.append(entry)
        prev = entry["entry_hash"]
        added.append({"seq": seq, "artefact": name, "sha256": digest, "size": entry["size"]})
    if not added:
        sys.stderr.write("dastavej: nothing was added: no path given was a file\n")
        return 2
    write_manifest(args.case_dir, entries)
    if os.path.exists(layout["seal"]):
        sys.stderr.write("dastavej: the case was already sealed, so the seal no longer covers this "
                         "manifest: run seal again\n")
    print(json.dumps({"case_id": case["case_id"], "added": added, "count": len(entries)}, indent=2))
    return 0


def cmd_seal(args):
    layout = paths(args.case_dir)
    entries = read_manifest(args.case_dir)
    if not entries:
        sys.stderr.write("dastavej: nothing to seal\n")
        return 2
    root = entries[-1]["entry_hash"]
    with open(layout["manifest"], "rb") as fh:
        manifest_sha = hashlib.sha256(fh.read()).hexdigest()
    seal = {
        "root": root,
        "count": len(entries),
        "manifest_sha256": manifest_sha,
        "sealed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": f"dastavej {VERSION}",
    }
    if args.key and args.sign_key:
        sys.stderr.write("dastavej: a seal carries one signature: give --key or --sign-key, not both\n")
        return 2
    if args.key:
        key = read_key(args.key)
        if key is None:
            return 2
        seal["signature"] = sign_seal(seal, key)
    if args.sign_key:
        seed = read_key_bytes(args.sign_key, 32, "seed")
        if seed is None:
            return 2
        seal["signature"] = sign_seal_public(seal, seed)
    with open(layout["seal"], "w", encoding="utf-8") as fh:
        json.dump(seal, fh, indent=2)
        fh.write("\n")
    print(json.dumps(seal, indent=2))
    return 0


def verify(case_dir, key: bytes = None, public_key: bytes = None):
    layout = paths(case_dir)
    entries = read_manifest(case_dir)
    check_manifest(entries)
    seal = read_json(layout["seal"], what="seal.json")
    if seal is not None and not isinstance(seal, dict):
        raise Malformed("seal.json is not a JSON object")
    findings = []

    def add(check, detail, artefact=""):
        findings.append(
            {
                "check": check,
                "title": FINDINGS[check]["title"],
                "severity": FINDINGS[check]["severity"],
                "artefact": artefact,
                "detail": detail,
            }
        )

    # 1. chain
    prev = GENESIS
    for i, entry in enumerate(entries, start=1):
        if entry.get("seq") != i:
            add("DSV-007", f"entry {i} carries seq {entry.get('seq')}", entry.get("artefact", ""))
        if entry.get("prev") != prev:
            add("DSV-004", f"entry {i} points at {str(entry.get('prev'))[:12]} not {prev[:12]}", entry.get("artefact", ""))
        if entry_hash(entry) != entry.get("entry_hash"):
            add("DSV-004", f"entry {i} hash does not match its own content", entry.get("artefact", ""))
        prev = entry.get("entry_hash")

    # 2. content
    recorded = set()
    for entry in entries:
        name = entry["artefact"]
        recorded.add(name)
        full = os.path.join(layout["artefacts"], name)
        if not os.path.exists(full):
            add("DSV-002", f"{name} is not in the case folder", name)
            continue
        digest = sha256_file(full)
        size = os.path.getsize(full)
        if digest != entry["sha256"]:
            # a size change always changes the hash, so the hash is the one finding
            # for this artefact; reporting both would count one fact twice
            detail = f"{name} now hashes to {digest[:16]}, recorded {entry['sha256'][:16]}"
            if size != entry["size"]:
                detail += f"; it is also {size} bytes, recorded {entry['size']}"
            add("DSV-001", detail, name)
        elif size != entry["size"]:
            # the hash agrees and the recorded size does not: the manifest was edited
            add("DSV-001", f"{name} is {size} bytes, the manifest records {entry['size']}", name)

    # 3. unrecorded files
    if os.path.isdir(layout["artefacts"]):
        for name in sorted(os.listdir(layout["artefacts"])):
            full = os.path.join(layout["artefacts"], name)
            if os.path.isfile(full) and name not in recorded:
                add("DSV-003", f"{name} is in the case folder and not in the manifest", name)

    # 4. seal
    if seal is None:
        add("DSV-008", "no seal.json in the case", "")
    else:
        if seal.get("count") != len(entries):
            add("DSV-005", f"seal records {seal.get('count')} artefacts, manifest holds {len(entries)}", "")
        if entries and seal.get("root") != entries[-1]["entry_hash"]:
            add("DSV-005", "seal root does not match the last manifest entry", "")
        if os.path.exists(layout["manifest"]):
            with open(layout["manifest"], "rb") as fh:
                manifest_sha = hashlib.sha256(fh.read()).hexdigest()
            if seal.get("manifest_sha256") and manifest_sha != seal["manifest_sha256"]:
                add("DSV-006", "manifest bytes are not the bytes that were sealed", "")
        if key is not None or public_key is not None:
            signature = seal.get("signature") or {}
            if not signature:
                add("DSV-009", "the seal carries no signature and a key was supplied", "")
            elif key is not None:
                if signature.get("scheme") != "hmac-sha256":
                    add("DSV-009", f"the seal is signed with {signature.get('scheme')}, not an HMAC this key can check", "")
                elif not hmac.compare_digest(str(signature.get("mac") or ""), sign_seal(seal, key)["mac"]):
                    add("DSV-009", "the seal signature does not verify with this key", "")
            else:
                import dastavej_ed25519 as ed

                if signature.get("scheme") != "ed25519":
                    add("DSV-009", f"the seal is signed with {signature.get('scheme')}, not ed25519", "")
                elif signature.get("public_key") != public_key.hex():
                    add("DSV-009", "the seal was signed by a different key", "")
                else:
                    try:
                        good = ed.verify(bytes.fromhex(signature.get("signature", "")), seal_body(seal), public_key)
                    except ValueError:
                        good = False
                    if not good:
                        add("DSV-009", "the seal signature does not verify with this public key", "")

    findings.sort(key=lambda f: (-SEV_RANK[f["severity"]], f["check"], f["artefact"]))
    body = {
        "tool": f"dastavej {VERSION}",
        "case": (read_json(layout["case"]) or {}).get("case_id"),
        "artefacts": len(entries),
        "seal_root": (seal or {}).get("root", ""),
        "verdict": "intact" if not findings else "altered",
        "counts": {"findings": len(findings)},
        "findings": findings,
    }
    signature = (seal or {}).get("signature") or {}
    if signature:
        checked = key is not None or public_key is not None
        body["seal_signature"] = (
            "verified" if checked and not any(f["check"] == "DSV-009" for f in findings)
            else "unverified"
        )
    elif key is not None or public_key is not None:
        body["seal_signature"] = "missing"
    body["report_sha256"] = hashlib.sha256(canonical(body).encode()).hexdigest()
    return body


def cmd_verify(args):
    key = None
    public_key = None
    if args.key and args.public_key:
        sys.stderr.write("dastavej: give --key or --public-key, not both\n")
        return 2
    if args.key:
        key = read_key(args.key)
        if key is None:
            return 2
    if args.public_key:
        public_key = read_key_bytes(args.public_key, 32, "public key")
        if public_key is None:
            return 2
    try:
        body = verify(args.case_dir, key, public_key)
    except Malformed as exc:
        sys.stderr.write(f"dastavej: {exc}\n")
        return 2
    if args.report:
        with open(args.report, "w", encoding="utf-8") as fh:
            json.dump(body, fh, indent=2, sort_keys=True)
            fh.write("\n")
    if args.json:
        json.dump(body, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        for f in body["findings"]:
            print(f"[{f['severity'].upper():<8}] {f['check']}  {f['title']}")
            print(f"  {f['artefact'] or '-'}: {f['detail']}")
        print(f"\nverdict: {body['verdict']}  artefacts {body['artefacts']}  findings {body['counts']['findings']}")
        print(f"seal root: {body['seal_root']}")
        if "seal_signature" in body:
            print(f"seal signature: {body['seal_signature']}")
        print(f"report sha256: {body['report_sha256']}")
    if args.fail_on:
        floor = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f["severity"]] >= floor for f in body["findings"]):
            return 1
    return 0


def cmd_keygen(args):
    """A signing seed and the public key anyone can verify with."""
    import dastavej_ed25519 as ed

    seed = secrets.token_bytes(32)
    if os.path.exists(args.key_path) and not args.force:
        sys.stderr.write(f"dastavej: {args.key_path} exists; pass --force to overwrite it\n")
        return 2
    with open(args.key_path, "wb") as fh:
        fh.write(seed)
    os.chmod(args.key_path, 0o600)
    public = ed.public_key(seed)
    with open(args.key_path + ".pub", "wb") as fh:
        fh.write(public)
    print(json.dumps({
        "seed": args.key_path,
        "public_key_file": args.key_path + ".pub",
        "public_key": public.hex(),
    }, indent=2))
    return 0


def cmd_report(args):
    layout = paths(args.case_dir)
    case = read_json(layout["case"], what="case.json") or {}
    seal = read_json(layout["seal"], what="seal.json") or {}
    try:
        body = verify(args.case_dir)
        entries = read_manifest(args.case_dir)
    except Malformed as exc:
        sys.stderr.write(f"dastavej: {exc}\n")
        return 2
    if args.format == "misp":
        attributes = [
            {
                "type": "sha256",
                "category": "Payload delivery",
                "to_ids": False,
                "distribution": "0",
                "comment": f"{case.get('case_id', '')} artefact {e['seq']} "
                           f"{os.path.basename(e.get('source') or e.get('artefact', ''))}",
                "value": e["sha256"],
            }
            for e in entries
        ]
        attributes.append(
            {
                "type": "text",
                "category": "External analysis",
                "to_ids": False,
                "distribution": "0",
                "comment": "dastavej seal root",
                "value": f"{case.get('case_id', '')} seal {seal.get('root', '')} count {seal.get('count', 0)} verdict {body['verdict']}",
            }
        )
        doc = {
            "Event": {
                "info": f"dastavej case {case.get('case_id', '')}: {len(entries)} artefacts, verdict {body['verdict']}",
                "distribution": "0",
                "threat_level_id": "2",
                "analysis": "2",
                "published": False,
                "Attribute": attributes,
                "Tag": [{"name": "dastavej:evidence"}],
                "Object": [],
            }
        }
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, indent=2)
            fh.write("\n")
        print(json.dumps({"format": "misp", "attributes": len(attributes), "out": args.out}))
        return 0
    if args.format == "json":
        with open(args.out, "w", encoding="utf-8") as fh:
            json.dump({"case": case, "seal": seal, "verify": body, "manifest": entries}, fh, indent=2, sort_keys=True)
            fh.write("\n")
        print(json.dumps({"format": "json", "artefacts": len(entries), "out": args.out}))
        return 0
    return 2


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="dastavej", description="Case evidence packer with a checkable chain of custody.")
    ap.add_argument("--version", action="version", version=f"dastavej {VERSION}")
    sub = ap.add_subparsers(dest="command")

    i = sub.add_parser("init", help="create a case folder")
    i.add_argument("case_dir")
    i.add_argument("--case-id", default=None)
    i.add_argument("--examiner", default="")
    i.add_argument("--description", default="")
    i.set_defaults(func=cmd_init)

    a = sub.add_parser("add", help="intake one or more artefacts")
    a.add_argument("case_dir")
    a.add_argument("files", nargs="+")
    a.set_defaults(func=cmd_add)

    s = sub.add_parser("seal", help="seal the manifest with one root hash")
    s.add_argument("case_dir")
    s.add_argument("--key", default=None, help="sign the seal with this HMAC key file")
    s.add_argument("--sign-key", default=None,
                   help="sign the seal with Ed25519, from this 32-byte seed (or 64 hex characters)")
    s.set_defaults(func=cmd_seal)

    v = sub.add_parser("verify", help="re-hash, re-walk the chain, compare to the seal")
    v.add_argument("case_dir")
    v.add_argument("--json", action="store_true")
    v.add_argument("--report", default=None)
    v.add_argument("--fail-on", default=None, choices=list(SEV_RANK))
    v.add_argument("--key", default=None, help="verify an HMAC seal with this key file")
    v.add_argument("--public-key", default=None,
                   help="verify an Ed25519 seal with this public key (32 bytes, or 64 hex characters)")
    v.set_defaults(func=cmd_verify)

    k = sub.add_parser("keygen", help="make an Ed25519 signing seed and its public key")
    k.add_argument("key_path")
    k.add_argument("--force", action="store_true")
    k.set_defaults(func=cmd_keygen)

    r = sub.add_parser("report", help="export the case")
    r.add_argument("case_dir")
    r.add_argument("--format", required=True, choices=["misp", "json"])
    r.add_argument("--out", required=True)
    r.set_defaults(func=cmd_report)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 2
    try:
        return args.func(args)
    except Malformed as exc:
        sys.stderr.write(f"dastavej: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
