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
    python3 dastavej.py witness cases/2026-014 --sign-key witness.seed --name "Second examiner"
    python3 dastavej.py report cases/2026-014 --format misp --out misp.json

Exit codes: 0 intact, 1 findings at or above --fail-on, 2 usage error.
Standard library only; Windows, Linux and Termux.
"""

from __future__ import annotations

import argparse
import atexit
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import sys
import time
def _atomic_io():
    """The temp-then-replace writer, imported where it is used rather than at the top.

    packaging reads this module's __version__ by importing it (the value is a name, not a literal),
    so the module has to import in a build environment that holds the module and not the rest of the
    repository. A top-level `import atomic_io` made that a build failure rather than a write failure,
    which is the wrong way round: the tool must import anywhere, and a missing helper must show up
    when something tries to write.
    """
    import atomic_io
    return atomic_io

VERSION = "1.2.0"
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
    "DSV-010": {"title": "Witness record does not verify", "severity": "critical"},
    "DSV-011": {"title": "Timestamp token cannot be checked by this build", "severity": "low"},
}
SEV_RANK = {"informational": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
# every field verify() reads off a manifest entry; a manifest missing one is not
# one this tool wrote, and saying so beats dying on a KeyError
ENTRY_FIELDS = ("seq", "artefact", "sha256", "size", "prev", "entry_hash")
# a witness record: the first four fields are the claim the witness signs, the
# last two say which key to check it with and are checked against that claim
WITNESS_FIELDS = ("case_id", "root", "seen_at", "witness", "public_key", "signature")
# what --seen-at accepts: a UTC instant, or one with an explicit offset. A signed
# record should not carry a time nothing can parse, so a typo is refused rather
# than sealed into the claim.
SEEN_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(Z|[+-]\d{2}:\d{2})$")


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
        "witness": os.path.join(case_dir, "witness.json"),
        "timestamp": os.path.join(case_dir, "timestamp.json"),
        "token": os.path.join(case_dir, "timestamp.token"),
    }


def missing_case_dir(case_dir: str):
    """The message for a path that is not a folder, or None when there is one.

    A command that answers a mistyped path with a sentence about a case that is not there
    ("nothing to seal", "seal the case first") is telling the truth about the wrong object.
    """
    if os.path.isdir(case_dir):
        return None
    return f"no case folder at {case_dir}"


def sha256_file(path, block=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(block), b""):
            h.update(chunk)
    return h.hexdigest()


def printable(value) -> str:
    """A case-derived value safe to print: C0 controls gone, newline and tab kept.

    An artefact name is the stranger's text. Printed raw, an ESC sequence can
    rewrite the line an analyst is reading, and a carriage return can hide a
    finding behind it. The JSON report keeps the raw value, because a JSON parser
    reads it as data; this is only for the terminal.
    """
    text = str(value)
    return "".join(ch for ch in text if ch in "\n\t" or ord(ch) >= 0x20)


def scalar(value) -> str:
    """A case-derived value as text for an export that is not JSON.

    A doctored case.json can carry a list where a case id belongs, and an f-string
    renders that as a Python repr - which the page renders differently, so the two
    exports would stop being byte-identical. Naming the type is the same rule the
    witness record follows.
    """
    if isinstance(value, str):
        return value
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return str(int(value)) if value.is_integer() else repr(value)
    return f"<{type_name(value)}>"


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


def witness_body(record) -> bytes:
    """The bytes a witness signs: the claim, and nothing editable around it."""
    claim = {key: record.get(key) for key in ("case_id", "root", "seen_at", "witness")}
    return canonical(claim).encode()


def type_name(value) -> str:
    """The JSON type of a value, named the same way in the tool and in the tab.

    A witness record whose fields are not strings is not a record this tool wrote,
    and saying which type arrived is more use than printing a Python repr - which
    is also why it is here: a repr in the detail string would differ from the
    page's rendering of the same broken file, and the two reports would stop
    matching on a case neither of them could verify.
    """
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, (int, float)):
        return "number"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return type(value).__name__


def check_witness(record, seal, case_id, add):
    """A second key over the same root, checked with the key the record carries.

    What this proves is that the holder of that public key signed this root and
    this time. Who the holder is comes from the key, out of band: the record
    names its own key, so a record minted with a fresh key verifies too. It is
    two parties on one root instead of one, not a trusted clock.
    """
    import dastavej_ed25519 as ed

    missing = [field for field in WITNESS_FIELDS if field not in record]
    if missing:
        add("DSV-010", f"witness.json has no {', '.join(missing)}: this is not a record dastavej wrote", "")
        return
    # every field is a string in a record the tool wrote; a typed one is not that
    # record, and reporting it as a root mismatch would say the wrong thing
    for field in WITNESS_FIELDS:
        if not isinstance(record[field], str):
            add("DSV-010", f"witness.json {field} is {type_name(record[field])}, not a string: "
                           "this is not a record dastavej wrote", "")
            return
    root = (seal or {}).get("root", "")
    if record["root"] != root:
        add("DSV-010", f"the witness saw root {str(record['root'])[:16]}, the seal root is {str(root)[:16]}", "")
    if case_id and record["case_id"] != case_id:
        add("DSV-010", f"the witness record is for case {record['case_id']}, this case is {case_id}", "")
    good = False
    try:
        public_key = bytes.fromhex(str(record["public_key"]))
        signature = bytes.fromhex(str(record["signature"]))
        good = len(public_key) == 32 and ed.verify(signature, witness_body(record), public_key)
    except (ValueError, TypeError):
        good = False
    if not good:
        add("DSV-010", "the witness signature does not verify with the public key it carries", "")


def read_key_bytes(path: str, size: int, what: str):
    """A key file, as raw bytes or as hex: whichever it is, it is checked by length.

    The hex form is accepted as a value too, not only inside a file: `verify --public-key`
    documents "32 bytes, or 64 hex characters", and the seal prints the public key as hex,
    so pasting that value is the obvious thing to do. It used to fail with "cannot read key
    <hex>", because the argument was opened as a path before the hex branch was reached.
    A file of that name still wins, so an existing path behaves exactly as before.
    """
    value = path.strip()
    looks_hex = len(value) == size * 2 and all(c in "0123456789abcdefABCDEF" for c in value)
    if looks_hex and not os.path.exists(path):
        return bytes.fromhex(value)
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
        # a folder whose manifest is named manifest.json is not a case dastavej reads, and
        # saying nothing about it left the reader with "seal records 2 artefacts, manifest
        # holds 0" and two files called unrecorded: three true sentences about the wrong
        # thing. The page says this same sentence, so the two answer one folder the same way.
        if os.path.exists(os.path.join(case_dir, "manifest.json")):
            raise Malformed("manifest.json is not a manifest dastavej reads: dastavej writes "
                            "manifest.jsonl")
        return entries
    try:
        # a manifest saved by an editor on Windows can carry a UTF-8 BOM, and that is not a
        # manifest dastavej did not write: it is dastavej's own lines with three bytes in front.
        # Refusing it told a reader their case was unreadable where the honest answer is the one
        # the page gave - the manifest bytes are not the bytes that were sealed (DSV-006).
        # utf-8-sig reads a BOM away when it is there and changes nothing when it is not; the
        # seal's manifest_sha256 is still compared with the file's raw bytes, further down.
        with open(path, "r", encoding="utf-8-sig") as fh:
            for number, line in enumerate(fh, start=1):
                line = line.strip()
                if not line:
                    continue
                try:
                    entries.append(json.loads(line))
                except json.JSONDecodeError as exc:
                    raise Malformed(f"manifest.jsonl line {number} is not JSON ({exc.msg})") from None
    except OSError as exc:
        raise Malformed(f"manifest.jsonl could not be read ({exc.strerror or exc})") from None
    return entries


def inside_artefacts(name) -> bool:
    """Is this manifest artefact name a path inside the case's artefacts folder?

    A case is a folder, and verify reads the files it records from that folder. A name that is
    absolute, or that climbs out with "..", is not a file the case holds: reading it would make
    a case folder able to point the tool at anything on the machine. Both sides answer the same
    way - the page says the file is not in the case folder, and so does this.
    """
    if not isinstance(name, str) or not name:
        return False
    if name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":"):
        return False
    parts = name.replace("\\", "/").split("/")
    return not any(part == ".." for part in parts)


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


def write_or_refuse(path: str, text: str) -> str:
    """Write a case file, or return the sentence to print instead of a traceback.

    Every write in this tool lands in a folder the reader chose, and a folder can be read-only,
    full, or a path that is not a folder. An uncaught OSError there is the tool talking about its
    own internals when the reader needs to hear about their folder.
    """
    try:
        with _atomic_io().writing(path) as fh:
            fh.write(text)
    except OSError as exc:
        return f"cannot write {path}: {exc.strerror or exc}"
    return ""


def write_bytes_or_refuse(path: str, data: bytes, mode: int | None = None) -> str:
    """The same sentence for a binary write, which keygen needs."""
    try:
        _atomic_io().write_bytes(path, data)
        if mode is not None:
            os.chmod(path, mode)
    except OSError as exc:
        return f"cannot write {path}: {exc.strerror or exc}"
    return ""


def write_manifest(case_dir, entries) -> str:
    path = paths(case_dir)["manifest"]
    return write_or_refuse(path, "".join(canonical(entry) + "\n" for entry in entries))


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
    except OSError as exc:
        # a directory, a permission, a broken link: the file is there and cannot be read
        raise Malformed(f"{what or os.path.basename(path)} could not be read ({exc.strerror or exc})") from None


def read_case_json(path):
    """case.json has to be an object.

    A list where the case metadata belongs is a corrupted or doctored file, and the page
    refuses it with one sentence ("case.json is not a JSON object"). The tool used to reach
    for .get() on whatever was there and print a Python traceback, so the same folder was a
    clean refusal in the tab and a crash on the command line.
    """
    case = read_json(path, what="case.json")
    if case is None:
        return {}
    if not isinstance(case, dict):
        raise Malformed("case.json is not a JSON object")
    return case


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def manifest_is_chain(path: str) -> bool:
    """A manifest this tool wrote, or one that is still empty.

    init has to tell that apart from a file a folder already held under the same name:
    a case built on somebody else's bytes as its manifest is a case every later command
    refuses, and init saying "created" over it is a success about the wrong object.
    """
    try:
        with open(path, encoding="utf-8-sig") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                entry = json.loads(line)
                return isinstance(entry, dict) and all(field in entry for field in ENTRY_FIELDS)
    except (OSError, ValueError):
        return False
    return True


def cmd_init(args):
    layout = paths(args.case_dir)
    # a file is not a folder to make a case in, and makedirs under it is a traceback
    if os.path.exists(args.case_dir) and not os.path.isdir(args.case_dir):
        sys.stderr.write(f"dastavej: {args.case_dir} is a file, not a folder to make a case in\n")
        return 2
    if os.path.exists(layout["case"]):
        sys.stderr.write(f"dastavej: {layout['case']} already exists\n")
        return 2
    # refuse before anything is written, and leave the folder as it was found
    if os.path.exists(layout["manifest"]) and not manifest_is_chain(layout["manifest"]):
        sys.stderr.write(
            f"dastavej: {layout['manifest']} is not a manifest dastavej wrote, and init will not "
            "build a case on top of it: move that file out of the case folder first\n"
        )
        return 2
    try:
        os.makedirs(layout["artefacts"], exist_ok=True)
    except OSError as exc:
        sys.stderr.write(f"dastavej: cannot make {layout['artefacts']}: {exc.strerror or exc}\n")
        return 2
    case = {
        "case_id": args.case_id or os.path.basename(os.path.abspath(args.case_dir)),
        "examiner": args.examiner or "",
        "description": args.description or "",
        "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": f"dastavej {VERSION}",
    }
    problem = write_or_refuse(layout["case"], json.dumps(case, indent=2) + "\n")
    if problem:
        sys.stderr.write(f"dastavej: {problem}\n")
        return 2
    print(json.dumps({"case_dir": args.case_dir, "case_id": case.get("case_id", ""), "created": True}))
    return 0


# an archive is how evidence usually arrives, and unpacking one is where a tool can be talked into
# writing outside the case: a member named ../../.ssh/authorized_keys, an absolute path, a symlink
# that points anywhere. Nothing here trusts a name the archive chose.
ARCHIVE_MAX_BYTES = 2 * 1024 * 1024 * 1024
ARCHIVE_MAX_RATIO = 200


def _safe_member_name(name: str) -> str:
    """A member name this tool will write, or "" for one it will not."""
    if not name or name.startswith("/") or name.startswith("\\"):
        return ""
    parts = name.replace("\\", "/").split("/")
    if any(part in ("..", "") for part in parts) or re.match(r"^[A-Za-z]:", name):
        return ""
    return name


def unpack_archive(path: str):
    """Extract a zip or tar into a temp dir. Returns (member paths, problem).

    zipfile and tarfile are imported here, not at the top of the module, because importing them
    costs about 2 MB of resident memory on every run - and `verify` is the command that runs on a
    200 MB case, where `scripts/check_cli_memory.py` holds the peak to the figure FACTS.md quotes.
    A feature nobody invokes should not move the number the tool is measured on.
    """
    import tarfile
    import tempfile
    import zipfile
    try:
        size = os.path.getsize(path)
    except OSError as exc:
        return [], f"cannot read {path}: {exc.strerror or exc}"
    if size > ARCHIVE_MAX_BYTES:
        return [], (f"{os.path.basename(path)} is {size} bytes, over the "
                    f"{ARCHIVE_MAX_BYTES} this tool will unpack")
    budget = max(size * ARCHIVE_MAX_RATIO, 64 * 1024 * 1024)
    target = tempfile.mkdtemp(prefix="dastavej-unpack-")
    # One directory per archive, removed when the process exits: the caller intakes the members
    # and never needs the extraction again. Nothing used to remove it, so a test run that adds
    # five archives left five directories behind for ever - the same /tmp exhaustion that ends a
    # long night with "Too many links" instead of a failing assertion (2027-01-02).
    atexit.register(shutil.rmtree, target, True)
    written = []
    total = 0
    try:
        if zipfile.is_zipfile(path):
            with zipfile.ZipFile(path) as zf:
                for info in zf.infolist():
                    if info.is_dir():
                        continue
                    name = _safe_member_name(info.filename)
                    if not name:
                        return [], (f"{os.path.basename(path)} holds a member named "
                                    f"{info.filename!r}: that path leaves the folder it is unpacked "
                                    "into, so this archive is refused, not unpacked")
                    if (info.external_attr >> 16) & 0o170000 == 0o120000:
                        return [], (f"{os.path.basename(path)} holds a symlink ({info.filename!r}): "
                                    "a symlink in evidence can point anywhere, so this archive is "
                                    "refused")
                    total += info.file_size
                    if total > budget:
                        return [], (f"{os.path.basename(path)} unpacks to more than {budget} bytes "
                                    f"from {size}: refusing a compression ratio over "
                                    f"{ARCHIVE_MAX_RATIO}:1")
                    out = os.path.join(target, os.path.basename(name))
                    if os.path.exists(out):
                        return [], (f"{os.path.basename(path)} holds two members named "
                                    f"{os.path.basename(name)!r}: each artefact is intaked under its "
                                    "own name, so two files with one name cannot both be added")
                    with zf.open(info) as src, _atomic_io().writing_bytes(out) as dst:
                        shutil.copyfileobj(src, dst)
                    written.append(out)
        elif tarfile.is_tarfile(path):
            with tarfile.open(path) as tf:
                for member in tf.getmembers():
                    if member.isdir():
                        continue
                    name = _safe_member_name(member.name)
                    if not name:
                        return [], (f"{os.path.basename(path)} holds a member named {member.name!r}: "
                                    "that path leaves the folder it is unpacked into, so this "
                                    "archive is refused, not unpacked")
                    if not member.isfile():
                        return [], (f"{os.path.basename(path)} holds {member.name!r}, which is not a "
                                    "regular file (a link or a device): a link in evidence can point "
                                    "anywhere, so this archive is refused")
                    total += member.size
                    if total > budget:
                        return [], (f"{os.path.basename(path)} unpacks to more than {budget} bytes "
                                    f"from {size}: refusing a compression ratio over "
                                    f"{ARCHIVE_MAX_RATIO}:1")
                    out = os.path.join(target, os.path.basename(name))
                    if os.path.exists(out):
                        return [], (f"{os.path.basename(path)} holds two members named "
                                    f"{os.path.basename(name)!r}: each artefact is intaked under its "
                                    "own name, so two files with one name cannot both be added")
                    src = tf.extractfile(member)
                    if src is None:
                        return [], f"{os.path.basename(path)}: {member.name!r} could not be read"
                    with src, _atomic_io().writing_bytes(out) as dst:
                        shutil.copyfileobj(src, dst)
                    written.append(out)
        else:
            return [], (f"{path} is not a zip or a tar: this tool unpacks those two, and adds "
                        "anything else as a file")
    except (zipfile.BadZipFile, tarfile.TarError, OSError) as exc:
        return [], f"cannot unpack {os.path.basename(path)}: {exc}"
    if not written:
        return [], f"{os.path.basename(path)} holds no files, so there is nothing to unpack"
    return written, ""


def cmd_add(args):
    missing = missing_case_dir(args.case_dir)
    if missing:
        sys.stderr.write(f"dastavej: {missing}: run init first\n")
        return 2
    layout = paths(args.case_dir)
    case = read_json(layout["case"], what="case.json")
    if not case:
        sys.stderr.write("dastavej: run init first\n")
        return 2
    entries = read_manifest(args.case_dir)
    # a case folder assembled by hand has no artefacts directory, and add is the
    # command that makes one: refusing here was a traceback, not a refusal
    try:
        os.makedirs(layout["artefacts"], exist_ok=True)
    except OSError as exc:
        sys.stderr.write(f"dastavej: cannot make {layout['artefacts']}: {exc.strerror or exc}\n")
        return 2
    prev = entries[-1]["entry_hash"] if entries else GENESIS
    added = []
    failed = []
    sources = list(args.files)
    if getattr(args, "unpack", None):
        # the archive is the evidence as it arrived, so it is intaked first and sealed like
        # anything else; its members follow, so each file has its own hash in the chain
        members, problem = unpack_archive(args.unpack)
        if problem:
            sys.stderr.write(f"dastavej: {problem}\n")
            return 2
        sources = [args.unpack] + members + sources
    for source in sources:
        if not os.path.isfile(source):
            sys.stderr.write(f"dastavej: not a file: {source}\n")
            continue
        seq = len(entries) + 1
        name = f"{seq:04d}_{os.path.basename(source)}"
        # the sequence prefix is five bytes, and most filesystems stop at 255 bytes for a name:
        # a file already at the limit cannot be intaked under its own name, and the copy failed
        # with "cannot copy", which reads like a permission problem rather than a name that is
        # too long. Say which, and say what to do.
        if len(name.encode("utf-8")) > 255:
            failed.append(source)
            sys.stderr.write(
                f"dastavej: {os.path.basename(source)} is {len(name.encode('utf-8'))} bytes as "
                f"{name}, over the 255-byte limit most filesystems allow, so the case could not be "
                "unzipped: rename the file shorter and add it again\n")
            continue
        target = os.path.join(layout["artefacts"], name)
        try:
            shutil.copy2(source, target)
            digest = sha256_file(target)
        except OSError as exc:
            if os.path.exists(target):
                os.unlink(target)
            failed.append(source)
            sys.stderr.write(f"dastavej: cannot copy {source}: {exc.strerror or exc}\n")
            continue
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
        if failed:
            sys.stderr.write(
                f"dastavej: nothing was added: {len(failed)} path"
                f"{'' if len(failed) == 1 else 's'} "
                f"{'was a file' if len(failed) == 1 else 'were files'} this run could not copy\n"
            )
        else:
            sys.stderr.write("dastavej: nothing was added: no path given was a file\n")
        return 2
    problem = write_manifest(args.case_dir, entries)
    if problem:
        # the copies are already in artefacts/, so say what did land rather than pretend nothing did
        sys.stderr.write(f"dastavej: {problem}: {len(added)} artefact(s) were copied into "
                         f"{layout['artefacts']} but the manifest could not be written\n")
        return 2
    if os.path.exists(layout["seal"]):
        sys.stderr.write("dastavej: the case was already sealed, so the seal no longer covers this "
                         "manifest: run seal again\n")
    print(json.dumps({"case_id": case.get("case_id", ""), "added": added, "count": len(entries)}, indent=2))
    return 0


def cmd_seal(args):
    missing = missing_case_dir(args.case_dir)
    if missing:
        sys.stderr.write(f"dastavej: {missing}\n")
        return 2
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
    problem = write_or_refuse(layout["seal"], json.dumps(seal, indent=2) + "\n")
    if problem:
        sys.stderr.write(f"dastavej: {problem}\n")
        return 2
    if os.path.exists(layout["witness"]):
        sys.stderr.write("dastavej: witness.json in this case names the previous root, so it no longer "
                         "matches: run witness again to have it signed for this seal\n")
    print(json.dumps(seal, indent=2))
    return 0


def verify(case_dir, key: bytes = None, public_key: bytes = None):
    # a mistyped path is not an unsealed case: saying "no seal.json in the case" about a folder
    # that does not exist is a true sentence about the wrong thing
    missing = missing_case_dir(case_dir)
    if missing:
        raise Malformed(missing)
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
        # a manifest can name a file outside the case folder ("../outside.txt", an absolute
        # path). os.path.join would happily read it, so verify hashed a file the case does not
        # hold and reported on it - a case that reaches out of its own folder. The page cannot
        # read outside what it was handed, so it says the file is not in the case folder; the
        # tool now says the same thing, in the same words, and reads nothing outside the case.
        if not inside_artefacts(name):
            add("DSV-002", f"{name} is not in the case folder", name)
            continue
        full = os.path.join(layout["artefacts"], name)
        if not os.path.exists(full) or not os.path.isfile(full):
            # a directory where the artefact was is the same fact as a missing one:
            # the recorded file is not there. Saying "not in the case folder" for
            # both keeps the wording identical to the tab's, which never receives
            # a directory and could not tell the two apart.
            add("DSV-002", f"{name} is not in the case folder", name)
            continue
        try:
            digest = sha256_file(full)
            size = os.path.getsize(full)
        except OSError as exc:
            # the file is there and cannot be read: the case cannot be checked, and the
            # reader needs to know that rather than a Python stack trace
            raise Malformed(f"cannot read {name}: {exc.strerror or exc}") from None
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

    # 3. unrecorded files, all the way down
    # A case from another tool can keep its artefacts in subfolders (a manifest entry named
    # "0001_sub/x.txt"), and listdir only ever saw the folder itself: a file added inside it
    # was invisible to the tool while the page, which has the paths, reported it. Walking the
    # tree is the honest answer for a packer whose whole job is noticing what is in the folder.
    if os.path.isdir(layout["artefacts"]):
        for root, dirs, files in os.walk(layout["artefacts"]):
            dirs.sort()
            for name in sorted(files):
                full = os.path.join(root, name)
                rel = os.path.relpath(full, layout["artefacts"]).replace(os.sep, "/")
                if rel not in recorded:
                    add("DSV-003", f"{rel} is in the case folder and not in the manifest", rel)

    # 4. seal
    if seal is None:
        add("DSV-008", "no seal.json in the case", "")
    else:
        count = seal.get("count")
        if count is None:
            # a seal written without a count: Python's None in the middle of a sentence reads
            # as a crash to anyone who is not a Python programmer, and the tab cannot print it
            add("DSV-005", f"seal records no artefact count, manifest holds {len(entries)}", "")
        elif count != len(entries):
            add("DSV-005", f"seal records {count} artefacts, manifest holds {len(entries)}", "")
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

    # 5. the witness record, when the case carries one: optional, and checked
    # with the key the record names rather than any key of ours
    witness = read_json(layout["witness"], what="witness.json")
    if witness is not None and not isinstance(witness, dict):
        raise Malformed("witness.json is not a JSON object")
    if witness is not None:
        case_id = (read_json(layout["case"]) or {}).get("case_id")
        check_witness(witness, seal, case_id, add)

    # 6. an RFC 3161 token, when the case carries one. This build cannot verify a token: that
    # needs X.509 and CMS, and the tool is standard library only. What it can do is prove the
    # token file has not changed since it was stored, prove the root it names is this case's
    # root, and say plainly that the token itself is unchecked and how to check it.
    timestamp = None
    stamp = read_json(layout["timestamp"], what="timestamp.json")
    if stamp is not None and not isinstance(stamp, dict):
        raise Malformed("timestamp.json is not a JSON object")
    if stamp is not None:
        timestamp = {"status": "unverified", "tsa": stamp.get("tsa"), "stored_at": stamp.get("stored_at")}
        missing_fields = [f for f in ("root", "tsa", "stored_at", "token_sha256") if not isinstance(stamp.get(f), str)]
        if missing_fields:
            add("DSV-011", f"timestamp.json has no {', '.join(missing_fields)}: this is not a record "
                           "dastavej wrote", "")
            timestamp["status"] = "invalid"
        else:
            if not os.path.exists(layout["token"]):
                add("DSV-011", "timestamp.json names a token and timestamp.token is not in the case", "")
                timestamp["status"] = "invalid"
            else:
                with open(layout["token"], "rb") as fh:
                    raw = fh.read()
                if hashlib.sha256(raw).hexdigest() != stamp["token_sha256"]:
                    add("DSV-011", "timestamp.token is not the token that was stored", "")
                    timestamp["status"] = "invalid"
            root = (seal or {}).get("root", "")
            if stamp["root"] != root:
                add("DSV-011", f"the timestamp covers root {stamp['root'][:16]}, the seal root is "
                               f"{str(root)[:16]}", "")
                timestamp["status"] = "invalid"
            if timestamp["status"] == "unverified":
                add("DSV-011", f"the case carries an RFC 3161 token from {stamp['tsa']} stored at "
                               f"{stamp['stored_at']}; this build cannot verify it (X.509 and CMS are not in "
                               "the standard library), so it is reported unverified: check it with "
                               "openssl ts -verify -in timestamp.token -data <a file holding the root> "
                               "-CAfile <the TSA's certificate>", "")
    findings.sort(key=lambda f: (-SEV_RANK[f["severity"]], f["check"], f["artefact"]))
    body = {
        "tool": f"dastavej {VERSION}",
        "case": read_case_json(layout["case"]).get("case_id"),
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
    if witness is not None:
        # who signed it and when, not just whether the signature holds: a report
        # that says "verified" and nothing else makes the reader go back to the file
        body["witness"] = {
            "status": "invalid" if any(f["check"] == "DSV-010" for f in findings) else "verified",
            "witness": witness.get("witness") if isinstance(witness.get("witness"), str) else None,
            "seen_at": witness.get("seen_at") if isinstance(witness.get("seen_at"), str) else None,
        }
    if timestamp is not None:
        body["timestamp"] = timestamp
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
        # the same sentence report --out gives: an --report path in a folder that is not
        # there is a refusal, not a traceback
        try:
            with _atomic_io().writing(args.report) as fh:
                json.dump(body, fh, indent=2, sort_keys=True)
                fh.write("\n")
        except OSError as exc:
            sys.stderr.write(f"dastavej: cannot write {args.report}: {exc.strerror or exc}\n")
            return 2
    if args.json:
        json.dump(body, sys.stdout, indent=2, sort_keys=True)
        sys.stdout.write("\n")
    else:
        for f in body["findings"]:
            print(f"[{f['severity'].upper():<8}] {f['check']}  {printable(f['title'])}")
            print(f"  {printable(f['artefact']) or '-'}: {printable(f['detail'])}")
        print(f"\nverdict: {body['verdict']}  artefacts {body['artefacts']}  findings {body['counts']['findings']}")
        print(f"seal root: {body['seal_root']}")
        if "seal_signature" in body:
            print(f"seal signature: {body['seal_signature']}")
        if "witness" in body:
            record = body["witness"]
            who = record.get("witness") or "unnamed"
            when = record.get("seen_at") or "no time"
            # an invalid record's name is what the file claims, not who signed it:
            # the signature is what failed
            claim = "" if record["status"] == "verified" else "claims "
            print(f"witness record: {record['status']} ({claim}{who}, {when})")
        print(f"report sha256: {body['report_sha256']}")
    # the most common reason a seal "does not verify with this key" is a key file written with
    # echo, which carries a newline: the finding is still true, but the reader needs to know it
    # may be their key file rather than their case
    if key and key != key.rstrip(b"\r\n") and body.get("seal_signature") == "unverified":
        sys.stderr.write(
            "dastavej: the key file ends with a newline, and a passphrase written with `echo` carries "
            "one, so these are not the bytes the seal was signed with. Write the key with "
            "`printf '%s' 'the passphrase' > key` (no newline) and verify again.\n"
        )
    if args.fail_on:
        floor = SEV_RANK[args.fail_on]
        if any(SEV_RANK[f["severity"]] >= floor for f in body["findings"]):
            return 1
    return 0


def cmd_witness(args):
    """A second key signs the root it saw: the case's only outside-the-clock check."""
    import dastavej_ed25519 as ed

    missing = missing_case_dir(args.case_dir)
    if missing:
        sys.stderr.write(f"dastavej: {missing}\n")
        return 2
    layout = paths(args.case_dir)
    seal = read_json(layout["seal"], what="seal.json")
    if not isinstance(seal, dict) or not seal.get("root"):
        sys.stderr.write("dastavej: seal the case first: a witness record names the seal root\n")
        return 2
    name = (args.name or "").strip()
    if not name:
        sys.stderr.write("dastavej: --name is who the signature is from, and it is signed\n")
        return 2
    case = read_case_json(layout["case"])
    if not case.get("case_id"):
        sys.stderr.write("dastavej: this case has no case_id, and a witness record signs one: "
                         "run init with --case-id first\n")
        return 2
    if args.seen_at and not SEEN_AT.match(args.seen_at):
        sys.stderr.write(f"dastavej: --seen-at {args.seen_at!r} is not a time this tool will sign: "
                         "give YYYY-MM-DDTHH:MM:SSZ, or leave it out for now\n")
        return 2
    seed = read_key_bytes(args.sign_key, 32, "seed")
    if seed is None:
        return 2
    record = {
        "case_id": case["case_id"],
        "root": seal["root"],
        "seen_at": args.seen_at or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "witness": name,
        "public_key": ed.public_key(seed).hex(),
    }
    record["signature"] = ed.sign(witness_body(record), seed, ed.public_key(seed)).hex()
    problem = write_or_refuse(layout["witness"], json.dumps(record, indent=2) + "\n")
    if problem:
        sys.stderr.write(f"dastavej: {problem}\n")
        return 2
    print(json.dumps(record, indent=2))
    return 0


def cmd_timestamp(args):
    """Store an RFC 3161 token for this case's root, and be honest about who can check it.

    A token is what gives a seal a time neither party chose. Requesting one needs a TSA and
    verifying one needs X.509 and CMS, neither of which this tool has, so the command stores the
    token a reader obtained (openssl ts -query | curl to a TSA) with the root it covers and the
    hash of its bytes. verify then proves the token has not changed and names the root it is for,
    and reports the token itself as unverified with the command that checks it properly.
    """
    missing = missing_case_dir(args.case_dir)
    if missing:
        sys.stderr.write(f"dastavej: {missing}\n")
        return 2
    layout = paths(args.case_dir)
    seal = read_json(layout["seal"], what="seal.json")
    if not isinstance(seal, dict) or not seal.get("root"):
        sys.stderr.write("dastavej: seal the case first: a timestamp covers the seal root\n")
        return 2
    try:
        with open(args.token, "rb") as fh:
            raw = fh.read()
    except OSError as exc:
        sys.stderr.write(f"dastavej: cannot read {args.token}: {exc.strerror or exc}\n")
        return 2
    if not raw:
        sys.stderr.write(f"dastavej: {args.token} is empty, and an empty token stamps nothing\n")
        return 2
    if raw[0] != 0x30:
        sys.stderr.write(f"dastavej: {args.token} does not start with a DER SEQUENCE (0x30), so it is "
                         "not an RFC 3161 token: give the .tsr a TSA returned, not a text reply\n")
        return 2
    record = {
        "root": seal["root"],
        "tsa": args.tsa or "unnamed TSA",
        "stored_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "token_sha256": hashlib.sha256(raw).hexdigest(),
        "note": "this build cannot verify an RFC 3161 token; verify reports it unverified and names "
                "the root it covers. Check the token itself with openssl ts -verify.",
    }
    problem = write_bytes_or_refuse(layout["token"], raw)
    if problem:
        sys.stderr.write(f"dastavej: {problem}\n")
        return 2
    problem = write_or_refuse(layout["timestamp"], json.dumps(record, indent=2) + "\n")
    if problem:
        sys.stderr.write(f"dastavej: {problem}\n")
        return 2
    print(json.dumps(record, indent=2))
    return 0


def cmd_keygen(args):
    """A signing seed and the public key anyone can verify with."""
    import dastavej_ed25519 as ed

    seed = secrets.token_bytes(32)
    if os.path.exists(args.key_path) and not args.force:
        sys.stderr.write(f"dastavej: {args.key_path} exists; pass --force to overwrite it\n")
        return 2
    problem = write_bytes_or_refuse(args.key_path, seed, 0o600)
    if problem:
        sys.stderr.write(f"dastavej: {problem}\n")
        return 2
    public = ed.public_key(seed)
    problem = write_bytes_or_refuse(args.key_path + ".pub", public)
    if problem:
        # the seed is on disk and the public key is not: say which file failed and leave the
        # seed where it is, because deleting a private key to tidy up is worse than saying so
        sys.stderr.write(f"dastavej: {problem}: the seed was written to {args.key_path}, but its "
                         f"public key was not, so this pair is incomplete\n")
        return 2
    print(json.dumps({
        "seed": args.key_path,
        "public_key_file": args.key_path + ".pub",
        "public_key": public.hex(),
    }, indent=2))
    return 0


def cmd_report(args):
    layout = paths(args.case_dir)
    case = read_case_json(layout["case"])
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
                "comment": f"{scalar(case.get('case_id', ''))} artefact {e['seq']} "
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
                "value": f"{scalar(case.get('case_id', ''))} seal {scalar(seal.get('root', ''))} "
                         f"count {scalar(seal.get('count', 0))} verdict {body['verdict']}",
            }
        )
        doc = {
            "Event": {
                "info": f"dastavej case {scalar(case.get('case_id', ''))}: "
                        f"{len(entries)} artefacts, verdict {body['verdict']}",
                "distribution": "0",
                "threat_level_id": "2",
                "analysis": "2",
                "published": False,
                "Attribute": attributes,
                "Tag": [{"name": "dastavej:evidence"}],
                "Object": [],
            }
        }
    elif args.format == "json":
        witness = read_json(layout["witness"], what="witness.json")
        doc = {"case": case, "seal": seal, "witness": witness, "verify": body, "manifest": entries}
    else:
        return 2
    # an --out path in a folder that is not there is a sentence, not a traceback
    try:
        with _atomic_io().writing(args.out) as fh:
            json.dump(doc, fh, indent=2, sort_keys=(args.format == "json"))
            fh.write("\n")
    except OSError as exc:
        sys.stderr.write(f"dastavej: cannot write {args.out}: {exc.strerror or exc}\n")
        return 2
    if args.format == "misp":
        print(json.dumps({"format": "misp", "attributes": len(attributes), "out": args.out}))
    else:
        print(json.dumps({"format": "json", "artefacts": len(entries), "out": args.out}))
    return 0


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
    a.add_argument("files", nargs="*")
    a.add_argument("--unpack", default=None, metavar="ARCHIVE",
                   help="also add this zip or tar as an artefact, and each file in it as its own "
                        "artefact (unsafe member paths, links and name collisions are refused)")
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

    w = sub.add_parser("witness", help="a second key signs the root it saw, so the root has a time it did not choose")
    w.add_argument("case_dir")
    w.add_argument("--sign-key", required=True, help="the witness's 32-byte Ed25519 seed (or 64 hex characters)")
    w.add_argument("--name", required=True, help="who the signature is from")
    w.add_argument("--seen-at", default=None, help="the time they saw it (default: now, UTC)")
    w.set_defaults(func=cmd_witness)

    t = sub.add_parser("timestamp", help="store an RFC 3161 timestamp token for this case's root")
    t.add_argument("case_dir")
    t.add_argument("--token", required=True, help="the .tsr a TSA returned")
    t.add_argument("--tsa", help="which TSA issued it, named in the record")
    t.set_defaults(func=cmd_timestamp)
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
