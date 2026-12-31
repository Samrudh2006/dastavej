#!/usr/bin/env python3
"""measure.py - what the chain of custody is worth, measured.

1. Intake.     Real files, hashed and sealed.
2. Clean check. An untouched case verifies intact, twice, with the same report hash.
3. Tampering.  Six tamper scenarios, each in its own copy of the case:
                 a byte changed in an artefact
                 an artefact deleted
                 an unrecorded file dropped into the case folder
                 an artefact changed and its manifest line rewritten to match
                 the manifest truncated
                 a witness record edited after it signed
               Every one has to be caught, and the finding has to name the right thing.
4. Interop.    The case exports to a MISP event that parses back.

    python3 measure.py [--out results/measurement.json]
"""

from __future__ import annotations

import argparse
import json
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import dastavej  # noqa: E402
import atomic_io  # every write goes through the temp-then-replace helper

WORK = os.path.join(HERE, "work")
CASE = os.path.join(WORK, "case")
CORPUS = os.path.join(HERE, "bench", "corpus")
ARTEFACTS = sorted(os.path.join(CORPUS, f) for f in os.listdir(CORPUS)
                   if os.path.isfile(os.path.join(CORPUS, f)))
if not ARTEFACTS:
    raise SystemExit("bench/corpus is empty: the intake set is a committed fixture, not this machine")


LOCK = os.path.join(HERE, "work.pid")


def _is_running_measure(pid: int) -> bool:
    """Is this pid a measure.py that is still running?

    `os.kill(pid, 0)` is not enough, and neither is the pid alone. A process killed while its parent
    has not reaped it stays a zombie, and `kill -0` succeeds on a zombie forever - the lock would
    refuse every later run with a pid that is a corpse. A reused pid is the other half: the number
    now belongs to something else. So the holder is alive only if its command line is readable and
    names measure.py, which a zombie's (empty) and an unrelated process's both fail.
    """
    try:
        with open("/proc/%d/cmdline" % pid, "rb") as fh:
            cmdline = fh.read()
    except OSError:
        return False
    return b"measure.py" in cmdline


def _take_lock() -> None:
    """Refuse to share this checkout's scratch directory with another run.

    work/case is one fixed path, so two runs in one checkout delete and rebuild each other's case:
    on 2026-12-31 a gate batch killed by a shell timeout left a measure.py running, the next batch
    started a fresh case underneath it, and check_measurement reported twelve figures differing from
    a "fresh run" that was hashing files another process was rewriting. Nothing in that report was a
    defect in the repository, and it read exactly like one.

    The lock names its pid so a run that was killed does not strand the next one: a dead pid is
    reclaimed, a live one is a real collision and refuses with the reason.
    """
    if os.path.exists(LOCK):
        try:
            with open(LOCK, encoding="utf-8") as fh:
                holder = int(fh.read().strip() or 0)
        except (OSError, ValueError):
            holder = 0
        if holder and holder != os.getpid() and _is_running_measure(holder):
            print(
                "measure.py: another run (pid %d) is using %s in this checkout. Its cases are "
                "rebuilt from scratch, so two runs at once compare each other's half-written "
                "case and report a repository fault that is not one. Wait for it, or kill it "
                "and run again - a dead pid is reclaimed automatically." % (holder, WORK))
            # 3, not 1: another process holding the scratch directory is "I could not look", not
            # "the measurement is wrong", and a caller that retries must be able to tell them apart
            raise SystemExit(3)
    with atomic_io.writing(LOCK) as fh:
        fh.write("%d\n" % os.getpid())


def _drop_lock() -> None:
    try:
        with open(LOCK, encoding="utf-8") as fh:
            if int(fh.read().strip() or 0) == os.getpid():
                os.unlink(LOCK)
    except (OSError, ValueError):
        pass


def fresh_case():
    _take_lock()
    if os.path.exists(WORK):
        shutil.rmtree(WORK)
    os.makedirs(WORK)
    dastavej.main(["init", CASE, "--case-id", "2026-014", "--examiner", "Samrudh Dwivedula",
                   "--description", "Chain of custody measurement"])
    files = ARTEFACTS
    dastavej.main(["add", CASE] + files)
    dastavej.main(["seal", CASE])
    return files


def copy_case(name):
    target = os.path.join(WORK, name)
    if os.path.exists(target):
        shutil.rmtree(target)
    shutil.copytree(CASE, target)
    return target


def tamper_change_byte(case):
    first = sorted(os.listdir(os.path.join(case, "artefacts")))[0]
    path = os.path.join(case, "artefacts", first)
    with open(path, "r+b") as fh:
        data = fh.read(1)
        fh.seek(0)
        fh.write(bytes([data[0] ^ 0xFF]) if data else b"X")
    return "changed a byte in " + first


def tamper_delete(case):
    first = sorted(os.listdir(os.path.join(case, "artefacts")))[0]
    os.remove(os.path.join(case, "artefacts", first))
    return "deleted " + first


def tamper_add_unrecorded(case):
    with open(os.path.join(case, "artefacts", "9999_extra.txt"), "w", encoding="utf-8") as fh:
        fh.write("planted\n")
    return "added 9999_extra.txt"


def tamper_rewrite_manifest(case):
    """Change an artefact and rewrite its manifest line so a naive hash list would pass."""
    entries = dastavej.read_manifest(case)
    first = entries[0]
    path = os.path.join(case, "artefacts", first["artefact"])
    with open(path, "ab") as fh:  # atomic-ok: a scratch case's own artefact, appended on purpose
        fh.write(b"\nplanted\n")
    first["sha256"] = dastavej.sha256_file(path)
    first["size"] = os.path.getsize(path)
    first["entry_hash"] = dastavej.entry_hash(first)
    entries[0] = first
    dastavej.write_manifest(case, entries)
    return "changed " + first["artefact"] + " and rewrote its manifest line"


def tamper_witness_edited(case):
    """A witness signs the root, then the time in the record is rewritten.

    seen_at is inside the signed bytes, so this is the scenario a record with an
    unprotected timestamp would pass: the tool has to report DSV-010 and name the
    signature, not the time.
    """
    seed_dir = tempfile.mkdtemp()
    seed = os.path.join(seed_dir, "witness.seed")
    dastavej.main(["keygen", seed])
    dastavej.main(["witness", case, "--sign-key", seed, "--name", "second key generated for the test",
                   "--seen-at", "2026-12-27T18:40:00Z"])
    path = os.path.join(case, "witness.json")
    with open(path, encoding="utf-8") as fh:
        record = json.load(fh)
    record["seen_at"] = "2020-01-01T00:00:00Z"
    with atomic_io.writing(path) as fh:
        json.dump(record, fh, indent=2)
        fh.write("\n")
    return "signed a witness record, then rewrote its seen_at"


def tamper_truncate_manifest(case):
    path = os.path.join(case, "manifest.jsonl")
    with open(path, "r", encoding="utf-8") as fh:
        lines = fh.readlines()
    with atomic_io.writing(path) as fh:
        fh.writelines(lines[:-1])
    return "dropped the last manifest entry"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=os.path.join(HERE, "results", "measurement.json"))
    ap.add_argument("--misp-out", default=os.path.join(HERE, "results", "misp-event.json"),
                    help="where to write the MISP export; a check points this at a temp file so a "
                         "verification cannot rewrite the record it is verifying")
    ap.add_argument("--checks-out", default=os.path.join(HERE, "results", "checks-index.json"),
                    help="the finding table the page renders; written from dastavej.FINDINGS so the "
                         "page cannot list a check the tool does not have, or miss one it does")
    ap.add_argument("--sample-out", default=os.path.join(HERE, "results", "sample-verify.json"),
                    help="where to write the sample tampered report the page renders, so it is a "
                         "report this run produced rather than one from an older corpus")
    args = ap.parse_args(argv)

    started = time.time()
    files = fresh_case()

    entries = dastavej.read_manifest(CASE)
    total_bytes = sum(e["size"] for e in entries)

    t0 = time.time()
    clean = dastavej.verify(CASE)
    clean_seconds = time.time() - t0
    clean_again = dastavej.verify(CASE)

    tamper_results = []
    sample = None
    for name, fn, expect in (
        ("changed_byte", tamper_change_byte, "DSV-001"),
        ("deleted_artefact", tamper_delete, "DSV-002"),
        ("unrecorded_file", tamper_add_unrecorded, "DSV-003"),
        ("rewritten_manifest", tamper_rewrite_manifest, "DSV-004"),
        ("truncated_manifest", tamper_truncate_manifest, "DSV-006"),
        ("witness_edited", tamper_witness_edited, "DSV-010"),
    ):
        case = copy_case(name)
        what = fn(case)
        result = dastavej.verify(case)
        if name == "rewritten_manifest":
            sample = result
        checks = sorted({f["check"] for f in result["findings"]})
        tamper_results.append(
            {
                "scenario": name,
                "what": what,
                "expected": expect,
                "found": checks,
                "detected": expect in checks,
                "verdict": result["verdict"],
                "findings": len(result["findings"]),
            }
        )

    if sample is not None:
        os.makedirs(os.path.dirname(args.sample_out) or ".", exist_ok=True)
        with atomic_io.writing(args.sample_out) as fh:
            json.dump(sample, fh, indent=2, sort_keys=True)
            fh.write("\n")

    # the checks table on the page, from the tool's own table: it was hand-kept
    # until 1.2.0 and had drifted to eight rows while the tool had nine
    os.makedirs(os.path.dirname(args.checks_out) or ".", exist_ok=True)
    with atomic_io.writing(args.checks_out) as fh:
        json.dump([{"id": k, "title": v["title"], "severity": v["severity"]}
                   for k, v in sorted(dastavej.FINDINGS.items())], fh, indent=2)
        fh.write("\n")

    misp_path = args.misp_out
    os.makedirs(os.path.dirname(misp_path), exist_ok=True)
    dastavej.main(["report", CASE, "--format", "misp", "--out", misp_path])
    with open(misp_path, encoding="utf-8") as fh:
        misp = json.load(fh)
    misp_ok = isinstance(misp.get("Event", {}).get("Attribute"), list)

    out = {
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": {"name": "dastavej", "version": dastavej.VERSION},
        "checks": len(dastavej.FINDINGS),
        "intake": {
            "artefacts": len(entries),
            "bytes": total_bytes,
            "files": [os.path.basename(f) for f in files],
        },
        "clean": {
            "verdict": clean["verdict"],
            "findings": clean["counts"]["findings"],
            "seconds": round(clean_seconds, 4),
            "bytes_per_second": int(total_bytes / clean_seconds) if clean_seconds > 0 else 0,
            "same_report_hash": clean["report_sha256"] == clean_again["report_sha256"],
            "report_sha256": clean["report_sha256"],
        },
        "tampering": {
            "scenarios": len(tamper_results),
            "detected": sum(1 for t in tamper_results if t["detected"]),
            "results": tamper_results,
        },
        "interop": {
            "misp_attributes": len(misp.get("Event", {}).get("Attribute", [])),
            "misp_parsed": misp_ok,
        },
        "elapsed_s": round(time.time() - started, 2),
    }
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with atomic_io.writing(args.out) as fh:
        json.dump(out, fh, indent=2)

    print(f"intake: {out['intake']['artefacts']} artefacts, {total_bytes} bytes")
    print(f"clean verify: {out['clean']['verdict']}, {out['clean']['findings']} findings, "
          f"{out['clean']['seconds']}s, same hash twice: {out['clean']['same_report_hash']}")
    print(f"tampering: {out['tampering']['detected']}/{out['tampering']['scenarios']} detected")
    for t in tamper_results:
        print(f"  {t['scenario']:<22} expected {t['expected']}  found {t['found']}  detected={t['detected']}")
    print(f"misp: {out['interop']['misp_attributes']} attributes, parsed={misp_ok}")
    print(f"wrote {args.out}")


import atexit  # noqa: E402

atexit.register(_drop_lock)


if __name__ == "__main__":
    main()
