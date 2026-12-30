"""The chain has to catch what a plain hash list cannot.

Each test builds a real case with the shipped CLI and then breaks it in one
way, so the assertion is about dastavej's behaviour and not about a mock.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Prefer the installed command, so the suite exercises the console entry point and
# not only the module path. DASTAVEJ_CLI pins it; otherwise PATH decides, and the
# module in the repo is the last resort for a checkout with nothing installed.
def _find(name):
    beside = os.path.join(os.path.dirname(sys.executable), name)
    return beside if os.path.exists(beside) else shutil.which(name)


CLI = os.environ.get("DASTAVEJ_CLI") or _find("dastavej") or os.path.join(ROOT, "dastavej.py")


def run(*args):
    argv = ([sys.executable, CLI] if CLI.endswith(".py") else [CLI]) + list(args)
    return subprocess.run(argv, capture_output=True, text=True)


def sealed_case(tmp_path):
    case = str(tmp_path / "case")
    (tmp_path / "a.txt").write_text("first artefact\n")
    (tmp_path / "b.txt").write_text("second artefact\n")
    assert run("init", case, "--case-id", "T-1", "--examiner", "tester").returncode == 0
    assert run("add", case, str(tmp_path / "a.txt"), str(tmp_path / "b.txt")).returncode == 0
    assert run("seal", case).returncode == 0
    return case


def test_untouched_case_verifies_intact(tmp_path):
    case = sealed_case(tmp_path)
    out = run("verify", case, "--json")
    assert out.returncode == 0, out.stderr
    report = json.loads(out.stdout)
    assert report["verdict"] == "intact"
    assert report["findings"] == []


def test_a_changed_byte_is_caught_and_named(tmp_path):
    case = sealed_case(tmp_path)
    target = sorted(f for f in os.listdir(os.path.join(case, "artefacts")) if "a.txt" in f)[0]
    path = os.path.join(case, "artefacts", target)
    with open(path, "a", encoding="utf-8") as fh:
        fh.write("tampered\n")
    report = json.loads(run("verify", case, "--json").stdout)
    assert report["verdict"] != "intact"
    codes = [f["check"] for f in report["findings"]]
    assert "DSV-001" in codes, codes
    assert any(f.get("artefact", "").endswith(target) for f in report["findings"]), report["findings"]


def test_a_rewritten_manifest_line_is_caught(tmp_path):
    """The scenario a sha256sum list cannot catch."""
    case = sealed_case(tmp_path)
    arts = os.path.join(case, "artefacts")
    manifest = os.path.join(case, "manifest.jsonl")
    target = sorted(os.listdir(arts))[0]
    with open(os.path.join(arts, target), "a", encoding="utf-8") as fh:
        fh.write("rewritten\n")
    import hashlib
    new_hash = hashlib.sha256(open(os.path.join(arts, target), "rb").read()).hexdigest()
    lines = [json.loads(l) for l in open(manifest, encoding="utf-8")]
    prev = "0" * 64
    for entry in lines:
        if entry["artefact"].endswith(target):
            entry["sha256"] = new_hash
        entry.pop("entry_hash", None)
        entry["prev"] = prev
        body = {k: v for k, v in entry.items() if k != "entry_hash"}
        entry["entry_hash"] = hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
        prev = entry["entry_hash"]
    with open(manifest, "w", encoding="utf-8") as fh:
        for entry in lines:
            fh.write(json.dumps(entry, sort_keys=True) + "\n")
    report = json.loads(run("verify", case, "--json").stdout)
    assert report["verdict"] != "intact"
    codes = [f["check"] for f in report["findings"]]
    assert codes, report["findings"]
    assert report["verdict"] != "intact"


def test_an_unrecorded_file_is_caught(tmp_path):
    case = sealed_case(tmp_path)
    with open(os.path.join(case, "artefacts", "dropped.txt"), "w", encoding="utf-8") as fh:
        fh.write("not in the manifest\n")
    report = json.loads(run("verify", case, "--json").stdout)
    assert report["verdict"] != "intact"
    codes = [f["check"] for f in report["findings"]]
    assert "DSV-003" in codes, report["findings"]


def test_the_same_files_sealed_twice_are_two_cases_and_one_case_verifies_to_one_hash(tmp_path):
    """The seal carries a time, and that is what makes a report hash move between intakes.

    Two separate intakes of one set of files are two cases: the seal records when it was made, so
    the roots differ even when every artefact hashes the same. What does not move is the hash of one
    case's report - two verifies of the same folder print one report_sha256. Both halves are the
    claim in the README's Limits section, and a test of only the second would pass while the first
    was false, which is the shape the limit exists to name.
    """
    import time

    src = tmp_path / "src"
    src.mkdir()
    (src / "a.txt").write_text("first artefact\n")
    (src / "b.txt").write_text("second artefact\n")

    def intake(name):
        case = str(tmp_path / name)
        assert run("init", case, "--case-id", "T-2", "--examiner", "tester").returncode == 0
        assert run("add", case, str(src / "a.txt"), str(src / "b.txt")).returncode == 0
        assert run("seal", case).returncode == 0
        return case

    first = intake("case-one")
    # the seal's time is part of the root at one-second resolution, so the second intake has to
    # land in a different second or this asserts nothing: a test that passed in the same second
    # would be passing because the clock had not moved, not because the claim holds
    time.sleep(1.05)
    second = intake("case-two")

    one = json.loads(run("verify", first, "--json").stdout)
    two = json.loads(run("verify", second, "--json").stdout)
    assert one["seal_root"] != two["seal_root"]
    assert one["report_sha256"] != two["report_sha256"]
    assert [e["sha256"] for e in map(json.loads, open(os.path.join(first, "manifest.jsonl")))] == \
        [e["sha256"] for e in map(json.loads, open(os.path.join(second, "manifest.jsonl")))]

    again = json.loads(run("verify", first, "--json").stdout)
    assert again["report_sha256"] == one["report_sha256"]
