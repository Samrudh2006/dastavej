"""Edge cases the happy path does not reach: a run that added nothing, an empty
key file, and one finding per fact.

Each of these was a real behaviour of the tool, found by trying it rather than by
reading it: `add` exited 0 after copying no files at all, a zero-byte key file
sealed a case with a signature computed over an empty key, and an artefact whose
hash and size both changed produced two DSV-001 findings for one fact.
"""

from __future__ import annotations

import io
import json
import os
import shutil
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import dastavej  # noqa: E402
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from temp_root import mkcase  # noqa: E402


class Case(unittest.TestCase):
    def setUp(self):
        self.tmp = mkcase(prefix="dastavej-edge-")
        self.case = os.path.join(self.tmp, "case")
        self.file = os.path.join(self.tmp, "notes.txt")
        with open(self.file, "wb") as fh:
            fh.write(b"one line of an exhibit\n")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = dastavej.main(argv)
        return code, out.getvalue(), err.getvalue()

    def build(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        code, _, err = self.run_cli(["add", self.case, self.file])
        self.assertEqual(code, 0, err)
        code, _, err = self.run_cli(["seal", self.case])
        self.assertEqual(code, 0, err)


class TestAdd(Case):
    def test_add_with_no_real_file_is_a_usage_error(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        code, out, err = self.run_cli(["add", self.case, os.path.join(self.tmp, "not-here.txt")])
        self.assertEqual(code, 2, "a run that copied nothing reported success")
        self.assertIn("nothing was added", err)
        self.assertFalse(os.path.exists(os.path.join(self.case, "manifest.jsonl")))

    def test_adding_to_a_sealed_case_says_the_seal_no_longer_covers_it(self):
        self.build()
        code, _, err = self.run_cli(["add", self.case, self.file])
        self.assertEqual(code, 0, err)
        self.assertIn("run seal again", err)


class TestKey(Case):
    def test_an_empty_key_file_does_not_seal(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        self.run_cli(["add", self.case, self.file])
        empty = os.path.join(self.tmp, "empty.key")
        open(empty, "wb").close()
        code, _, err = self.run_cli(["seal", self.case, "--key", empty])
        self.assertEqual(code, 2, "a zero-byte key sealed a case")
        self.assertIn("empty key signs nothing", err)
        self.assertFalse(os.path.exists(os.path.join(self.case, "seal.json")))

    def test_an_empty_key_file_does_not_verify(self):
        self.build()
        empty = os.path.join(self.tmp, "empty.key")
        open(empty, "wb").close()
        code, _, err = self.run_cli(["verify", self.case, "--key", empty])
        self.assertEqual(code, 2)
        self.assertIn("empty key signs nothing", err)


class TestSeal(Case):
    """A seal written without a count is described, not crashed into a sentence.

    verify() built the DSV-005 detail with an f-string, so a seal with no count
    printed "seal records None artefacts" - Python's None in the middle of a
    sentence - and the tab printed "undefined". Both say what happened now, and
    the two reports have to agree because they are the same report.
    """

    def _seal_without(self, field):
        self.build()
        path = os.path.join(self.case, "seal.json")
        with open(path, encoding="utf-8") as fh:
            seal = json.load(fh)
        seal.pop(field, None)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(seal, fh, indent=2)
            fh.write("\n")
        return self.run_cli(["verify", self.case])

    def test_a_seal_with_no_count_says_so_in_words(self):
        code, out, _ = self._seal_without("count")
        self.assertEqual(code, 0)
        self.assertIn("seal records no artefact count, manifest holds 1", out)
        self.assertNotIn("None", out, "the sentence carries Python's None")

    def test_a_seal_with_a_null_count_says_the_same_thing(self):
        self.build()
        path = os.path.join(self.case, "seal.json")
        with open(path, encoding="utf-8") as fh:
            seal = json.load(fh)
        seal["count"] = None
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(seal, fh, indent=2)
            fh.write("\n")
        code, out, _ = self.run_cli(["verify", self.case])
        self.assertEqual(code, 0)
        self.assertIn("seal records no artefact count, manifest holds 1", out)


class TestMalformed(Case):
    """A case folder that is not a case is refused by name, not by traceback.

    verify() read entry["artefact"] straight off whatever the manifest held, so a
    manifest of two empty objects ended in KeyError and a Python traceback. A
    forensic tool handed a doctored manifest is exactly the moment it must not
    fall over, and a traceback says nothing about which entry is wrong.
    """

    def bad_case(self, manifest):
        os.makedirs(os.path.join(self.case, "artefacts"), exist_ok=True)
        with open(os.path.join(self.case, "manifest.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(manifest)
        with open(os.path.join(self.case, "seal.json"), "w", encoding="utf-8") as fh:
            fh.write('{"root": "00", "count": 2}\n')
        return self.case

    def test_entries_without_fields_are_refused_by_name(self):
        self.bad_case("{}\n{}\n")
        code, out, err = self.run_cli(["verify", self.case])
        self.assertEqual(code, 2)
        self.assertIn("entry 1 has no", err)
        self.assertIn("not a manifest dastavej wrote", err)
        self.assertNotIn("Traceback", err)

    def test_a_line_that_is_not_json_is_refused_by_line(self):
        self.bad_case("not json at all\n")
        code, out, err = self.run_cli(["verify", self.case])
        self.assertEqual(code, 2)
        self.assertIn("line 1 is not JSON", err)
        self.assertNotIn("Traceback", err)

    def test_report_writes_nothing_when_the_manifest_is_malformed(self):
        self.bad_case("{}\n")
        out_path = os.path.join(self.tmp, "misp.json")
        code, out, err = self.run_cli(["report", self.case, "--format", "misp", "--out", out_path])
        self.assertEqual(code, 2)
        self.assertFalse(os.path.exists(out_path), "a malformed case still produced a report")

    def test_a_case_file_that_is_not_json_is_refused(self):
        self.build()
        with open(os.path.join(self.case, "case.json"), "w", encoding="utf-8") as fh:
            fh.write("not json")
        code, out, err = self.run_cli(["verify", self.case])
        self.assertEqual(code, 2)
        self.assertIn("case.json is not JSON", err)
        self.assertNotIn("Traceback", err)

    def test_a_seal_that_is_not_json_is_refused(self):
        self.build()
        with open(os.path.join(self.case, "seal.json"), "w", encoding="utf-8") as fh:
            fh.write("not json")
        code, out, err = self.run_cli(["verify", self.case])
        self.assertEqual(code, 2)
        self.assertIn("seal.json is not JSON", err)
        self.assertNotIn("Traceback", err)

    def test_a_seal_that_is_a_list_is_refused(self):
        self.build()
        with open(os.path.join(self.case, "seal.json"), "w", encoding="utf-8") as fh:
            fh.write("[1, 2]")
        code, out, err = self.run_cli(["verify", self.case])
        self.assertEqual(code, 2)
        self.assertIn("seal.json is not a JSON object", err)
        self.assertNotIn("Traceback", err)

    def test_a_real_case_still_verifies(self):
        self.build()
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        self.assertEqual(code, 0, err)
        self.assertIn('"verdict": "intact"', out)


class TestFindings(Case):
    def test_a_changed_hash_and_size_is_one_finding(self):
        self.build()
        target = os.path.join(self.case, "artefacts", "0001_notes.txt")
        with open(target, "ab") as fh:
            fh.write(b"and a line that was not there at intake\n")
        report = dastavej.verify(self.case)
        content = [f for f in report["findings"] if f["check"] == "DSV-001"]
        self.assertEqual(len(content), 1, "one changed artefact produced %d findings" % len(content))
        self.assertIn("also", content[0]["detail"], "the size change is not mentioned in the finding")

    def test_a_manifest_size_edit_alone_is_a_finding(self):
        self.build()
        path = os.path.join(self.case, "manifest.jsonl")
        with open(path, encoding="utf-8") as fh:
            entries = [json.loads(line) for line in fh if line.strip()]
        entries[0]["size"] = entries[0]["size"] + 1
        entries[0]["entry_hash"] = dastavej.entry_hash(entries[0])
        with open(path, "w", encoding="utf-8") as fh:
            for entry in entries:
                fh.write(dastavej.canonical(entry) + "\n")
        report = dastavej.verify(self.case)
        codes = {f["check"] for f in report["findings"]}
        self.assertIn("DSV-001", codes, "an edited size was not reported as a content finding")
        self.assertEqual(report["verdict"], "altered")


if __name__ == "__main__":
    unittest.main()


def test_human_output_strips_control_characters():
    """An artefact name is the stranger's text: printed raw, ESC rewrites the line.

    The JSON report keeps the raw value, because a parser reads it as data; the
    terminal gets the printable form. Both are checked here so neither drifts.
    """
    import dastavej

    assert dastavej.printable("evil\x1b[31mred.txt") == "evil[31mred.txt"
    assert dastavej.printable("two\nlines\tand a tab") == "two\nlines\tand a tab"
    assert dastavej.printable("carriage\rreturn") == "carriagereturn"


def test_add_into_a_case_folder_assembled_by_hand():
    """A hand-made case has no artefacts directory and no case_id in case.json.

    `add` is the command that makes the directory, so it has to make it: this was
    a FileNotFoundError traceback, and then a KeyError on the missing case id.
    """
    import json
    import os
    import subprocess
    import sys
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        case = os.path.join(tmp, "case")
        os.makedirs(case)
        with open(os.path.join(case, "case.json"), "w", encoding="utf-8") as fh:
            json.dump({"examiner": ""}, fh)
        artefact = os.path.join(tmp, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        added = subprocess.run([sys.executable, os.path.join(root, "dastavej.py"), "add", case, artefact],
                               capture_output=True, text=True)
        assert added.returncode == 0, added.stderr
        assert json.loads(added.stdout)["case_id"] == ""
        assert os.path.isdir(os.path.join(case, "artefacts"))
        sealed = subprocess.run([sys.executable, os.path.join(root, "dastavej.py"), "seal", case],
                                capture_output=True, text=True)
        assert sealed.returncode == 0, sealed.stderr


def test_an_artefact_replaced_by_a_directory_is_a_missing_artefact():
    """A recorded artefact can arrive as a directory: an unzip, or a rename.

    That was an IsADirectoryError traceback in sha256_file. The fact is the same
    as a missing artefact, and it says so in the words the tab uses, because the
    tab never receives a directory and could not tell the two apart.
    """
    import json
    import os
    import subprocess
    import sys
    import tempfile

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with tempfile.TemporaryDirectory() as tmp:
        case = os.path.join(tmp, "case")
        artefact = os.path.join(tmp, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        for argv in (["init", case, "--case-id", "D-1"], ["add", case, artefact], ["seal", case]):
            result = subprocess.run([sys.executable, os.path.join(root, "dastavej.py")] + argv,
                                    capture_output=True, text=True)
            assert result.returncode == 0, result.stderr
        name = sorted(os.listdir(os.path.join(case, "artefacts")))[0]
        os.remove(os.path.join(case, "artefacts", name))
        os.makedirs(os.path.join(case, "artefacts", name))
        result = subprocess.run([sys.executable, os.path.join(root, "dastavej.py"), "verify", case, "--json"],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        body = json.loads(result.stdout)
        assert [f["check"] for f in body["findings"]] == ["DSV-002"], body["findings"]
        assert body["findings"][0]["detail"] == "%s is not in the case folder" % name


def test_a_doctored_case_id_is_named_by_type_in_the_export():
    """A list where a case id belongs is not rendered as a Python repr.

    The page renders the same field with JavaScript's String(), so a repr in the
    export would make the two MISP files differ on a case that is already broken.
    """
    import json
    import os
    import subprocess
    import sys
    import tempfile

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    with tempfile.TemporaryDirectory() as tmp:
        case = os.path.join(tmp, "case")
        artefact = os.path.join(tmp, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        for argv in (["init", case, "--case-id", "E-1"], ["add", case, artefact], ["seal", case]):
            result = subprocess.run([sys.executable, os.path.join(root, "dastavej.py")] + argv,
                                    capture_output=True, text=True)
            assert result.returncode == 0, result.stderr
        with open(os.path.join(case, "case.json"), encoding="utf-8") as fh:
            doc = json.load(fh)
        doc["case_id"] = ["E-1"]
        with open(os.path.join(case, "case.json"), "w", encoding="utf-8") as fh:
            json.dump(doc, fh)
        out = os.path.join(tmp, "misp.json")
        result = subprocess.run([sys.executable, os.path.join(root, "dastavej.py"), "report", case,
                                 "--format", "misp", "--out", out], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
        with open(out, encoding="utf-8") as fh:
            event = json.load(fh)
        text = [a["value"] for a in event["Event"]["Attribute"] if a["type"] == "text"][0]
        assert text.startswith("<array> seal "), text
        assert "count 1 verdict intact" in text, text


def test_the_render_guard_refuses_to_pass_having_checked_nothing():
    """A 5xx is skipped rather than failed, so that a CDN's bad minute is not red.

    That tolerance has a floor: if every remote check was skipped there is nothing
    left to call a pass. --assume-unverified forces that state, and the guard has
    to refuse it - the same rule as a TSA verifier that passes when the dependency
    is missing.
    """
    import os
    import subprocess
    import sys

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run([sys.executable, os.path.join(root, "scripts", "check_readme_render.py"),
                             "--assume-unverified"], capture_output=True, text=True)
    assert result.returncode == 1, result.stdout
    assert "verified nothing about the README's rendering" in result.stdout


def test_the_generator_guard_refuses_a_run_with_no_cases():
    """Its denominator is what it checked, so a narrowed run must not read as a pass."""
    import os
    import subprocess
    import sys

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    result = subprocess.run([sys.executable, os.path.join(root, "scripts", "check_generators.py"),
                             "--only", "not/a/real/artefact"], capture_output=True, text=True)
    assert result.returncode == 1, result.stdout
    assert "would check nothing" in result.stdout


def test_the_worktree_guard_hashes_the_way_git_does():
    """The guard's own hashing rule, pinned against git's.

    Its subject is a file git calls clean whose content differs from the index, so
    the only thing that must be exactly right is the blob hash: get that wrong and
    the guard either misses the case or invents it.
    """
    import os
    import subprocess
    import sys

    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    sys.path.insert(0, os.path.join(root, "scripts"))
    import check_worktree_matches_index as guard

    sample = os.path.join(root, "scripts", "check_all.json")
    with open(sample, "rb") as fh:
        data = fh.read()
    theirs = subprocess.run(["git", "hash-object", sample], cwd=root,
                            capture_output=True, text=True).stdout.strip()
    assert guard.blob_sha("scripts/check_all.json") == theirs


class TestBomInManifest(Case):
    """A manifest saved by a Windows editor carries a BOM, and that is not a foreign manifest.

    verify refused it with "manifest.jsonl line 1 is not JSON (Unexpected UTF-8 BOM)", while the
    page read the same folder and printed a report: the page's UTF-8 decoder drops a BOM, the
    tool's did not. Two answers to one folder, and the refusal was the wrong one: the lines are
    dastavej's own, and the honest finding is the one the page gave, DSV-006, because the bytes
    on disk are no longer the bytes that were sealed.
    """

    def test_a_bom_is_read_away_and_the_bytes_are_still_checked(self):
        self.build()
        path = os.path.join(self.case, "manifest.jsonl")
        with open(path, "rb") as fh:
            body = fh.read()
        with open(path, "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + body)
        code, out, err = self.run_cli(["verify", self.case, "--json", "--fail-on", "high"])
        self.assertEqual(code, 1, err)
        body = json.loads(out)
        self.assertEqual([f["check"] for f in body["findings"]], ["DSV-006"],
                         "a BOM in the manifest has to be one finding: the bytes changed")
        self.assertIn("manifest bytes are not the bytes that were sealed",
                      body["findings"][0]["detail"])

    def test_init_does_not_call_a_manifest_with_a_bom_foreign(self):
        os.makedirs(self.case, exist_ok=True)
        entry = {"seq": 1, "artefact": "0001_notes.txt", "sha256": "0" * 64, "size": 1,
                 "prev": "0" * 64, "entry_hash": "0" * 64}
        with open(os.path.join(self.case, "manifest.jsonl"), "wb") as fh:
            fh.write(b"\xef\xbb\xbf" + json.dumps(entry).encode() + b"\n")
        code, out, err = self.run_cli(["init", self.case, "--case-id", "B-1"])
        # read with plain utf-8 this manifest looked foreign and init refused to touch the
        # folder; the three bytes in front do not change whose lines these are
        self.assertEqual(code, 0, err)
        self.assertTrue(os.path.exists(os.path.join(self.case, "case.json")))


class TestOutsideTheCase(Case):
    """A manifest that names a file outside the case folder is reported, not read.

    verify joined artefacts/ with whatever the entry said, so an entry reading "../outside.txt"
    made it hash a file beside the case and put that file's size and hash in the report: a case
    folder able to point the tool at anything on the machine. The page can only read what it was
    handed and says the file is not in the case folder; the tool now says the same, in the same
    words, which is also what makes the two reports agree on such a case.
    """

    def test_an_entry_that_climbs_out_is_reported_not_read(self):
        self.build()
        with open(os.path.join(self.tmp, "outside.txt"), "wb") as fh:
            fh.write(b"a file beside the case, not in it\n")
        path = os.path.join(self.case, "manifest.jsonl")
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().strip().split("\n")
        entry = json.loads(lines[0])
        entry["artefact"] = "../outside.txt"
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("\n".join([json.dumps(entry)] + lines[1:]) + "\n")
        code, out, err = self.run_cli(["verify", self.case, "--json", "--fail-on", "high"])
        self.assertEqual(code, 1, err)
        body = json.loads(out)
        details = [f["detail"] for f in body["findings"]]
        self.assertIn("../outside.txt is not in the case folder", details)
        self.assertFalse(any("now hashes to" in d for d in details),
                         "verify read a file outside the case folder and reported on it")


class TestWrongManifestName(Case):
    """A manifest named manifest.json is refused by name, not reported on.

    verify read no manifest, so it answered a folder whose manifest had been renamed with
    "seal records 2 artefacts, manifest holds 0" and two files called unrecorded: three true
    sentences about the wrong thing. The page accepted manifest.json and said "Intact" about
    the same folder, which is worse. Both now say one sentence.
    """

    def test_manifest_json_is_named_not_ignored(self):
        self.build()
        os.rename(os.path.join(self.case, "manifest.jsonl"), os.path.join(self.case, "manifest.json"))
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        self.assertEqual(code, 2, "a case whose manifest is renamed verified as if it had none")
        self.assertIn("manifest.json is not a manifest dastavej reads: dastavej writes manifest.jsonl", err)


class TestNestedUnrecorded(Case):
    """A file added inside an artefact subfolder is a finding, and named by its path.

    verify listed the top level of artefacts/ only, so a case whose artefacts live in a
    subfolder (a manifest entry "0001_sub/x.txt") could have a file added inside that folder
    and report intact. The page, which has the paths, reported it. One folder, two answers;
    the tool now walks the tree and names the file the way the page does.
    """

    def test_a_file_inside_a_subfolder_is_reported_with_its_path(self):
        self.run_cli(["init", self.case, "--case-id", "N-1"])
        sub = os.path.join(self.tmp, "sub")
        os.makedirs(sub, exist_ok=True)
        with open(os.path.join(sub, "x.txt"), "wb") as fh:
            fh.write(b"an exhibit kept in a subfolder\n")
        self.run_cli(["add", self.case, os.path.join(sub, "x.txt")])
        self.run_cli(["seal", self.case])
        recorded = dastavej.read_manifest(self.case)[0]["artefact"]
        os.makedirs(os.path.join(self.case, "artefacts", "0001_sub"), exist_ok=True)
        os.rename(os.path.join(self.case, "artefacts", recorded),
                  os.path.join(self.case, "artefacts", "0001_sub", "x.txt"))
        entry = dastavej.read_manifest(self.case)[0]
        entry["artefact"] = "0001_sub/x.txt"
        entry["entry_hash"] = dastavej.entry_hash(entry)
        with open(os.path.join(self.case, "manifest.jsonl"), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        with open(os.path.join(self.case, "artefacts", "0001_sub", "extra.txt"), "wb") as fh:
            fh.write(b"added after the seal\n")
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        self.assertEqual(code, 0, err)
        body = json.loads(out)
        details = [f["detail"] for f in body["findings"] if f["check"] == "DSV-003"]
        self.assertIn("0001_sub/extra.txt is in the case folder and not in the manifest", details)


class TestReadmeCountWrite(unittest.TestCase):
    """--write sets the badge, the alt and the spoken count, so a test can be added in one step.

    Every added test used to mean three hand edits in the README plus one literal in
    check_generators.py, and a miss turned an unrelated push red. This proves the write path
    fixes a wrong number in all three places and that the check then passes.
    """

    @staticmethod
    def _count(root):
        import glob
        import re
        total = 0
        for p in sorted(glob.glob(os.path.join(root, "tests", "test_*.py"))):
            with open(p, encoding="utf-8") as fh:
                total += len(re.findall(r"^\s*def test_", fh.read(), re.M))
        return total

    def test_a_count_past_a_hundred_is_written_and_read_in_words(self):
        """At a hundred the phrase is "one hundred and one", and the guard used to break there.

        spoken() refused anything past ninety-nine, so --write exited non-zero on a suite that
        had just passed a hundred tests, and the spoken pattern stopped at the first word, so a
        count written with spaces matched nothing and the check passed on zero counts.
        """
        import sys as _sys
        _sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                         "scripts"))
        import check_readme_claims as guard
        self.assertEqual(guard.spoken(100), "one hundred")
        self.assertEqual(guard.spoken(101), "one hundred and one")
        self.assertEqual(guard.read_spoken("one hundred and one"), 101)
        self.assertEqual(guard.read_spoken("ninety-six"), 96)
        self.assertIsNone(guard.read_spoken("a great many"))
        self.assertEqual(guard.SPOKEN.findall("of the one hundred and one tests"),
                         ["one hundred and one"])

    def test_write_fixes_all_three_and_the_check_passes(self):
        import subprocess
        import sys
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        guard = os.path.join(root, "scripts", "check_readme_claims.py")
        with open(os.path.join(root, "README.md"), encoding="utf-8") as fh:
            text = fh.read()
        broken = (text.replace('alt="tests: ', 'alt="tests: 4')
                        .replace("badge/tests-", "badge/tests-4"))
        tmp = mkcase(prefix="dastavej-readme-")
        self.addCleanup(shutil.rmtree, tmp, True)
        path = os.path.join(tmp, "README.md")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(broken)
        before = subprocess.run([sys.executable, guard, "--readme", path], capture_output=True, text=True)
        self.assertEqual(before.returncode, 1, before.stdout)
        wrote = subprocess.run([sys.executable, guard, "--readme", path, "--write"], capture_output=True, text=True)
        self.assertEqual(wrote.returncode, 0, wrote.stdout)
        after = subprocess.run([sys.executable, guard, "--readme", path], capture_output=True, text=True)
        self.assertEqual(after.returncode, 0, after.stdout)
        with open(path, encoding="utf-8") as fh:
            fixed = fh.read()
        self.assertIn("badge/tests-%d-" % self._count(root), fixed)
        self.assertIn('alt="tests: %d"' % self._count(root), fixed)


class TestLongName(Case):
    """A file whose name cannot survive the sequence prefix is refused, with the reason.

    add copied to artefacts/<seq>_<name>; a name already at the 255-byte filesystem limit became
    260 bytes and the copy failed with "cannot copy", which reads like a permission problem. The
    page had the worse version of it: it accepted the file, sealed it, and handed the reader a zip
    that could not be unzipped on disk, so the case it produced could never be verified.
    """

    def test_a_name_too_long_for_the_prefix_is_named_and_refused(self):
        long_name = "x" * 251 + ".txt"
        source = os.path.join(self.tmp, long_name)
        with open(source, "w", encoding="utf-8") as fh:
            fh.write("a name at the limit\n")
        self.run_cli(["init", self.case, "--case-id", "L-1"])
        code, out, err = self.run_cli(["add", self.case, source])
        self.assertEqual(code, 2)
        self.assertIn("over the 255-byte limit most filesystems allow", err)
        self.assertIn("rename the file shorter", err)
        self.assertEqual(os.listdir(os.path.join(self.case, "artefacts")), [])
        self.assertFalse(os.path.exists(os.path.join(self.case, "manifest.jsonl")))


class TestTimestampToken(Case):
    """An RFC 3161 token is stored and reported honestly: unverified, with the root it covers.

    This build cannot verify a token (X.509 and CMS are not in the standard library), and a report
    that stayed silent about a token, or passed it, would be claiming a check it did not do. What
    it can do is prove the token file has not changed since it was stored and name the root it is
    for, and say plainly that the token itself is unchecked.
    """

    def token(self, body=b"\x30\x82\x01\x02fake-der"):
        path = os.path.join(self.tmp, "stamp.tsr")
        with open(path, "wb") as fh:
            fh.write(body)
        return path

    def test_a_stored_token_is_reported_unverified_and_names_its_root(self):
        self.build()
        code, out, err = self.run_cli(["timestamp", self.case, "--token", self.token(), "--tsa", "tsa.example"])
        self.assertEqual(code, 0, err)
        record = json.loads(out)
        self.assertEqual(record["tsa"], "tsa.example")
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        self.assertEqual(code, 0, err)
        body = json.loads(out)
        self.assertEqual(body["timestamp"]["status"], "unverified")
        checks = [f["check"] for f in body["findings"]]
        self.assertEqual(checks, ["DSV-011"], "a token has to be the one finding, and only when it is there")
        self.assertIn("cannot verify it", body["findings"][0]["detail"])
        self.assertIn("openssl ts -verify", body["findings"][0]["detail"])

    def test_a_file_that_is_not_der_is_refused(self):
        self.build()
        code, out, err = self.run_cli(["timestamp", self.case, "--token", self.token(b"not a token\n")])
        self.assertEqual(code, 2)
        self.assertIn("does not start with a DER SEQUENCE", err)
        self.assertFalse(os.path.exists(os.path.join(self.case, "timestamp.json")))

    def test_a_token_changed_after_it_was_stored_is_a_finding(self):
        self.build()
        self.run_cli(["timestamp", self.case, "--token", self.token()])
        with open(os.path.join(self.case, "timestamp.token"), "ab") as fh:
            fh.write(b"\x00")
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        self.assertEqual(code, 0, err)
        body = json.loads(out)
        details = [f["detail"] for f in body["findings"] if f["check"] == "DSV-011"]
        self.assertIn("timestamp.token is not the token that was stored", details)
        self.assertEqual(body["timestamp"]["status"], "invalid")

    def test_a_token_for_another_root_is_a_finding(self):
        self.build()
        self.run_cli(["timestamp", self.case, "--token", self.token()])
        path = os.path.join(self.case, "timestamp.json")
        with open(path, encoding="utf-8") as fh:
            record = json.load(fh)
        record["root"] = "0" * 64
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(record) + "\n")
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        body = json.loads(out)
        details = [f["detail"] for f in body["findings"] if f["check"] == "DSV-011"]
        self.assertTrue(any("the timestamp covers root 0000000000000000" in d for d in details), details)


class TestUnpackArchive(Case):
    """Evidence arrives as a zip, and unpacking one is where a tool can be talked into writing
    outside the case. Each refusal here is a member name or a link type the archive chose, not the
    reader, so nothing in this class trusts one.
    """

    def archive(self, name, members):
        path = os.path.join(self.tmp, name)
        if name.endswith(".tar"):
            import tarfile
            with tarfile.open(path, "w") as tf:
                for member, body in members.items():
                    if body is None:
                        info = tarfile.TarInfo(member)
                        info.type = tarfile.SYMTYPE
                        info.linkname = "/etc/passwd"
                        tf.addfile(info)
                    else:
                        import io as _io
                        info = tarfile.TarInfo(member)
                        info.size = len(body)
                        tf.addfile(info, _io.BytesIO(body))
        else:
            import zipfile
            with zipfile.ZipFile(path, "w") as zf:
                for member, body in members.items():
                    zf.writestr(member, body)
        return path

    def test_a_zip_is_intaked_and_every_member_gets_its_own_hash(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        zip_path = self.archive("evidence.zip", {"logs/auth.log": "auth\n", "kernel.txt": "kern\n"})
        code, out, err = self.run_cli(["add", self.case, "--unpack", zip_path])
        self.assertEqual(code, 0, err)
        added = [a["artefact"] for a in json.loads(out)["added"]]
        self.assertEqual(added, ["0001_evidence.zip", "0002_auth.log", "0003_kernel.txt"],
                         "the archive is intaked first, then each member under its own name")
        code, _, err = self.run_cli(["seal", self.case])
        self.assertEqual(code, 0, err)
        code, out, err = self.run_cli(["verify", self.case, "--json"])
        body = json.loads(out)
        self.assertEqual(body["verdict"], "intact")
        self.assertEqual(body["artefacts"], 3)

    def test_a_member_that_climbs_out_is_refused_and_nothing_is_added(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        zip_path = self.archive("evil.zip", {"../escaped.txt": "x"})
        code, out, err = self.run_cli(["add", self.case, "--unpack", zip_path])
        self.assertEqual(code, 2)
        self.assertIn("leaves the folder it is unpacked into", err)
        self.assertEqual(os.listdir(os.path.join(self.case, "artefacts")), [],
                         "a refused archive left an artefact behind")

    def test_a_tar_member_that_is_a_link_is_refused(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        tar_path = self.archive("link.tar", {"link": None})
        code, out, err = self.run_cli(["add", self.case, "--unpack", tar_path])
        self.assertEqual(code, 2)
        self.assertIn("a link in evidence can point anywhere", err)

    def test_two_members_with_one_name_are_refused_rather_than_overwritten(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        zip_path = self.archive("dupe.zip", {"a/notes.txt": "1", "b/notes.txt": "2"})
        code, out, err = self.run_cli(["add", self.case, "--unpack", zip_path])
        self.assertEqual(code, 2)
        self.assertIn("two files with one name cannot both be added", err)

    def test_a_file_that_is_not_an_archive_is_named_not_unpacked(self):
        self.run_cli(["init", self.case, "--case-id", "E-1"])
        path = os.path.join(self.tmp, "notes.zip")
        with open(path, "wb") as fh:
            fh.write(b"not an archive at all\n")
        code, out, err = self.run_cli(["add", self.case, "--unpack", path])
        self.assertEqual(code, 2)
        self.assertIn("is not a zip or a tar", err)
