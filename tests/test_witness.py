"""A witness record: a second key over the seal root, and what it can be asked.

The point of the record is that a time comes from someone other than the person
who sealed the case. So the tests are about the ways that claim can fail while
still looking like a file: the root is not this case's root, the signed time is
not the time in the file, the key that signed it is not the key the record
names. Each one has to be a finding, not a pass, and the record has to verify
with only the public key, after the witness's seed is gone.
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

import dastavej  # noqa: E402


class WitnessTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = os.path.join(self.tmp.name, "case")
        self.examiner = os.path.join(self.tmp.name, "examiner.seed")
        self.witness = os.path.join(self.tmp.name, "witness.seed")
        self.artefact = os.path.join(self.tmp.name, "a.txt")
        with open(self.artefact, "w", encoding="utf-8") as fh:
            fh.write("hello evidence\n")
        self.cli("init", self.case, "--case-id", "W1", "--examiner", "Samrudh")
        self.cli("add", self.case, self.artefact)
        self.cli("keygen", self.examiner)
        self.cli("keygen", self.witness)
        self.cli("seal", self.case, "--sign-key", self.examiner)

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args, expect=0):
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "dastavej.py")] + list(args),
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(result.returncode, expect, result.stderr or result.stdout)
        return result.stdout

    def witness_record(self):
        return json.load(open(os.path.join(self.case, "witness.json"), encoding="utf-8"))

    def write_witness(self, record):
        with open(os.path.join(self.case, "witness.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)

    def sign_witness(self, seen_at="2026-12-28T00:30:00Z"):
        self.cli("witness", self.case, "--sign-key", self.witness,
                 "--name", "second key generated for the test", "--seen-at", seen_at)
        return self.witness_record()

    def codes(self, body):
        return [f["check"] for f in body["findings"]]

    def test_the_record_verifies_with_only_the_public_key(self):
        """The witness's seed is deleted: their public key is all that is left."""
        record = self.sign_witness()
        os.remove(self.witness)
        os.remove(self.witness + ".pub")
        body = dastavej.verify(self.case, None, dastavej.read_key_bytes(self.examiner + ".pub", 32, "public key"))
        self.assertEqual(body["findings"], [])
        self.assertEqual(body["witness"]["status"], "verified")
        self.assertEqual(body["seal_signature"], "verified")
        self.assertEqual(record["root"], body["seal_root"])

    def test_a_record_for_another_root_is_a_finding(self):
        """Evidence added after the witness signed: the root they saw is not this one."""
        record = self.sign_witness()
        second = os.path.join(self.tmp.name, "b.txt")
        with open(second, "w", encoding="utf-8") as fh:
            fh.write("more evidence\n")
        self.cli("add", self.case, second)
        self.cli("seal", self.case, "--sign-key", self.examiner)
        body = dastavej.verify(self.case)
        self.assertEqual(self.codes(body), ["DSV-010"])
        self.assertIn("the witness saw root " + record["root"][:16], body["findings"][0]["detail"])
        self.assertEqual(body["witness"]["status"], "invalid")
        self.assertEqual(body["verdict"], "altered")

    def test_a_rewritten_seen_at_is_a_finding(self):
        """The time is inside the signed bytes: changing it breaks the signature."""
        record = self.sign_witness()
        record["seen_at"] = "2020-01-01T00:00:00Z"
        self.write_witness(record)
        body = dastavej.verify(self.case)
        self.assertEqual(self.codes(body), ["DSV-010"])
        self.assertIn("does not verify", body["findings"][0]["detail"])
        self.assertEqual(body["witness"]["status"], "invalid")

    def test_a_rewritten_witness_name_is_a_finding(self):
        record = self.sign_witness()
        record["witness"] = "Someone Else"
        self.write_witness(record)
        self.assertEqual(self.codes(dastavej.verify(self.case)), ["DSV-010"])

    def test_the_record_names_its_own_key_so_identity_comes_from_out_of_band(self):
        """A fresh key minting a fresh record verifies: the tool cannot say who holds a key.

        That is the honest limit of a witness record, so it is a test rather than
        a footnote. What the record proves is that one key signed one root at one
        time; which person that key belongs to is knowledge from outside the case.
        """
        record = self.sign_witness()
        other = os.path.join(self.tmp.name, "other.seed")
        self.cli("keygen", other)
        self.cli("witness", self.case, "--sign-key", other, "--name", "second key generated for the test",
                 "--seen-at", record["seen_at"])
        forged = self.witness_record()
        self.assertNotEqual(forged["public_key"], record["public_key"])
        self.assertEqual(self.codes(dastavej.verify(self.case)), [])

    def test_a_record_for_another_case_is_a_finding(self):
        record = self.sign_witness()
        record["case_id"] = "2026-999"
        self.write_witness(record)
        body = dastavej.verify(self.case)
        self.assertIn("DSV-010", self.codes(body))
        self.assertTrue(any("this case is W1" in f["detail"] for f in body["findings"]))
        self.assertEqual(body["witness"]["status"], "invalid")

    def test_a_record_missing_a_field_is_a_finding(self):
        record = self.sign_witness()
        del record["seen_at"]
        self.write_witness(record)
        body = dastavej.verify(self.case)
        self.assertEqual(self.codes(body), ["DSV-010"])
        self.assertIn("no seen_at", body["findings"][0]["detail"])

    def test_a_witness_file_that_is_not_json_is_refused(self):
        with open(os.path.join(self.case, "witness.json"), "w", encoding="utf-8") as fh:
            fh.write("not json")
        self.cli("verify", self.case, expect=2)

    def test_an_unsealed_case_cannot_be_witnessed(self):
        bare = os.path.join(self.tmp.name, "bare")
        self.cli("init", bare, "--case-id", "W2")
        result = subprocess.run(
            [sys.executable, os.path.join(ROOT, "dastavej.py"), "witness", bare,
             "--sign-key", self.witness, "--name", "X"],
            capture_output=True, text=True, cwd=ROOT,
        )
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("seal the case first", result.stderr)

    def test_no_record_means_no_witness_claim(self):
        """Optional: a case without one verifies intact and says nothing about a witness."""
        body = dastavej.verify(self.case)
        self.assertEqual(body["findings"], [])
        self.assertNotIn("witness", body)
        self.assertFalse(os.path.exists(os.path.join(self.case, "witness.json")))

    def test_the_record_is_checked_in_the_report_hash(self):
        """Two reports that differ only by a witness verdict cannot share a hash."""
        plain = dastavej.verify(self.case)
        self.sign_witness()
        witnessed = dastavej.verify(self.case)
        self.assertNotEqual(plain["report_sha256"], witnessed["report_sha256"])

    def test_the_witness_signs_the_root_and_not_the_manifest(self):
        """witness_body covers exactly the four claim fields, whatever else is in the file."""
        record = self.sign_witness()
        self.assertEqual(json.loads(dastavej.witness_body(record)),
                         {"case_id": "W1", "root": record["root"],
                          "seen_at": record["seen_at"], "witness": record["witness"]})
        self.assertEqual(sorted(dastavej.WITNESS_FIELDS),
                         sorted(["case_id", "root", "seen_at", "witness", "public_key", "signature"]))


if __name__ == "__main__":
    unittest.main()


class WitnessTypeTests(unittest.TestCase):
    """A witness record whose fields are not strings is not one the tool wrote.

    Each field is checked separately, and the sentence names the type rather than
    printing a repr: a repr would differ between Python and the tab, and the two
    reports would stop matching on a file neither of them can verify.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = os.path.join(self.tmp.name, "case")
        self.seed = os.path.join(self.tmp.name, "witness.seed")
        artefact = os.path.join(self.tmp.name, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        for argv in (["init", self.case, "--case-id", "T-9"],
                     ["add", self.case, artefact],
                     ["keygen", self.seed],
                     ["seal", self.case],
                     ["witness", self.case, "--sign-key", self.seed, "--name", "P"]):
            result = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + argv,
                                    capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(self.case, "witness.json"), encoding="utf-8") as fh:
            self.record = json.load(fh)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, field, value):
        record = dict(self.record)
        record[field] = value
        with open(os.path.join(self.case, "witness.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)

    def test_a_typed_field_is_named_by_its_type(self):
        for field, value, expected in (
            ("root", ["a", "b"], "array"),
            ("root", 42, "number"),
            ("public_key", 12345, "number"),
            ("signature", None, "null"),
            ("case_id", {"a": 1}, "object"),
            ("seen_at", True, "boolean"),
            ("witness", ["x"], "array"),
        ):
            self.write(field, value)
            body = dastavej.verify(self.case)
            self.assertEqual([f["check"] for f in body["findings"]], ["DSV-010"], field)
            self.assertEqual(
                body["findings"][0]["detail"],
                "witness.json %s is %s, not a string: this is not a record dastavej wrote"
                % (field, expected), field)
            self.assertEqual(body["witness"]["status"], "invalid", field)

    def test_an_extra_field_is_not_a_finding(self):
        """The signed claim is the four fields; a note beside them changes nothing."""
        record = dict(self.record)
        record["note"] = "kept in the examiner's notebook"
        with open(os.path.join(self.case, "witness.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
        body = dastavej.verify(self.case)
        self.assertEqual(body["findings"], [])
        self.assertEqual(body["witness"]["status"], "verified")


class WitnessRefusalTests(unittest.TestCase):
    """What `witness` refuses, and why refusing beats signing something wrong."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = os.path.join(self.tmp.name, "case")
        self.seed = os.path.join(self.tmp.name, "w.seed")
        artefact = os.path.join(self.tmp.name, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        for argv in (["init", self.case, "--case-id", "R-1"], ["add", self.case, artefact],
                     ["keygen", self.seed], ["seal", self.case]):
            result = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + argv,
                                    capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(result.returncode, 0, result.stderr)

    def tearDown(self):
        self.tmp.cleanup()

    def run_cli(self, *args):
        return subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + list(args),
                              capture_output=True, text=True, cwd=ROOT)

    def test_a_time_nothing_can_parse_is_not_signed(self):
        result = self.run_cli("witness", self.case, "--sign-key", self.seed, "--name", "P",
                              "--seen-at", "yesterday")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("is not a time this tool will sign", result.stderr)
        self.assertFalse(os.path.exists(os.path.join(self.case, "witness.json")))

    def test_a_time_with_an_offset_is_signed(self):
        result = self.run_cli("witness", self.case, "--sign-key", self.seed, "--name", "P",
                              "--seen-at", "2026-12-28T01:30:00+05:30")
        self.assertEqual(result.returncode, 0, result.stderr)
        body = dastavej.verify(self.case)
        self.assertEqual(body["witness"]["status"], "verified")

    def test_a_case_with_no_case_id_cannot_be_witnessed(self):
        """The record signs a case id: without one there is nothing to bind it to."""
        bare = os.path.join(self.tmp.name, "bare")
        os.makedirs(os.path.join(bare, "artefacts"))
        with open(os.path.join(bare, "case.json"), "w", encoding="utf-8") as fh:
            json.dump({"examiner": ""}, fh)
        # sealed first: without a seal the refusal is the seal, which is the right
        # order and a different message
        self.run_cli("add", bare, os.path.join(self.tmp.name, "a.txt"))
        self.run_cli("seal", bare)
        result = self.run_cli("witness", bare, "--sign-key", self.seed, "--name", "P")
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertIn("has no case_id", result.stderr)


class WitnessReportTests(unittest.TestCase):
    """The report says who witnessed the root and when, not only that it holds."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.case = os.path.join(self.tmp.name, "case")
        self.seed = os.path.join(self.tmp.name, "witness.seed")
        artefact = os.path.join(self.tmp.name, "a.txt")
        with open(artefact, "w", encoding="utf-8") as fh:
            fh.write("evidence\n")
        for argv in (["init", self.case, "--case-id", "N-1"], ["add", self.case, artefact],
                     ["keygen", self.seed], ["seal", self.case],
                     ["witness", self.case, "--sign-key", self.seed, "--name", "P",
                      "--seen-at", "2026-12-28T01:30:00Z"]):
            result = subprocess.run([sys.executable, os.path.join(ROOT, "dastavej.py")] + argv,
                                    capture_output=True, text=True, cwd=ROOT)
            self.assertEqual(result.returncode, 0, result.stderr)
        with open(os.path.join(self.case, "witness.json"), encoding="utf-8") as fh:
            self.record = json.load(fh)

    def tearDown(self):
        self.tmp.cleanup()

    def test_the_report_names_who_witnessed_and_when(self):
        body = dastavej.verify(self.case)
        self.assertEqual(body["witness"]["status"], "verified")
        self.assertEqual(body["witness"]["witness"], "P")
        self.assertEqual(body["witness"]["seen_at"], "2026-12-28T01:30:00Z")

    def test_a_typed_name_is_null_rather_than_a_type_name(self):
        record = dict(self.record)
        record["witness"] = ["not", "a", "name"]
        with open(os.path.join(self.case, "witness.json"), "w", encoding="utf-8") as fh:
            json.dump(record, fh, indent=2)
        body = dastavej.verify(self.case)
        self.assertEqual(body["witness"]["status"], "invalid")
        self.assertIsNone(body["witness"]["witness"])
