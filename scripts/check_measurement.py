#!/usr/bin/env python3
"""The numbers on the page have to be the ones measure.py writes.

results/measurement.json is what app.js renders. Re-running measure.py on a
fresh case must reproduce every figure that is not a clock or a timing, so a
change in behaviour cannot leave the page claiming the old result.

    python3 scripts/check_measurement.py
    python3 scripts/check_measurement.py --committed /tmp/broken.json   # what the self-test does
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED = os.path.join(ROOT, "results", "measurement.json")

# The case holds the nine files committed under bench/corpus, so the intake - how
# many artefacts, their names, the byte total - is fixed and the MISP attribute
# count follows it. What still moves is the clock, the timings, and the report
# hash, which covers the seal and so covers sealed_at.
VOLATILE = {"generated", "elapsed_s", "clean.report_sha256"}


def flat(d, prefix=""):
    out = {}
    for k, v in d.items():
        key = prefix + k
        if isinstance(v, dict):
            out.update(flat(v, key + "."))
        elif isinstance(v, list):
            out[key] = json.dumps(v, sort_keys=True)
        else:
            out[key] = v
    return out


def main(argv=None) -> int:
    # --committed lets the self-test point this guard at a broken copy instead of
    # breaking the committed file it is meant to protect
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--committed", default=COMMITTED,
                    help="the results file to check (default: results/measurement.json)")
    ap.add_argument("--sample", default=os.path.join(ROOT, "results", "sample-verify.json"),
                    help="the sample tampered report the page renders")
    ap.add_argument("--checks", default=os.path.join(ROOT, "results", "checks-index.json"),
                    help="the finding table the page renders")
    ap.add_argument("--misp", default=os.path.join(ROOT, "results", "misp-event.json"),
                    help="the committed MISP export")
    ap.add_argument("--fresh", default="",
                    help="a directory an earlier measure.py wrote: read its four outputs instead of "
                         "running measure.py again. check_generators compares four artefacts against "
                         "one measurement, and four runs of it cost 107 seconds of subprocess wait")
    args = ap.parse_args(argv)
    committed = args.committed
    if not os.path.exists(committed):
        print("no committed results/measurement.json: nothing to compare against")
        return 1
    # one measurement can answer all four comparisons check_generators makes; --fresh points this at
    # outputs an earlier measure.py wrote instead of paying for the run again
    ctx = contextlib.nullcontext(args.fresh) if args.fresh else tempfile.TemporaryDirectory()
    with ctx as tmp:
        fresh = os.path.join(tmp, "measurement.json")
        # measure.py writes the MISP export beside the measurement; point both at the
        # temp directory so a check never rewrites the record it is checking
        fresh_sample = os.path.join(tmp, "sample-verify.json")
        fresh_checks = os.path.join(tmp, "checks-index.json")
        if not args.fresh:
            run = subprocess.run([sys.executable, os.path.join(ROOT, "measure.py"),
                                  "--out", fresh,
                                  "--misp-out", os.path.join(tmp, "misp-event.json"),
                                  "--sample-out", fresh_sample,
                                  "--checks-out", fresh_checks],
                                 capture_output=True, text=True, cwd=ROOT)
            if run.returncode != 0:
                print("measure.py failed: " + (run.stderr or run.stdout)[-800:])
                return 1
        missing = [p for p in (fresh, fresh_sample, fresh_checks,
                               os.path.join(tmp, "misp-event.json")) if not os.path.exists(p)]
        if missing:
            print("no %s in %s, so there is nothing to compare against"
                  % (", ".join(os.path.basename(m) for m in missing), tmp))
            return 1
        new = json.load(open(fresh, encoding="utf-8"))
        new_sample = json.load(open(fresh_sample, encoding="utf-8"))
        new_checks = json.load(open(fresh_checks, encoding="utf-8"))
        new_misp = json.load(open(os.path.join(tmp, "misp-event.json"), encoding="utf-8"))
    old = json.load(open(committed, encoding="utf-8"))
    a, b = flat(old), flat(new)
    diffs = []
    for key in sorted(set(a) | set(b)):
        if key.split(".")[0] in VOLATILE or key in VOLATILE:
            continue
        if key.endswith(("seconds", "bytes_per_second")):
            continue
        if a.get(key) != b.get(key):
            diffs.append("%s: page says %r, a fresh run says %r" % (key, a.get(key), b.get(key)))
    # the sample report the page shows has to be one this tool still produces, on
    # this corpus: it was two releases and one corpus behind when this check landed
    if os.path.exists(args.sample):
        old_sample = json.load(open(args.sample, encoding="utf-8"))
        for key in ("tool", "case", "artefacts", "verdict", "counts"):
            if old_sample.get(key) != new_sample.get(key):
                diffs.append("sample %s: page says %r, a fresh run says %r"
                             % (key, old_sample.get(key), new_sample.get(key)))
        # the detail of a chain finding names the entry hashes either side of the
        # break, and those carry the intake clock, so they move every run; what has
        # to hold is the code and the artefact it was reported against
        old_findings = [(f.get("check"), f.get("artefact")) for f in old_sample.get("findings", [])]
        new_findings = [(f.get("check"), f.get("artefact")) for f in new_sample.get("findings", [])]
        if old_findings != new_findings:
            diffs.append("sample findings: page shows %r, a fresh run shows %r" % (old_findings, new_findings))
    else:
        print("no results/sample-verify.json: the page's sample report is not being checked")

    # the page's checks table has to be the tool's finding table, row for row
    checks_path = args.checks
    if os.path.exists(checks_path):
        old_checks = json.load(open(checks_path, encoding="utf-8"))
        if old_checks != new_checks:
            old_ids = [c.get("id") for c in old_checks]
            new_ids = [c.get("id") for c in new_checks]
            if old_ids != new_ids:
                diffs.append("checks-index: page lists %r, the tool has %r" % (old_ids, new_ids))
            else:
                diffs.append("checks-index: same codes, different title or severity")
    else:
        diffs.append("no results/checks-index.json: the page's checks table is not being checked")

    # the committed MISP export: nothing read it, so a stale one passed every guard.
    # The root moves with the intake clock, so what is compared is what does not:
    # the artefact hashes, the attribute count, and the case id, count and verdict
    # in the text attribute.
    if os.path.exists(args.misp):
        old_misp = json.load(open(args.misp, encoding="utf-8"))
        old_attrs = old_misp.get("Event", {}).get("Attribute", [])
        new_attrs = new_misp.get("Event", {}).get("Attribute", [])
        if len(old_attrs) != len(new_attrs):
            diffs.append("misp: committed export has %d attributes, a fresh run has %d"
                         % (len(old_attrs), len(new_attrs)))
        old_hashes = [a.get("value") for a in old_attrs if a.get("type") == "sha256"]
        new_hashes = [a.get("value") for a in new_attrs if a.get("type") == "sha256"]
        if old_hashes != new_hashes:
            diffs.append("misp: the committed export names %d artefact hashes, %d of which a fresh run does not"
                         % (len(old_hashes), len(set(old_hashes) - set(new_hashes))))

        def text_value(attrs):
            for a in attrs:
                if a.get("type") == "text":
                    return str(a.get("value", ""))
            return ""

        def without_root(value):
            return " ".join(part for part in value.split() if len(part) != 64)

        if without_root(text_value(old_attrs)) != without_root(text_value(new_attrs)):
            diffs.append("misp: committed text attribute %r, a fresh run writes %r"
                         % (text_value(old_attrs), text_value(new_attrs)))
    else:
        diffs.append("no results/misp-event.json: the committed export is not being checked")

    for d in diffs:
        print("DIFF " + d)
    compared = len([k for k in set(a) | set(b) if k.split(".")[0] not in VOLATILE])
    print("%d figures compared, %d differ" % (compared, len(diffs)))
    if compared == 0:
        print("no figures compared: this guard would pass on nothing")
        return 1
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
