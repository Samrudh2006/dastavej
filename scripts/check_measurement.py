#!/usr/bin/env python3
"""The numbers on the page have to be the ones measure.py writes.

results/measurement.json is what app.js renders. Re-running measure.py on a
fresh case must reproduce every figure that is not a clock or a timing, so a
change in behaviour cannot leave the page claiming the old result.

    python3 scripts/check_measurement.py
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMITTED = os.path.join(ROOT, "results", "measurement.json")

# The case holds real files from the machine (python3.10, gzip, tar, hostname),
# so their sizes and the report hash over them move between environments. The
# claims that must not move are the structural ones: how many artefacts, how many
# checks, which tamper scenarios were caught and under what name. The MISP
# attribute count follows the artefacts too: a runner without one of the system
# binaries hashes fewer files and exports fewer attributes.
VOLATILE = {"generated", "elapsed_s", "intake", "clean.report_sha256", "interop.misp_attributes"}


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


def main() -> int:
    if not os.path.exists(COMMITTED):
        print("no committed results/measurement.json: nothing to compare against")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        fresh = os.path.join(tmp, "measurement.json")
        # measure.py writes the MISP export beside the measurement; point both at the
        # temp directory so a check never rewrites the record it is checking
        run = subprocess.run([sys.executable, os.path.join(ROOT, "measure.py"),
                              "--out", fresh,
                              "--misp-out", os.path.join(tmp, "misp-event.json")],
                             capture_output=True, text=True, cwd=ROOT)
        if run.returncode != 0:
            print("measure.py failed: " + (run.stderr or run.stdout)[-800:])
            return 1
        new = json.load(open(fresh, encoding="utf-8"))
    old = json.load(open(COMMITTED, encoding="utf-8"))
    a, b = flat(old), flat(new)
    diffs = []
    for key in sorted(set(a) | set(b)):
        if key.split(".")[0] in VOLATILE or key in VOLATILE:
            continue
        if key.endswith(("seconds", "bytes_per_second")):
            continue
        if a.get(key) != b.get(key):
            diffs.append("%s: page says %r, a fresh run says %r" % (key, a.get(key), b.get(key)))
    for d in diffs:
        print("DIFF " + d)
    print("%d figures compared, %d differ" % (len([k for k in set(a) | set(b)
                                                   if k.split(".")[0] not in VOLATILE]), len(diffs)))
    return 1 if diffs else 0


if __name__ == "__main__":
    sys.exit(main())
