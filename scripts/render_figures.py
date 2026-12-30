#!/usr/bin/env python3
"""Publish every figure this tool stands behind as a file a reader can open at HEAD.

A figure used to be cited by the commit that produced it. A commit is provenance: it says where a
number came from, and it stops being a useful gate the moment a history is rewritten or a clone is
shallow, because then a correct number looks untraceable. This file is the gate instead. Each figure
names the file it lives in and the key inside it, so anyone - a person, a hub page, a guard - can
read the value at HEAD and compare.

    python3 scripts/render_figures.py            # write results/figures.json
    python3 scripts/render_figures.py --check    # fail when a value disagrees with its file

A figure that is not derivable from a file (a count the suite owns, or a superseded number kept in
prose so the correction stays visible) carries "derivable": false and must still appear in the file
it names, so it cannot quietly disappear either.
"""

from __future__ import annotations

import json
import os
import sys
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # repo root
import atomic_io  # every write goes through the temp-then-replace helper

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "results", "figures.json")

# (name, file, keys, note, transform). The value is computed from the file, never written here.
# transform is how the file's unit becomes the published one: "ms" reads seconds and publishes
# milliseconds, which is what the README quotes.
FIGURES = [
    ("Checks in the finding table", "results/measurement.json", ["checks"],
     "len(dastavej.FINDINGS), recorded by measure.py; the page and the README are held to it by "
     "scripts/check_page_figures.py and check_tab_check_count.py", None),
    ("Artefacts in the measured case", "results/measurement.json", ["intake.artefacts"],
     "every file in bench/corpus/, intaked by measure.py", None),
    ("Bytes sealed", "results/measurement.json", ["intake.bytes"],
     "sum of the committed corpus files", None),
    ("Tamper scenarios", "results/measurement.json", ["tampering.scenarios"],
     "each in its own copy of the sealed case, so one tamper cannot hide behind another", None),
    ("Tamper scenarios caught", "results/measurement.json", ["tampering.detected"],
     "of the scenarios above; a miss here would be a check that does not fire", None),
    ("MISP attributes", "results/measurement.json", ["interop.misp_attributes"],
     "from the case exported as a MISP event", None),
    ("Re-verify of the sealed case", "results/measurement.json", ["clean.seconds"],
     "time.time() around verify on the recorded run; a timing, not a structural claim", "ms"),
    ("Guard floor", "scripts/check_all.json", ["guard_floor"],
     "how many checks have to run for a green build to mean anything; GUARDS.md states the same "
     "number and check_guard_count.py holds the two together", None),
]

# Not derivable from a field: the suite owns the test count, and the prose owns its own history.
# hub_name is the label a citing page uses for the same figure, so a reader can match the two
# without guessing which of two similar sentences is which number.
PROSE = [
    ("Test functions", "107", "README.md",
     "counted from tests/test_*.py by scripts/check_readme_claims.py, which also writes the badge, "
     "the alt text and the spoken count in one step", None),
    ("Peak resident set, CLI over the case", "18.6 MB", "FACTS.md",
     "the quoted run of scripts/check_cli_memory.py on a 200 MB artefact; runs print 18.4-19.4 MB, "
     "so the range is the claim and the guard holds a 5 MB tolerance around 18.6",
     "Peak resident set, CLI over the case"),
    ("Case size both memory figures were measured on", "200 MB", "FACTS.md",
     "one 200 MB artefact, built by scripts/check_cli_memory.py and check_big_case.mjs; the hash is "
     "not written down because it changes each run",
     "Case size both figures were measured on"),
    ("Browser heap for the same case", "202 MB", "FACTS.md",
     "JS heap in the tab for the 200 MB case, from the recorded big-case run",
     "Browser heap for the same case"),
]


def read_json(rel: str) -> dict:
    with open(os.path.join(ROOT, rel), encoding="utf-8") as handle:
        return json.load(handle)


def resolve(document, key: str):
    node = document
    for part in key.split("."):
        node = node[part]
    return node


def published(number, transform) -> str:
    if transform == "ms":
        return str(int(round(float(number) * 1000)))
    return "{:,}".format(int(number))


def build() -> dict:
    measurement = read_json("results/measurement.json")
    figures = []
    for name, rel, keys, note, transform in FIGURES:
        document = read_json(rel)
        values = [resolve(document, key) for key in keys]
        computed = values[0] if len(values) == 1 else sum(values)
        figures.append({
            "name": name,
            "value": published(computed, transform),
            "file": rel,
            "keys": keys,
            "computed": computed,
            "note": note,
            "derivable": True,
        })
    for name, value, rel, note, hub_name in PROSE:
        entry = {
            "name": name,
            "value": value,
            "file": rel,
            "keys": [],
            "computed": None,
            "note": note,
            "derivable": False,
        }
        if hub_name:
            entry["hub_name"] = hub_name
        figures.append(entry)
    return {
        "_comment": "Every figure this tool publishes, with the file it lives in and the key inside "
                    "it. A citation reads this file at HEAD; a commit is provenance, not the gate.",
        "tool": "dastavej",
        "version": read_version(),
        "measurement_generated": measurement.get("generated"),
        "figures": figures,
    }


def read_version() -> str:
    with open(os.path.join(ROOT, "dastavej.py"), encoding="utf-8") as handle:
        for line in handle:
            if line.startswith("VERSION"):
                return line.split('"')[1]
    return ""


def check() -> int:
    if not os.path.exists(OUT):
        print("results/figures.json is missing (run python3 scripts/render_figures.py)",
              file=sys.stderr)
        return 1
    with open(OUT, encoding="utf-8") as handle:
        saved = json.load(handle)
    wanted = build()
    problems = []
    for figure in wanted["figures"]:
        match = next((f for f in saved.get("figures", []) if f["name"] == figure["name"]), None)
        if match is None:
            problems.append("%r is not published in results/figures.json" % figure["name"])
            continue
        if match.get("value") != figure["value"]:
            problems.append("%r publishes %s; %s says %s"
                            % (figure["name"], match.get("value"), figure["file"], figure["value"]))
        if figure["derivable"]:
            text = published(figure["computed"], next(
                (t for n, _f, _k, _n, t in FIGURES if n == figure["name"]), None))
            if text != figure["value"]:
                problems.append("%r publishes %s; %s now computes %s"
                                % (figure["name"], figure["value"], figure["file"], text))
        else:
            with open(os.path.join(ROOT, figure["file"]), encoding="utf-8") as handle:
                body = handle.read()
            if figure["value"] not in body:
                problems.append("%r is not derivable and %s is no longer in %s, where it is "
                                "explained" % (figure["name"], figure["value"], figure["file"]))
    for problem in problems:
        print("figures: " + problem, file=sys.stderr)
    if problems:
        return 1
    print("figures: %d published, every derivable value matches its file at HEAD"
          % len(saved.get("figures", [])))
    return 0


def main() -> int:
    if "--check" in sys.argv[1:]:
        return check()
    with atomic_io.writing(OUT) as handle:
        json.dump(build(), handle, indent=1)
        handle.write("\n")
    print("wrote results/figures.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
