#!/usr/bin/env python3
"""One command that runs every guard this repository actually has.

Enumerated, not listed: any scripts/check_*.py is run, any scripts/render_*.py
that knows a --check mode is run in it, and the test suite is run. A guard added
tomorrow is picked up without touching this file.

    python3 scripts/check_all.py            # run everything, exit non-zero on drift
    python3 scripts/check_all.py --self-test  # prove each guard fails on a broken number

Read the exit status, not the last line. `check_all.py 2>&1 | tail -3` takes its
status from tail, and FAIL lines go to stderr while ok lines go to block-buffered
stdout, so a real failure is flushed first and cut away: that combination reported
a green suite over a failing guard once. Redirect to a file and read $?, or set
`-o pipefail` and read the pipeline's status.

The self-test matters more than the run: a guard that cannot fail is a script
that prints OK. It copies the page, breaks a number in the copy, and requires the
guard to reject it.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CONFIG = os.path.join(ROOT, "scripts", "check_all.json")
GUARD_DIRS = [d for d in ("scripts", "bench") if os.path.isdir(os.path.join(ROOT, d))]


def _python_files(pattern: str) -> list:
    found = []
    for folder in GUARD_DIRS:
        found += glob.glob(os.path.join(ROOT, folder, pattern))
    return sorted(found)


def _run(path: str, *extra: str) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, path] + list(extra), cwd=ROOT,
                          capture_output=True, text=True)


def _supports(path: str, flag: str) -> bool:
    try:
        with open(path, encoding="utf-8") as fh:
            return flag in fh.read()
    except OSError:
        return False


def guards() -> list:
    """Every check script, plus every builder that can verify without writing.

    `build_*.py` is here because a builder that answers `--check` is a check: soc-suite's lane
    found six such checks its CI ran and its runner never enumerated, so a local run printed "all
    guards pass" and meant twenty-one of twenty-seven. A check that was never enumerated does not
    appear in the output the way a skip does, so it has to be enumerated by pattern, not by name.
    `scripts/check_ci_parity.py` compares this enumeration with the workflows and fails on a gap.
    """
    found = [(p, []) for p in _python_files("check_*.py") if not p.endswith("check_all.py")]
    for pattern in ("render_*.py", "build_*.py"):
        for path in _python_files(pattern):
            if _supports(path, "--check"):
                found.append((path, ["--check"]))
    return found


def _guard_floor() -> int:
    """How many guards must run for this to mean anything.

    Enumerating by glob stops a guard being dropped from a list. This stops it
    being dropped from the repository: a deleted guard file is a green run that
    checks less. The number is written down, so removing a guard is a decision
    that has to change this file too.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("guard_floor", 1))
    except (OSError, ValueError):
        return 1


def _floor() -> int:
    """The number of broken figures the self-test must reject in this repository.

    Written down rather than assumed: a guard that narrows quietly would otherwise
    keep printing a ratio nobody reads. Widening a guard is rewarded, narrowing it
    turns the self-test red.
    """
    try:
        with open(CONFIG, encoding="utf-8") as fh:
            return int(json.load(fh).get("self_test_floor", 1))
    except (OSError, ValueError):
        return 1


def _tree_state() -> str:
    try:
        return subprocess.run(["git", "status", "--porcelain"], cwd=ROOT,
                              capture_output=True, text=True).stdout
    except OSError:
        return ""


def _resume_state(path):
    """Green results already recorded by an earlier, interrupted run of this gate.

    A shell with a hard timeout kills the runner mid-suite; the alternative was batching
    the guards by hand in a terminal, which is exactly the shape of thing that hides a
    failure. The state file is written by the runner itself, one line per finished guard,
    and is only read back when --state is given, so a normal run and CI never see it.
    """
    done = set()
    if not path or not os.path.exists(path):
        return done
    with open(path, encoding="utf-8") as fh:
        first = fh.readline().strip()
        stamp = json.loads(first).get("stamp") if first.startswith("{") else None
        if stamp != _tree_stamp():
            # the state file describes a different tree. A guard that was green against other content
            # has not been run against this content, and skipping it is how a modified guard passes
            # without running: say so rather than resuming into it.
            print("state file %s was written for another tree, so nothing is resumed" % path,
                  file=sys.stderr)
            return done
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                record = json.loads(line)
            except ValueError:
                continue
            if record.get("rc") == 0:
                done.add(record.get("name"))
    return done


def _tree_stamp() -> str:
    """What the state file is a record of: the index, which is fixed for the length of a gate run.

    Not the working tree: a renderer inside the run rewrites tracked files, so a working-tree stamp
    would differ between two batches of the same run and refuse to resume the run it belongs to. The
    index changes exactly when someone stages new content, which is exactly when a resumed row stops
    being evidence about the code.
    """
    listed = subprocess.run(["git", "-C", ROOT, "ls-files", "-s"], capture_output=True, text=True)
    return hashlib.sha256(listed.stdout.encode("utf-8")).hexdigest()[:16]


def _record_state(path, name, rc):
    if not path:
        return
    if not os.path.exists(path) or os.path.getsize(path) == 0:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"stamp": _tree_stamp()}) + "\n")
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"name": name, "rc": rc}) + "\n")


def run_all(verbose: bool = True, state: str = None) -> int:
    failures = 0
    undecided = []
    checks_run = 0
    resumed = _resume_state(state)
    before = _tree_state()
    for path, extra in guards():
        name = os.path.relpath(path, ROOT)
        if name in resumed:
            # Already green in this gate run. The state file exists so a shell that kills long
            # commands can finish the gate in batches, and it only did that if the guard is not
            # run again: the first version ran every guard and merely suppressed the line for one
            # already green, so a "resumed" run cost what a fresh one did and a wrapper cutting at
            # the box's timeout still read as a failure.
            checks_run += 1
            if verbose:
                print("ok   %s  (already green in this gate run)" % name)
            continue
        result = _run(path, *extra)
        if result.returncode != 0 and "the following arguments are required" in result.stderr:
            # a guard that needs a fixture or a run directory cannot be called
            # blind; say so instead of pretending it passed or failed
            print("skip %s  needs arguments of its own" % name)
            continue
        checks_run += 1
        _record_state(state, name, result.returncode)
        if result.returncode == 3:
            # an aggregate inherits the codes it aggregates: a guard that could not decide is not a
            # guard that failed. Flattening 3 into 1 makes a gate red for a known reason, and a gate
            # that is red on every push teaches people to ignore red.
            undecided.append(name)
            print("undecided %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-3:]:
                print("          " + line, file=sys.stderr)
        elif result.returncode != 0:
            failures += 1
            print("FAIL %s" % name, file=sys.stderr)
            for line in (result.stdout + result.stderr).strip().splitlines()[-6:]:
                print("     " + line, file=sys.stderr)
        elif verbose:
            tail = (result.stdout or result.stderr).strip().splitlines()
            print("ok   %s%s" % (name, ("  " + tail[-1]) if tail else ""))
    # pytest when it is there, unittest otherwise: the two collect different sets of
    # functions in this repository - pytest takes the module-level `def test_*(tmp_path)`
    # functions and unittest does not - and a guard that runs the smaller set is a guard
    # that passes while CI fails. The counts are left out on purpose: a comment here
    # stated them and was wrong within a week, and a number in a comment is a fixture
    # nobody tells when the set changes.
    if "the test suite" in resumed:
        # same reason as the guards above: a batch that already ran the suite does not pay for it
        # again, which is the difference between a resumable gate and a re-run of the same gate
        checks_run += 1
        if verbose:
            print("ok   the test suite  (already green in this gate run)")
        tests = None
    else:
        has_pytest = subprocess.run([sys.executable, "-m", "pytest", "--version"],
                                    capture_output=True, text=True).returncode == 0
        if has_pytest:
            tests = subprocess.run([sys.executable, "-m", "pytest", "-q", "tests"],
                                   cwd=ROOT, capture_output=True, text=True)
        else:
            tests = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests", "-q"],
                                   cwd=ROOT, capture_output=True, text=True)
        checks_run += 1
        _record_state(state, "the test suite", tests.returncode)
    if tests is not None and tests.returncode != 0:
        failures += 1
        print("FAIL the test suite", file=sys.stderr)
        for line in (tests.stderr or tests.stdout).strip().splitlines()[-8:]:
            print("     " + line, file=sys.stderr)
    elif verbose and tests is not None:
        out = (tests.stdout or "") + (tests.stderr or "")
        ran = re.search(r"Ran (\d+) test", out) or re.search(r"(\d+) passed", out)
        print("ok   the test suite  %s tests (%s)" % (ran.group(1) if ran else "", "pytest" if has_pytest else "unittest"))
    after = _tree_state()
    if after != before:
        changed = sorted({line[3:] for line in after.splitlines()} -
                         {line[3:] for line in before.splitlines()})
        print("\nnote: running the guards rewrote %d file(s): %s"
              % (len(changed), ", ".join(changed[:5])), file=sys.stderr)
    # the floor is the count a green run has to reach: a guard deleted from the
    # repository would otherwise make this a smaller suite that still says "pass"
    floor = _guard_floor()
    print("\n%d checks ran, floor %d" % (checks_run, floor))
    if checks_run < floor:
        print("%d checks ran and the floor is %d: a guard is missing from the repository"
              % (checks_run, floor), file=sys.stderr)
        return 1
    if failures or undecided:
        print("\n%d passed, %d failed, %d could not decide"
              % (checks_run - failures - len(undecided), failures, len(undecided)))
    if failures:
        print("%d guard(s) failed" % failures, file=sys.stderr)
        return 1
    if undecided:
        # 3, not 1: nothing failed, but the gate cannot say the tree is good either. A wrapper that
        # retries reads this; one that tests rc == 2 does not.
        print("cannot decide: %s" % ", ".join(undecided), file=sys.stderr)
        return 3
    print("all guards pass")
    return 0


def _visible_numbers(page: str, limit: int = 8) -> list:
    text = re.sub(r"<script\b.*?</script>", " ", page, flags=re.S | re.I)
    text = re.sub(r"<style\b.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    seen, out = set(), []
    for match in re.finditer(r"(?<![\w.])(\d{1,4})(?![\w])", text):
        figure = match.group(1)
        if figure in seen:
            continue
        seen.add(figure)
        out.append(figure)
        if len(out) >= limit:
            break
    return out


def _break(page: str, figure: str) -> str:
    """Append a digit to the first place that figure is written in the markup."""
    at = page.find(">" + figure)
    insert = at + 1 + len(figure) if at != -1 else page.find(figure) + len(figure)
    return page[:insert] + "9" + page[insert:]


def _supports_flag(path: str, flag: str) -> bool:
    return _supports(path, flag)


def _temp_copy(source: str, transform) -> str:
    """A broken copy of a file, outside the repository. Never the file itself.

    The first version of this self-test broke the real index.html and restored it
    in a finally block. A run killed by a timeout has no finally: it left the page
    reading "99 artefacts" and nothing said so. A test that damages the thing it
    is testing cannot be trusted to report the damage.
    """
    with open(source, encoding="utf-8") as fh:
        text = fh.read()
    broken = transform(text)
    if broken == text:
        raise ValueError("the transform did not change %s" % source)
    folder = tempfile.mkdtemp(prefix="dastavej-selftest-")
    target = os.path.join(folder, os.path.basename(source))
    with open(target, "w", encoding="utf-8") as fh:
        fh.write(broken)
    return target


def _fingerprint(paths: list) -> dict:
    out = {}
    for path in paths:
        try:
            with open(path, "rb") as fh:
                out[path] = hashlib.sha256(fh.read()).hexdigest()
        except OSError:
            out[path] = None
    return out


def self_test() -> int:
    """Prove the guards can fail, without touching a file the repository tracks.

    Two routes, both on a copy:
      a page guard that takes --page is pointed at a page with a broken number;
      a results guard that takes --committed is pointed at a results file whose
      digits are scrambled.
    A guard that reads its own path and takes no override is reported, not
    mutated: the count of guards that can be tested is printed either way.
    """
    page = os.path.join(ROOT, "index.html")
    results = os.path.join(ROOT, "results", "measurement.json")
    watched = [p for p in (page, results) if os.path.exists(p)]
    before = _fingerprint(watched)

    page_guards = [p for p, _ in guards() if _supports_flag(p, "--page")]
    results_guards = [p for p, _ in guards() if _supports_flag(p, "--committed")]
    if not page_guards and not results_guards:
        print("FAIL no guard can be pointed at a broken copy: this self-test would "
              "have to damage the repository to prove anything", file=sys.stderr)
        return 1

    caught = tried = 0
    temps = []
    try:
        if page_guards and os.path.exists(page):
            with open(page, encoding="utf-8") as fh:
                figures = _visible_numbers(fh.read())
            for figure in figures:
                broken = _temp_copy(page, lambda text, f=figure: _break(text, f))
                temps.append(os.path.dirname(broken))
                tried += 1
                if any(_run(g, "--page", broken).returncode != 0 for g in page_guards):
                    caught += 1
        else:
            print("skip the page route: no guard takes --page")

        if results_guards and os.path.exists(results):
            broken = _temp_copy(results, lambda text: re.sub(r"\d", "9", text))
            temps.append(os.path.dirname(broken))
            tried += 1
            if any(_run(g, "--committed", broken).returncode != 0 for g in results_guards):
                caught += 1
        else:
            print("skip the results route: no guard takes --committed")
    finally:
        for folder in temps:
            shutil.rmtree(folder, ignore_errors=True)

    after = _fingerprint(watched)
    if before != after:
        changed = [os.path.relpath(p, ROOT) for p in watched if before.get(p) != after.get(p)]
        print("FAIL the self-test changed %s; it must only ever break copies" % ", ".join(changed),
              file=sys.stderr)
        return 1

    floor = _floor()
    if not tried:
        print("FAIL nothing was broken, so nothing was proved", file=sys.stderr)
        return 1
    print("%s %d of %d broken figures rejected (floor %d, no tracked file touched)"
          % ("ok  " if caught >= floor else "FAIL", caught, tried, floor))
    return 0 if caught >= floor else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--self-test", action="store_true",
                        help="prove every page guard fails when a number is broken")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--state", default=None,
                        help="record each finished guard here and skip the ones already green, "
                             "for a shell that kills the run at a hard timeout")
    args = parser.parse_args(argv)
    # a flag that returns early can switch off another flag, and the person passing both never
    # learns which one ran. --self-test does not run the guards, so it cannot be combined with the
    # flags that describe a guard run: say so and refuse, rather than silently dropping them.
    if args.self_test and (args.state or args.quiet):
        print("check_all: --self-test proves the page guards and does not run them; it cannot be "
              "combined with --state or --quiet. Run the two as separate commands.", file=sys.stderr)
        return 2
    if args.self_test:
        return self_test()
    return run_all(verbose=not args.quiet, state=args.state)


if __name__ == "__main__":
    sys.exit(main())
