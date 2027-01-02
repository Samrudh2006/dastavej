# Guards

Every number in this repository that a reader could check is produced by something that runs.
`.githooks/pre-commit` runs `scripts/check_staged.py` over every file that differs from HEAD, so a
commit cannot leave a changed file unstaged. This checkout was made with hooks turned off
(`core.hooksPath=/dev/null`); turn them on once with `git config core.hooksPath .githooks`. Run it by
hand the same way, with the list from git rather than the bare flag: the bare `--intends-all` flag used to read the working tree against the index, which is
empty once everything is staged - it examined nothing and exited 0. It now reads the tree against
HEAD and fails on an empty list, and a bare invocation compares every tracked file against its index
blob, so the sweep can never examine nothing.

`python3 scripts/check_all.py` runs all of them, and `scripts/check_all.json` holds a **floor** so a
guard cannot be quietly deleted: today the floor is **62**, and raising it is welcome while lowering
it is a red build.

`scripts/gate.sh` runs that same command and keeps its exit code: output goes to a log you can
`tail -f`, never through a pipe, and the status it exits with is the runner's. `check_all.py | tail`
takes its status from `tail`, so a failing gate reads as a pass - that has put a red commit on a
branch before. On a shell with a hard timeout, `scripts/gate.sh --batch 90` runs one batch and exits
75; the guards already green are recorded in its state file and the next invocation resumes after
them, with the first non-zero status still the one the wrapper exits with.

```
python3 scripts/check_all.py > /tmp/check_all.log 2>&1; echo "exit=$?"; grep PROBLEM /tmp/check_all.log
```

## Two rules that cost a red build each on the night of 28 December 2026

**1. A pipe throws the exit status away.** This was run, and read as green:

```
python3 scripts/check_all.py | tail -3      # prints the last three lines, exits with tail's status
```

`tail` exits 0 whatever it was handed, so two failing guards went unseen and two commits were pushed
on a red tree. Capture the output, check the status, then read it:

```
python3 scripts/check_all.py > /tmp/check_all.log 2>&1; echo "exit=$?"   # 0 means every guard passed
grep -E "PROBLEM|FAIL" /tmp/check_all.log
```

**2. A job with ordered steps reports one failure at a time.** CI runs the tests job as `install`,
`tests`, then `check_measurement.py`. A failure in `tests` skips the measurement step, so the count of
failures you can see is a lower bound, not the count: fixing the first one can surface a second that
was always there. Tonight it did exactly that - a stale version assertion hid a check-count failure
for a whole run. Fix the first failure, then look again before believing you are done.

**3. The local run is not the CI run, and a skip reports as success.** `tests/test_cli.py` needs the
console script, so it skips in a plain checkout and runs in CI, where `pip install .` has put the
script on PATH. `unittest` prints `OK (skipped=3)` and an exit code cannot tell "passed" from "did
not run". `scripts/check_no_skips.py` fails on any skip and names the fix:

```
DASTAVEJ_CLI=/path/to/installed/dastavej python3 scripts/check_all.py    # zero skips
python3 -m venv /tmp/cienv && /tmp/cienv/bin/pip install pytest . && /tmp/cienv/bin/python -m pytest -q tests
```

## Numbers nothing may hardcode

A literal that another file owns goes stale in silence. Each of these is read from its source:

| Number | Read from | Held by |
| --- | --- | --- |
| the checks the tool has (`11`) | `dastavej.FINDINGS` | `scripts/check_page_figures.py` |
| the tests it has (`101`) | `tests/test_*.py` | `scripts/check_readme_claims.py` |
| every measured figure | `results/measurement.json` | `scripts/check_measurement.py`, `check_page_figures.py` |
| the guard floor (below) | `scripts/check_all.json` | `scripts/check_guard_count.py` |
| the tool's version | `dastavej.VERSION` | `scripts/check_version_literals.py` |

A guard that breaks a figure to prove it is read must find that figure in the file, not spell it
out: `check_generators.py` broke `"10 checks"` until the tool gained an eleventh check, and then the
self-test failed because its needle had gone stale. It reads the number out of the page now.

**A count written as a word is the same defect with no grep.** `"Eight mechanisms"` was a heading
over a bar of eight items and nothing compared the two. A digit can at least be searched for;
"eight" cannot, and neither can "ten checks" when it is spelled out. The rule is not "derive your
check count" but "a count in a sentence is a claim, and a claim needs a source or it comes out of
the sentence". Two were found unguarded here in one night - the mechanisms heading, and a roadmap
line promising work that had already landed - and when the check count was chased down, part of it
turned out to be guarded already (`check_tab_check_count.py` reads "all eleven checks" against
`dastavej.FINDINGS`) while the figures table, FACTS and captures.json were not. So the first move is
to look for a guard that already reads the number, before adding one or deleting the sentence: this
paragraph was written twice because the first version claimed a number was unguarded when it was
not, and the guard said so.

## Check the roadmap against the limits

They are the same list read in two tenses. The roadmap promised "a public-key signature beside the
HMAC" while the limits section documented `seal --sign-key` and `verify --public-key` as shipped: a
claim about the future that was false when it was written.

`scripts/check_roadmap_vs_limits.py` enforces the part that can be checked: every roadmap bullet
carries an `[open]`, `[partial]` or `[refused]` tag; an `[open]` bullet may not name a flag or
subcommand the tool already has; a `[partial]` bullet has to say what landed and what remains; a
`[refused]` bullet has to point at the file that gives the reason. All four rules were proved
against the defect they exist for - a bullet promising `seal --sign-key` as open fails with
"the tool already accepts --sign-key: move it to Limits".

## CI and the runner must run the same checks

`scripts/check_ci_parity.py` reads the workflows, asks `check_all` what it enumerates, and fails on
any check CI runs that nothing local runs - through the runner, a guard or a test. It exists because
three repositories in one night had a check CI ran and their local runner did not, and one of them
printed "all guards pass" while checking 21 of the 23 things CI checked. A check that was never
enumerated is worse than a skip: a skip appears in the output.

`scripts/check_all.json` carries `"ci_parity_exceptions": {}` and it is empty on purpose: every
check CI runs is already run by the runner, and the block exists so the next check added cannot be
invisible. An entry means a check CI runs that this runner cannot, and it has to carry the reason.

## The runner in a shell that kills long commands

`scripts/check_all.py` takes about 110 seconds on this machine - the guards and the 108-test suite
together - so a wrapper that kills at 100 seconds reports a gate that never finished as one that
failed, or, through a pipe, as one that passed, because the status read is `tail`'s. Two things make
it visible and make it fit:

- run it with `python3 -u`. A killed run otherwise prints nothing at all, which reads as a hang;
  unbuffered, the last `ok` line says how far it got.
- give it `timeout 114` inside one call. That is the measured fit (110.5 s, exit 0), not a guess.

`--state` makes the run resumable rather than repeatable: a guard already recorded green is not run
again, so a batch that is cut short continues from where it stopped. That was not true when this
paragraph was first written - the loop ran every guard and only suppressed the line for one already
green, which made a "resumed" run cost what a fresh one did, and a wrapper cutting at the box's
timeout read as a failure. Measured after the fix: a run cut at 40 s left 16 guards recorded and the
next run finished the remaining ones in 31.6 s. `scripts/gate.sh --batch N` exits 75 for "batch
ended" so a wrapper can tell that apart from a red gate.

A count in an assertion has the same rule as a count in prose. A check of the chain table first
asserted 22 rows where it meant 20, because the header row and the toggle row are `tr`s too: the
assertion was about the container rather than the thing it names. Count the cells that carry the
data (`td.id`), not the rows that happen to hold them.

## Every published figure is a file at HEAD

`results/figures.json` names every figure this tool publishes, the file it lives in and the key
inside it, so a citation reads it at HEAD and a commit is provenance rather than a gate. It is
generated by `scripts/render_figures.py`, which `check_all` runs with `--check`: the renderer
recomputes each value from its file and fails on any disagreement (`figures: 'Checks in the finding
table' publishes 12; results/measurement.json says 11`). A figure with no field to read carries
`"derivable": false` and has to appear in the file it names, so it cannot quietly disappear.

## A flag in the prose has to be a flag the tool takes

`scripts/check_doc_flags.py` reads every flag the three documents name in their two-dash form, and
requires something in this repository to accept it - the tool's argparse or a harness's. A renamed flag left
in the prose is a usage error for a reader who types what the docs say, and nothing else here reads
the flags in its own words. `ALLOWED` in that guard is empty on purpose: every flag the three
documents name is accepted here, so there is nothing to excuse.

## Every stated limit names its evidence

The README's Limits section is prose, and prose drifts away from the code without anyone deciding to
lie. `scripts/check_limits_backed.py` requires a two-column table under a fixed sentence, one row per
bullet, and every backticked name in the Held-by cell has to exist: a test function in `tests/`, a
guard under `scripts/`, or a page script under `scripts/` - the reference implementation this came
from knew only `test_` names and `.py` paths, which is chainfish's evidence shape. Eight of this
repository's eighteen limits are held by the harness and the page scripts, so a checker that could
not name them would have marked eight held limits untested.

A limit with no holder says so: `untested - <what a test would have to do>`, counted against
`MAX_UNTESTED`, printed on every run, and lowered by a commit so the direction is recorded. A ratchet
that says why it stops is worth more than one that reaches zero by dropping the row.

## A page claim names what holds it

The page said the tab cannot make a witness record two commits after the tab learned how, and its
list of what the page does with a case missed the case JSON export that had just landed. Neither is a
number, so nothing read them; both were found by a person reading the page. `scripts/check_page_claims.py`
guards them: every sentence in the page's prose that makes a negative claim - cannot, does not, do
not, will not, never - is either held by a named test, guard, page script or in-tab function, or
listed as incidental with the reason it is not a claim about this page. It fails when a claim lands
with no holder, when a row's sentence has gone from the page, and when a holder has been deleted.

The count is the same rule: the buttons tagged `data-case-op` are what the page counts, so each one
names itself and has to appear in the sentence that lists them, and a bare tag fails.

**A guard that extracts text has to prove it extracted something.** The first version of this guard
read only `<p>` and `<dd>`, so every claim in a `<li>` was invisible and it reported fifteen claims
held while the page's own "What this does not do" bullets went unread. It now requires a sentence
known to be on the page to appear among the sentences read, and a count the page could plausibly
have, so a selector that stops matching turns this red instead of turning it off.

## A guard that catches itself

`check_guard_count.py` counts the guards, and its first version counted `scripts/check_*.py` by hand
- a second enumeration of the same thing, which matched `check_all.py` itself and came out one too
high. It asks `check_all` for its own enumeration now. A guard whose first run catches the guard is
the strongest evidence a guard can give, and it is worth saying so rather than quietly fixing it.

## An id is a pointer, and a check that shares its mistake

`scripts/check_duplicate_ids.py` requires every id in `index.html` to be unique, and every id
`app.js`, `demo.js` and `mech.js` reach for to exist on the page. `getElementById` returns the first
match, so a second element with the same id takes whatever the script writes to it, and nothing
throws: the click handler still fires, the label just becomes something else.

That is how the MISP download button lost its name. A paragraph in the report carried the same
`id="case-misp"`, so after a check ran the button's own label was replaced with the attribute-count
sentence. The part worth keeping is why it survived a night of green builds: the harness read that
same id to check the sentence, so the check and the bug shared one mistake and agreed with each
other. A guard that asks `getElementById` about a thing is not proof that the thing is the element
the page meant - it is proof that an element with that id exists. The harness now reads the line and
asserts the button still says "MISP event", and the containment it checks (which column the rubric
sits in) is written the same way: by where the element is, not by whether its text can be found
somewhere on the page.

The guard found two dead lookups on its first run - `demo-report-hash` and `demo-add`, ids the page
had stopped carrying - which is the other half of the same class: a lookup that returns null loses
whatever the script would have written there, silently.

## The browser guards run in CI now

`scripts/check_widths.mjs` and `scripts/check_tab_report.mjs` need Chrome and a served
checkout, so until 30 December 2026 they ran only when someone typed them - every local run
green, nothing in CI watching. They are the `page` job in `.github/workflows/ci.yml` now:
node 22 (the scripts use the global `WebSocket`), `python -m http.server` on 8765, then both
scripts. `scripts/check_duplicate_ids.py` is a `check_*.py`, so the `guards` job already runs
it inside `check_all.py`; a new guard of that shape needs no workflow edit, and that is the
reason to write guards as `scripts/check_*.py`.

Both scripts take `--url`, so the same checks can be run against the deployed page rather than a
local checkout - which is the only run that proves the bytes a reader gets pass them. The four
properties that make that work, and the two operational notes, are in
[docs/served-page-checks.md](docs/served-page-checks.md).

## A natural width is not dead space

A 70-character text column with editorial margin beside it is correct; a picture that can
fill its column and does not is the fault. The thing that decides is whether the content has
a natural width: prose stops being readable long before the column ends, and an image does
not. Both rules are in this file because they look like one rule and are two.

## A guard run by hand is decorative, and the first CI run proves it

`check_widths.mjs` and `check_tab_report.mjs` ran by hand from 29 December to 30 December 2026,
green every time, because they need Chrome and a served checkout and nobody had put them in a
workflow. The first CI run of that job failed with `ENOENT: /tmp/cases/edcase/seal.json`: the
harness's Ed25519 block read its case from a scratch directory that existed only on the machine
that wrote it. Nothing else could have found that - a local run is green precisely because the
file is there.

That is the argument for CI in one data point: a guard that only runs where someone remembers to
type it is not a guard, it is a habit. The fix was not to skip the block in CI but to read
`bench/web-case-ed25519`, a case in the repository, so the check means the same thing on both
machines. The page job's failing lines are echoed into the check-run annotation as well as the
log, because the next failure of this kind has to be readable without the job log.

## The hook does not run here, so the commit script does its job

This environment injects `core.hooksPath=/dev/null` through `GIT_CONFIG_PARAMETERS`, and a later
`-c` on the same command line beats it. Measured on 30 December 2026 in a scratch repository with
a hook that echoes its own name: a plain `git commit` printed nothing, and
`git -c core.hooksPath=.githooks commit` printed `HOOK RAN`. So a hook here is not broken, it is
opt-in per command by a flag somebody has to remember - which is the same failure as a guard
nobody runs, one level down. `scripts/commit.sh` passes that flag, so `.githooks/pre-commit` does
run for commits made through it.

Nothing here does: the hook's one check is `scripts/check_staged.py`, which is a `check_*.py`, so
`check_all.py` enumerates and runs it on every gate - with no flag, which is the stronger form. Bare,
it compares every tracked file against its index blob and cannot examine nothing; `--intends-all`
compares the tree against HEAD and needs a list, which on a clean tree is empty.
`check_worktree_matches_index.py` hashes the same files independently, and `check_commit_identity.py`
reads the history for the identity rule. The gate is the enforcement; the hook is a convenience.

Proved on 2026-12-30 by reproducing the trap the guard exists for: one character changed in place in
`docs/served-page-checks.md`, same byte length, original mtime restored, so `git status` reported a
clean tree. `check_staged.py` answered `differs from the index; a commit now would not include it` and
`check_worktree_matches_index.py` answered `differs from the blob in the index, and git calls it
unmodified`, both exit 1.

<!-- guard-facts:begin -->
`check_staged.py` examined **193** tracked files against their index blobs. The number is the
tree's, so it is rendered from the guard's own output by `scripts/render_guard_facts.py`, and
`--check` fails when this sentence and the guard disagree.
<!-- guard-facts:end -->
## Two rules this harness learned the hard way

**A planted failure must not read like a real one.** Every guard a case runs is run with its
output captured, and what it said is printed quoted, after the case's own verdict:

    ok   check_staged.py rejects a new file git does not track; the guard said: 'STAGING: ...'

A case whose proof is "the guard printed FAIL" and which lets that FAIL into the job log has
written a report nobody can tell from the real thing. Two lanes read another repository's planted
failure as a production fault the day this was written.

**A lab tree needs the guard you are testing.** To test a guard that reads a commit without
touching real history:

    git archive HEAD | tar -x -C /tmp/lab        # the committed tree, no .git
    cp scripts/<the guard you just edited> /tmp/lab/scripts/    # or the lab tests the OLD code
    cd /tmp/lab && git init -q . && git add -A && git commit -qm clean
    python3 scripts/<guard> --repo . --ref HEAD

`git archive HEAD` gives the committed file, so a run without the copy tests the previous version
and reports a pass for a fix that is not in it. A skip is a cannot-decide, not a pass: exit 3.


`scripts/commit.sh` closes the last gap, the identity. It sets `GIT_AUTHOR_NAME`,
`GIT_AUTHOR_EMAIL`, `GIT_COMMITTER_NAME` and `GIT_COMMITTER_EMAIL` itself, refuses when the
repository is configured to commit as somebody else (a commit made without the script would carry
that name), runs the staged-file check before committing, commits, and reads the commit back to
prove the four fields. Proved by setting the configured name to a wrong value and running it: it
refused, named the wrong value, and nothing landed.

## A page is written whole or not at all

`scripts/check_atomic_writes.py`. A plain `open(path, "w")` truncates on open and fills as the script
runs, so a run killed in between leaves a prefix - and a 60%-written `index.html` still draws its
header and has lost its footer, its script tag and its closing tag, which renders, looks like a page
and ships. beaconhunter measured the class on 2026-12-30: five of five interrupted plain writes left a
prefix, five of five temp-then-replace writes were intact; a sweep of fifteen repositories found 45
in-place writers.

Every writer in this repository now goes through `scripts/atomic_io.py`, which writes a temporary file
beside its target, fsyncs it and replaces the target with `os.replace`. The guard holds three things:

- the helper works: a write that raises inside `atomic_io.writing()` leaves the target's old bytes and
  leaves no temporary file behind, and a completed one replaces them - measured in the guard, in a
  temporary directory, not read off the module;
- every writer of a tracked file is enumerated with the path it writes, and each must import
  `atomic_io` and open nothing for writing by any other route (a deliberate exception carries an
  `atomic-ok:` reason, which today is one line in `measure.py` appending to a scratch case's artefact
  to plant a change);
- what they wrote is complete: each tracked page ends with its closing tag and a newline and is above
  a size floor, and each JSON a page reads parses and still carries the keys it is read for. The floor
  is what makes it usable - a 43 KB page that lost its tail fails it, a genuinely small page passes.

Routing the writers found two more than the sweep did: `dastavej.py` wrote an unpacked archive member
with a bare `open(out, "wb")`, which is an artefact that could be truncated inside a sealed case, and
its `keygen` wrote the seed the same way. Both stream through `atomic_io.writing_bytes` now.

## Every guard has been made to fail

`scripts/check_guards_fail.py`. A guard that runs and passes has never executed the line that prints
its problem and exits non-zero, so nothing has shown it can fail. The fleet measured that on
2026-12-30 across fifteen repositories and found guards in exactly that state; the measurement itself
was withdrawn the same evening, but the question it asked is the right one, and it is answerable per
guard without any coverage tooling.

Each case takes a throwaway copy of the tree, plants one fault in one file, and requires the guard to
reject it - and requires the same guard to pass on the copy before the fault is planted, or it is
failing for some other reason and proves nothing. The mutation is asserted to have changed the file's
bytes, because a replacement that matched nothing would leave a guard passing and read as a pass here.
The text it replaces must appear exactly once, which has already rejected three of my own cases: a
generic anchor matched seven times in `index.html` and 920 times in `style.css`.

The copies are real, not hardlinked: this filesystem refuses hardlinks (EPERM), so a case costs a 13 MB
copy and the copy is deleted when the case ends. A case whose guard reads git history makes its own
repository in its copy (`git init`, `add -A`, `commit`) rather than carrying this one's `.git`: ten
thousand object files per case was slower than the read it saved.

**A non-zero exit is not a rejection.** A guard that raises exits non-zero exactly like a guard that
reports, so a case whose guard fell over would read as proof that the guard works - a `KeyError` green
for weeks is the same fault from the other end. `_verdict` requires the output to name the problem and
to carry no traceback, and `--self-test` takes that branch here: a synthetic guard that raises on its
fault must be reported as not a verdict, so the rule is proved rather than claimed. The line quoted for
each case is the one that names the problem, not whichever line the guard printed first.

**A "no case because X" is a claim, and it was wrong twice here.** `check_commit_identity` had none
because its fault is a commit rather than a byte, and `check_no_skips` because its clean pass depended
on an installed console script. Both supply their own subject now: the first commits under an agent's
name in a copy and asserts HEAD moved, the second hands the guard a one-test directory it writes. The
lesson is the fleet's: build the check that verifies the reason, because a false exemption protects
nothing while reading as honest.

`--probe GUARD` runs one guard's cases without the floor. It exists because the harness's own
`--only` filter still applied the floor, so a one-guard probe exited 1 on success - a probe that always
fails looks exactly like a case that always fails.

The floor is the number of guards with a case, held in `scripts/check_all.json` and printed on every
run, so adding a guard without a case is a number that stops moving rather than a gap nobody sees.

**A "fresh run" that disagrees with the committed figures may be another process, not a defect.**
On 2026-12-31 a gate batch killed by a shell timeout left a `measure.py` running; the next batch rebuilt
`work/case` underneath it, and `check_measurement` reported twelve figures differing from a fresh run
that was hashing files another process was rewriting. Nothing in that report was a defect in the
repository and it read exactly like one. The diagnostic is the process table before the code:
`ps aux | grep '[s]cripts/check_'`, and the fix is that `measure.py` now refuses to share its scratch
directory - a lock that names its pid and decides liveness by reading `/proc/<pid>/cmdline`, because
`kill -0` succeeds forever on a process killed while its parent has not reaped it, and a lock that
believes a corpse refuses every later run.

**A harness longer than a gate batch is a harness the gate kills and restarts from nothing**, so the
gate never completes and it looks exactly like a gate with a failing case. This one reached 102 seconds
on 2026-12-30 because every case copied the whole checkout, and reading this checkout is the slow half
on a network-backed volume; it was 5 seconds when the volume behaved and 40 when it did not. Four
parallel workers were tried first and made it no faster - the constraint is I/O, not CPU - so the fix
was fewer reads: the checkout is read once into a base copy in `/tmp`, and each case copies from that.
When a gate will not finish, time the slowest guard alone before suspecting the gate.

## The one sentence a picture gets to say

A figure's `<title>` and `<desc>` are the only text a screen reader, a text browser or a search
engine takes from a drawing, and no page guard reads inside an SVG: `check_chart_alt.py` reads a
`<canvas>` figure's alt, `check_svg_claims.py` reads `.svg` files, and the hero chain is inline SVG
whose words nothing compared with its shapes. On 2026-12-31 its title read "Eight manifest entries"
over seven entry boxes and a brass seal, so the count a reader was told was one the picture does not
show. `scripts/check_chain_figure.py` now compares every claim the figure makes about itself with the
content: the title's count against the boxes drawn, the description's "zero to N" against the last
entry, the description's and the caption's ordinal against the entry the broken link points into
(read from where the break is drawn and from the one box in the alarm colour, which must be the same
box), the intact links before the break against that entry's index, and the walk animation's link
count in `hero.js` against the links the picture draws before the break. The fault is a count word,
which is why nothing about it looked like data.

## Which kind of number it is

`check_prose_figures.py` reads every sentence in the page's prose that says where its figures were
measured - "measured on", "measured in", "MB measured", "measured once" - and requires each figure
there to be published in `results/figures.json` or to be stated as measured once and not
re-measured. The paragraph that warns a reader about memory carried "74 MB for a 20 MB zip and 124 MB
for a 40 MB zip, measured in Chrome on 29 December 2026" beside 202 MB and 18.6 MB figures that a
guard re-measures on every push, so the one number nothing held looked exactly like the ones
something did. The sentence now says it was measured once and that no guard re-measures it, and the
check prints how many figures it read and how many fell each way, so a sentence that quietly loses
its figures is a number that moves.

## Quoting somebody else

`check_compare_provenance.py` reads the comparison table. Every quoted phrase in it has to appear verbatim
in FACTS.md, every row's tool has to be named there, and the sentence under the table may say every row is
stated in FACTS.md only when every row is. Two of the three vendor cells were paraphrases inside quotation
marks: the page said Exterro writes "combines eDiscovery, Digital Forensics, and Data Governance" where
Exterro writes "combining ... into a single, defensible platform", and said "36,000+ device profiles" where
OpenText writes "over 36,000 devices". FACTS.md section 9 now records each quote with the page it was read
from and the date it was read, and the page quotes those words. Quoting a company is the same class of
claim as a number: right once, and drifting.

## A page that cannot say which build it is

`build.json` at the site root names the commit whose tree the served files match, the UTC stamp of the
record and the sha256 of every served file, and the footer prints one line from it: "build 7a1cbfa,
generated 2027-01-01T04:08:15Z, 14 files hashed". `scripts/build_record.py --write` writes it and
`scripts/check_build_record.py` runs its check in this gate: every listed file is served and every served
file is listed, every listed hash matches the bytes on disk, and every listed file is the file the named
commit carries - except the files the landing itself is changing, because a file cannot name the commit
that contains it and the record for a landing is written after the push. The check prints both numbers,
so a record that only passes because everything was excused reads as that.

The page's half is `tools/build_reader_check.js`, copied from ganana's reference and run as a CI step: it
loads app.js in a stub DOM with a fetch serving the repository's own files and requires the rendered text
to carry the record's short sha and to render no "undefined", "NaN" or "[object Object]". A writer and a
reader that disagree on a key name pass every hash comparison on disk and show a reader a stamp with a
hole in it, which is why the check renders the page rather than comparing keys.

## Quiet git, and a label that has to be true

`scripts/quiet_git.py` (copied from soc-suite 7f93b0f) puts `gc.auto=0` and `maintenance.auto=false`
into the environment as `GIT_CONFIG_KEY_n`/`VALUE_n`, which git reads as `-c` flags and every child
process inherits - so the override reaches the commands nobody remembered, not just the three a landing
was thinking about. `scripts/land.py` builds its gate environment from `quiet_git.env()`, so every git
command the guards start is quiet, and it writes the same two settings into the clone config as a
backstop, reads them back, and refuses (exit 3) when the clone did not keep them. It prints
"background repack off in this clone: gc.auto=0, maintenance.auto=false" on every run.

The build record's label has to be true of the bytes it lists: `build_record.py --check` compares each
listed digest with the blob at the commit the record names (`git rev-parse <commit>:<path>`), not only
with the working tree, and refuses a commit that is not in this history. The record's own file is the
one exemption - a record cannot hash itself - and the page does not bake the label into its bytes, so
the line it prints is filled at load and cannot make its own commit's hash untrue.

## A copied file is parsed before it is trusted

`check_python_parses.py` parses every Python file in the tree and reports a file that does not parse
with its path and the line the parser stopped on. It exists because a file copied over the network is
not the source: `scripts/quiet_git.py` arrived from soc-suite on 1 January 2027 with its nested
indentation flattened to one space, and the first thing to notice was a guard failing to import it -
which read as "the guard fails on a clean copy", a message about the harness rather than about the file.
The count is printed either way, and a walk that finds fewer files than this repository has is a
cannot-decide rather than a pass.

## Every generated file, on every landing

`check_generators_current.py` runs each generator's `--check` form against the tree as it stands:
`build_record.py`, `render_figures.py`, `render_guard_facts.py`, `render_inline_data.py`,
`render_readme_measured.py`, `render_sample.py`, `render_stats.py` and `stamp_assets.py` today, with
`case_chart.py` exempt because its check needs matplotlib, which this gate's interpreter does not
carry, and the chart it writes is compared with the corpus by `check_page_figures.py`. The list is
discovered by the `--check` flag rather than typed, so a renderer added tomorrow is checked tomorrow;
the count is printed, and an exemption that names a script which no longer offers `--check` is a
problem rather than a line nobody reads. Before this existed the gate ran none of them - the guards-fail
harness ran them against copies with faults planted, which proves they can fail, not that the tree is
current - so a generated file could go stale on a landing and nothing would say so.

## A count that is right by accident

`check_compare_provenance.py` now also reads the limits section's own sentence - "these are the four
that matter, each measured or stated in FACTS.md" - and requires the word to count the `<li>` items the
list actually holds, and FACTS.md to carry the section it points at. The first version of that rule
searched the page *after* the comparison table and found that sentence in the next section, so it
compared four tools with a word about four limits: the counts agreed, which is the worst kind of pass,
because it would have gone red the day somebody added a fifth tool, and for the wrong reason. A claim
belongs to the block that makes it; a proximity search is not a scope.

## The design standard, read from computed styles

`scripts/check_standard.mjs` runs in the page job and reads three items of the eight-item standard off
the rendered page rather than off the stylesheet:

- **Twelve-column grid.** Every grid container resolves twelve tracks at 1440 and one at 390, and the
  children lay out in that many columns. Two readings, because either alone can lie: `none` is no
  explicit track rather than one, and a child spanning more columns than the template has creates
  implicit tracks - a template that reads one track while the reader sees seven columns. On 1 January
  2027 the page was twelve tracks at 1440 and seven at 390 for exactly that reason: the hero's children
  still spanned twelve into a collapsed template.
- **Type scale.** Every size the page computes is a declared step, and consecutive steps are at least
  1.10 apart. Nine steps today (13, 14.5, 16, 18, 21, 26, 32, 40, 56), eight of them on the rendered
  page; the ad-hoc 11, 12, 12.5, 13.33, 14, 18.72 and 24 px that came from shorthands and browser
  defaults are gone.
- **The hero's static frame.** With WebGL refused before the page's scripts run, the drawing the canvas
  sits over is visible and has area: 1130x188 today. That closes the gap the fleet measurement left
  open - "what paints before the first frame was not established" - with a reading rather than an
  assurance.

## A check that reads the repository cannot see a hosting rule

`scripts/check_served_files.py` fetches every path the page asks the server for - `build.json`, the
three files the panel renders from, the two case downloads - from the deployed site with a
cache-buster, and requires a 200 and parseable JSON. `scripts/check_runtime_fetches.py` runs in the
gate and fails when the page fetches a path that file does not name, so a fetch added tomorrow is
not checked by nobody. The reason is gumpu's: on 1 January 2027 its Use now fetched a file under
`data/index/_techniques.json`, committed, present and hashed in its build record, and 404 on the
served site because GitHub Pages runs Jekyll and Jekyll excludes every path beginning with an
underscore. Every check that read the tree passed. `.nojekyll` at the repository root turns that rule
off, and this page now has one, though nothing it fetches lives under an underscore today.

The general shape: the build record proves a file exists in the tree, the reader check proves the
page renders, and neither can prove the server hands the file over. If a page fetches anything at
runtime, the check that counts is the one that fetches it from the deployed URL.

## A long test night that dies with "Too many links"

A test run that fails with `cannot create directory '/tmp/...': Too many links`, or any `mkdtemp`
error in that shape, is /tmp exhaustion and not the change under test: enough directories were
created and never removed that the next command cannot start at all. The suite avoids it by making
one temporary root per run (`tests/temp_root.py`, `_RUN_ROOT`) and one numbered directory per case
under it, removed once when the process exits - so a case that calls `tempfile.mkdtemp()` directly
is the thing to fix, not the machine.

The tool had the same leak outside the tests: `unpack_archive()` made a `dastavej-unpack-`
directory per archive and nothing ever removed it, so `add --unpack` left one behind on every run.
It is registered for removal at exit now, and a 94-test run leaves nothing in /tmp.

FLEET-GATE-REFERENCE: docs/check-all-timings.md — the fleet reference for what a gate costs, what a green is worth, and the three outcomes (red, cannot-decide, green). Canonical copy: https://github.com/Samrudh2006/soc-suite/blob/main/docs/check-all-timings.md. This repository carries a pointer, not a copy.
