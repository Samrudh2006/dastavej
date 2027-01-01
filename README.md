<p align="center"><img src="https://raw.githubusercontent.com/Samrudh2006/dastavej/main/docs/img/dastavej-header.svg" alt="dastavej: a case evidence packer with a chain of custody that can be checked" width="940"></p>

<p align="center">
  <a href="https://samrudh2006.github.io/dastavej/"><img alt="Live page" src="https://img.shields.io/badge/live-page-b45309?style=flat-square"></a>
  <a href="https://github.com/Samrudh2006/dastavej/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Samrudh2006/dastavej/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="tests: 118" src="https://img.shields.io/badge/tests-118-b45309?style=flat-square">
  <img alt="python 3.10+" src="https://img.shields.io/badge/python-3.10%2B-b45309?style=flat-square">
  <a href="LICENSE"><img alt="licence: MIT" src="https://img.shields.io/badge/licence-MIT-b45309?style=flat-square"></a>
  <img alt="dependencies: none" src="https://img.shields.io/badge/dependencies-none-b45309?style=flat-square">
</p>

**dastavej is a case evidence packer for the moment you hand a folder to someone else and have to prove nothing moved.** It hashes every artefact, records it in an append-only manifest where each entry carries the hash of the entry before it, and seals the set with one root hash. `verify` re-hashes the files, re-walks the chain and compares both against the seal, so a report says what changed and where. That is the case a plain `sha256sum` list passes: change a file and edit its line, and the list still agrees with itself (`sha256sum -c` prints `OK`). A chain cannot - FACTS section 5b measures the four steps, from the changed file to the recomputed entry hash, and shows what fires at each one.

**What this is not.** It does integrity, not analysis: it proves the file you hold is the file that was sealed, and
nothing more. It does not decide whether an email is phishing, whether a log line is an attack, or whether evidence is
relevant. It does not hide the artefacts, and it does not need a server: the case is a folder, the report is a JSON
file, and the only secrets are the keys you make. Where it cannot prove something it says so in the report rather than
implying it, which is why an unsigned seal reports as unsigned and an Ed25519 seal checked with a passphrase reports
the scheme instead of a pass.

<details>
<summary>Contents</summary>

- [Try it now](#try-it-now): one click on the live page, or the command line
- [Screenshots](#screenshots): the live page, not a mock
- [Architecture](#architecture): the files, the eleven checks, what each one catches
- [How it works, A to Z](#how-it-works-a-to-z): init, add, seal, verify, report, export, measure
- [Install and run](#install-and-run)
- [Measured](#measured): every number with the method that produced it
- [Limits](#limits): what it cannot do, stated rather than hidden
- [Layout](#layout), [Roadmap](#roadmap)

</details>

### Try it now

**One click, with no case of your own.** <https://samrudh2006.github.io/dastavej/> opens on a **Use now** block: the
first button loads the case this repository ships, checks it in the tab and prints the report the tool prints
(`report_sha256 e46b509f16b12822…`); the second loads the same case, changes one byte of it and checks again, so what
you see is a failure it caught, `DSV-001` on `0001_notes.txt` with report `f59d56d9f65ea1a7…`.

A link can do the same in one press: <https://samrudh2006.github.io/dastavej/?run=1> loads the shipped case and
verifies it on arrival, so the page is already printing a report when it settles. The header's **use now** is that
link, and `?case=phish&run=1` opens the phishing case the same way. `scripts/check_page_links.py` fails if that link
ever goes back to an anchor, and the harness requires a verdict and a hash at `?run=1` with no click at all. `scripts/check_tab_report.mjs`
clicks both against the live page and compares each report with the CLI on the same folder, so neither number can drift.

**<https://samrudh2006.github.io/dastavej/>** - or drop your own files on the page and seal them. The browser reads their bytes, hashes each one, writes a manifest whose entries carry the hash of the entry before them, and seals it with the last entry's hash plus the SHA-256 of the manifest: the same layout `dastavej.py` writes. Press **Change one byte** and **Verify** and the page reports `DSV-001` against the artefact you changed. Type a passphrase and the seal is signed with a key you hold, and **Download the case** hands you a zip that unzips into a folder `python3 dastavej.py verify --key` accepts: the passphrase you typed is the key file. Nothing is precomputed and nothing is uploaded. No install, no account, no key from anyone else.

**Already have a case?** Drop its folder on the second section of the page and it runs the same verify: the report it prints is the one `verify --json` writes, down to the `report_sha256`, so the two can be compared by that hash alone. Only files under `artefacts/` are read, as the tool reads them: a note, an exported report, a `.DS_Store` or the `._` copies a Mac zip adds sit outside the case, and the page says how many it left out instead of reporting a finding against them.

**No case to hand?** There is one in this repository, sealed in the page's own tab on 27 December:

```bash
curl -LO https://samrudh2006.github.io/dastavej/docs/downloads/web-case.zip
unzip web-case.zip -d web-case && python3 dastavej.py verify web-case
```

It prints `verdict: intact`, seal root `45506f2520d0f83c…` and report sha256 `e46b509f16b12822…`. Change one byte in `web-case/artefacts/0001_notes.txt` and the same command reports **DSV-001** naming that file, with the manifest still holding the recorded hash. Those three numbers are checked against the tool on every push by `scripts/check_fixture_download.py`, so the example cannot drift from the case it ships.

**A real case.** `docs/downloads/phish-case.zip` holds one actual phishing email, sent on 11 February 2005 under the Washington Mutual name, taken byte for byte from Jose Nazario's public phishing corpus ([monkey.org/~jose/phishing](https://monkey.org/~jose/phishing), CC-BY-4.0). Its `SOURCE.md`, sealed with the email, names the source, the licence and the one change made (the mbox separator line removed). The recipient in it is the corpus author's own placeholder, so no victim's address is republished. The tell is in the message itself: the link's visible text says `https://login.personal.wamu.com/verification.asp?d=1`, its `href` is `http://211.220.228.204/logon/index.html`, and the last `Received` hop reads `wamu.com (unknown [84.129.57.247])`.

```bash
curl -LO https://samrudh2006.github.io/dastavej/docs/downloads/phish-case.zip
unzip phish-case.zip -d phish-case && python3 dastavej.py verify phish-case
```

`verdict: intact`, root `4b6798778828c336…`, witness record verified, report sha256 `a408ea31dfea515d…`. Change one byte of the email and it prints **DSV-001** naming that file while the root stays put. The witness is a second Ed25519 key that signed this root at a time the case did not choose; `witness.json` carries its public key, the private half is not in this repository, so a reader can check the signature but not re-make it. `scripts/check_phish_case.py` holds the shipped email's hash to the corpus block, requires the witness to verify, and re-runs that tamper on every push.

**A witness that is actually independent.** The witness on the case above is a key held on this project's own side, which shows the chain can carry a witness; it is not a second party. A witness worth the name is a key only the person holds:

```bash
python3 dastavej.py keygen ~/my-witness.seed          # 32 bytes; keep it off any repository
python3 dastavej.py witness my-case --sign-key ~/my-witness.seed --name "your name"
python3 dastavej.py verify my-case                    # witness record: verified
```

The record carries the public key, so the case verifies on any machine with nothing of yours but that record, and the page checks the same signature through WebCrypto. Nothing else changes: the root is the same root, and the case is the same case with one more claim attached to it.

### The page is a workbench, not a screenshot

The live page runs the whole thing in the tab. **Use now** loads the case this repository ships, or the same case with
one byte changed, and prints the report the tool prints. Past that it is somewhere to work: drop a case folder or a zip
of one, press **Check it**, and the report stays in front of you while you change the input; **Change one byte** and
**Put it back** re-run the check on the loaded case and the count line says when it was the page that changed the byte;
**Download the report** gives you the same JSON `verify --json --report` writes, **MISP event** the same file
`report --format misp` writes, and **Case JSON** the same file `report --format json` writes - the bundle a second
examiner re-verifies a case from without the folder, byte for byte. Two columns, input on the left, report on the right, so a reader can watch a case go from
intact to DSV-001 and back without losing the report they were reading.

### Screenshots

| The page, as a visitor gets it | The same tab after one byte of the reader's own file changed |
| --- | --- |
| <img src="https://raw.githubusercontent.com/Samrudh2006/dastavej/main/docs/img/dastavej-hero-1440.png" alt="dastavej landing page at 1440" width="640"> | <img src="https://raw.githubusercontent.com/Samrudh2006/dastavej/main/docs/img/dastavej-console-1440.png" alt="The in-tab demo reporting DSV-001 after a byte was changed" width="640"> |
| What a visitor sees: the claim, a card carrying the two **Use now** buttons, and the measured panel read from `results/measurement.json` - 9 artefacts, 1,270,643 bytes, 6 of 6 tamper scenarios caught - with the tamper table underneath. | The case workbench: the example case loaded, one byte changed by the page (the count line says which), checked again. **Not intact. 1 finding - DSV-001 0001_notes.txt: it now hashes to 8312a883…, recorded 447f4e31…**, with the manifest still carrying the recorded hash and the chain intact either side of it. Input on the left, report on the right; **Put it back** returns the clean report. Captured from <https://samrudh2006.github.io/dastavej/>, not from a local build. |

### Architecture

<img src="https://raw.githubusercontent.com/Samrudh2006/dastavej/main/docs/img/dastavej-arch-1440.png" alt="The mechanisms, each with the finding it produces" width="720">

Eight mechanisms, each doing one thing, each with the finding it produces on a real tampered case. The page draws this itself, so the diagram cannot drift from the tool.

```mermaid
flowchart LR
  A[artefacts<br/>copied into case/artefacts] --> B[manifest.jsonl<br/>one entry per file<br/>entry hash covers prev]
  B --> C[seal.json<br/>root hash<br/>optional HMAC-SHA256]
  C --> D[verify<br/>re-hash, re-walk, compare]
  D --> E[report<br/>findings DSV-001..010<br/>report_sha256]
  E --> F[MISP event<br/>one attribute per artefact]
```

| Component | What it does | Where |
| --- | --- | --- |
| `case.json` | case id, examiner, description, created time | written by `init` |
| `manifest.jsonl` | append-only entries; each carries `prev`, the entry hash before it, so an edit breaks the link | `dastavej.py` |
| `seal.json` | one root over the chain, plus a signature over the seal's own body: HMAC-SHA256 with `--key`, Ed25519 with `--sign-key` | `dastavej.py`, `dastavej_ed25519.py` |
| `witness.json` | a second key's signature over the root and the time it saw, checked with the public key the record carries | `dastavej.py witness` |
| the eleven checks | content changed, artefact missing, unrecorded file, chain broken, seal mismatch, manifest bytes, order, unsealed, signature, witness record, a carried timestamp token that this build cannot check | `dastavej.FINDINGS` |
| `report` | a bundle: `case`, `manifest`, `seal`, the verify result under `verify`, and `witness` (null when the case has none) - or a MISP event | `dastavej.py report --format json` and `--format misp` |
| `demo.js` | the in-tab implementation for the page: the reader's own files, the CLI's manifest layout and HMAC signature, the tool's eleven checks over a case the reader already has (the witness record included, verified with WebCrypto Ed25519) (same report body, same `report_sha256`), and the case as a downloadable zip | `demo.js` |
| `measure.py` | produces every number below, into `results/measurement.json` | `measure.py` |

### How it works, A to Z

1. **Init.** `init` writes `case.json`: who opened the case, when, and what it is.
2. **Add.** Each `add` copies the file into `case/artefacts/` under a sequence number and appends a manifest entry. The entry hash covers the file hash, its size, its position and the hash of the entry before it.
3. **Seal.** `seal` walks the chain and records the final hash as the root. `seal --key FILE` additionally writes an HMAC-SHA256 over the seal's own body, so a case rewritten by someone without the key is a finding rather than a self-consistent forgery.
4. **Verify.** `verify` re-hashes every artefact, re-walks the chain from the genesis hash, compares the end against the seal, and lists any file in the folder the manifest does not record - which is also what a copy interrupted mid-add looks like: a file in `artefacts/` with no manifest line is `DSV-003`, not a crash. Every finding names the artefact, the entry and what was expected.
5. **Report.** `--json` for machines, `--report FILE` to keep it, `--fail-on high` to make a CI step fail on a serious finding.
6. **Export.** `report --format misp` writes a MISP event: one `sha256` attribute per artefact plus one text attribute carrying the case id, root, count and verdict.
7. **Measure.** `measure.py` builds a case from `bench/corpus/`, seals it, runs six tamper scenarios in separate copies, and writes the numbers below.

A real run, on two files that ship with this repository:

```console
$ dastavej init case --case-id 2026-014 --examiner "Samrudh Dwivedula"
$ dastavej add case bench/corpus/hosts bench/corpus/GPL-3
$ dastavej seal case
$ dastavej verify case
verdict: intact  artefacts 2  findings 0
seal root: 284c342b29dad5ad58257d656d10c6f0598ac59a0ca57d869dd7b88795f663d6
report sha256: c99468ac1744a2a0d9156d49f2854b5c3d8bc934c64b0b38eed36ca6e6fa4161

$ printf 'x' >> case/artefacts/0001_hosts
$ dastavej verify case --fail-on high
[CRITICAL] DSV-001  Artefact content changed since intake
  0001_hosts: 0001_hosts now hashes to a0c142cfe45d921c, recorded 8b534a669407de68; it is also 41 bytes, recorded 40
verdict: altered  artefacts 2  findings 1
$ echo $?
1
```

The two artefact hashes are what `bench/corpus/hosts` and its one-byte-longer copy hash to, so
they are the same on your machine. The seal root and the report sha256 are not: the manifest
records the time each file was added, so a case sealed at another minute has another root.
`scripts/check_readme_example.py` runs this block on every push and fails if the words or the
two artefact hashes stop being the ones the tool prints.

### Commit identity

Every commit in this repository is authored and committed by its owner, Venkata Satya Samrudh
Dwivedula <samrudhdwivedula12@gmail.com>, and `scripts/check_commit_identity.py` reads both lines
of every commit to say so. A fresh clone carries no identity of its own and falls back to whatever
the machine has, which is how a commit can come out under another name; set it in the clone before
the first commit:

```bash
git config user.name "Venkata Satya Samrudh Dwivedula"
git config user.email "samrudhdwivedula12@gmail.com"
git log -1 --format='%an <%ae> / %cn <%ce>'   # read back the commit's own lines
```

## Install and run

```bash
pip install git+https://github.com/Samrudh2006/dastavej.git
dastavej init cases/2026-014 --case-id 2026-014 --examiner "Samrudh Dwivedula"
dastavej add cases/2026-014 disk.img notes.txt
dastavej add cases/2026-014 --unpack evidence.zip    # the archive and each file in it, each hashed
dastavej seal cases/2026-014 --key examiner.key
dastavej verify cases/2026-014 --key examiner.key --json --report report.json --fail-on high
```

Standard library only, Python 3.10 or newer, no dependencies. Without installing, `python3 dastavej.py <command>` does the same thing.

### Measured

Every figure below is also published in `results/figures.json`, one entry per number with the file it lives in and the key inside it, generated by `scripts/render_figures.py` and checked by it on every run (`--check` recomputes each value and fails on a disagreement). A reader, or a page citing this tool, can read that file at HEAD and compare; the commit is provenance, not the gate.

From `results/measurement.json`, produced by `measure.py` over the committed corpus in `bench/corpus/`. `scripts/check_measurement.py` re-runs the measurement and fails when any structural figure here stops matching, so these numbers cannot quietly rot.

<!-- measured:start -->
| Figure | Value | Read from | How it is produced |
| --- | --- | --- | --- |
| Checks in the finding table | 11 | `results/measurement.json` -> `checks` | len(dastavej.FINDINGS), recorded by measure.py; the page and the README are held to it by scripts/check_page_figures.py and check_tab_check_count.py |
| Artefacts in the measured case | 9 | `results/measurement.json` -> `intake.artefacts` | every file in bench/corpus/, intaked by measure.py |
| Bytes sealed | 1,270,643 | `results/measurement.json` -> `intake.bytes` | sum of the committed corpus files |
| Tamper scenarios | 6 | `results/measurement.json` -> `tampering.scenarios` | each in its own copy of the sealed case, so one tamper cannot hide behind another |
| Tamper scenarios caught | 6 | `results/measurement.json` -> `tampering.detected` | of the scenarios above; a miss here would be a check that does not fire |
| MISP attributes | 10 | `results/measurement.json` -> `interop.misp_attributes` | from the case exported as a MISP event |
| Re-verify of the sealed case | 19 | `results/measurement.json` -> `clean.seconds` | time.time() around verify on the recorded run; a timing, not a structural claim |
| Guard floor | 56 | `scripts/check_all.json` -> `guard_floor` | how many checks have to run for a green build to mean anything; GUARDS.md states the same number and check_guard_count.py holds the two together |
| Test functions | 107 | `README.md` | counted from tests/test_*.py by scripts/check_readme_claims.py, which also writes the badge, the alt text and the spoken count in one step |
| Peak resident set, CLI over the case | 18.6 MB | `FACTS.md` | the quoted run of scripts/check_cli_memory.py on a 200 MB artefact; runs print 18.4-19.4 MB, so the range is the claim and the guard holds a 5 MB tolerance around 18.6 |
| Case size both memory figures were measured on | 200 MB | `FACTS.md` | one 200 MB artefact, built by scripts/check_cli_memory.py and check_big_case.mjs; the hash is not written down because it changes each run |
| Browser heap for the same case | 202 MB | `FACTS.md` | JS heap in the tab for the 200 MB case, from the recorded big-case run |
<!-- measured:end -->

<img src="https://raw.githubusercontent.com/Samrudh2006/dastavej/main/docs/img/dastavej-case-chart.png" alt="The measured case, nine files by size, from results/measurement.json" width="720">

The case itself, file by file. The chart is drawn from `intake.files` and `intake.bytes` in `results/measurement.json`; the sizes are the committed corpus files, which is why the total is a constant rather than a reading of this machine.

### Limits

- **An archive is unpacked; a disk image is added, not read.** `add --unpack` takes a zip or a tar, intakes the archive itself as an artefact and then each file inside it under its own name, so every file has its own hash in the chain and the archive it came from is sealed beside them. It refuses a member whose path leaves the folder (`../x`, an absolute path, a Windows drive), a tar link or device node, an archive that unpacks to more than 200x its own size, and two members with one name - each refusal says which member and why, and nothing is added when one is refused. What it does not do is read inside a disk image: ext4, NTFS and APFS are filesystem parsers, and the same trade as X.509 applies - a parser bug in a tool whose promise is that its hashes are trustworthy is worse than a documented gap. `dastavej add case disk.img` adds the image as one artefact, hashed whole.

- **An unsigned seal is an unkeyed hash.** It catches accidental change and an edit that does not rewrite the whole case. On its own it does not stop someone who rewrites every artefact, the manifest and the seal together. `seal --key` closes that, at the cost of the next point.
- **An HMAC is symmetric, so the key that verifies can also forge.** `keygen` + `seal --sign-key` close that with an Ed25519 signature over the same seal body, and `verify --public-key` checks it: only the seed can make it, anyone can check it. The implementation is `dastavej_ed25519.py`, standard library only, and it reproduces all four RFC 8032 section 7.1 vectors exactly. It is not audited and not constant-time - the scalar multiply branches on the key bits - so it is for seals and case files, not for signing under an attacker's clock.
- **A signature says who sealed it, not when.** `witness` gets a second key to sign the root and the time it saw, and `verify` checks that signature with the public key the record carries - so the record stands with the witness's seed deleted. It is not a trusted timestamp: the witness's clock is their claim, and the record names its own key, so who holds that key is knowledge from outside the case. An RFC 3161 token is the honest way to get a time neither party chose; verifying one needs X.509 and CMS, so it is not here. A token can still be carried: `dastavej timestamp <case> --token <file.tsr> --tsa <name>` stores one, and `verify` then proves the token file is unchanged and names the root it covers while reporting `DSV-011` - the token itself is unverified, with the `openssl ts -verify` command that checks it. A stored token is never a silent pass.
- **The seal carries a timestamp, by design, and that has two consequences.** Two separate intakes of the same files produce different seal roots - correct, because a chain of custody has to say when intake happened. And the verify report's `report_sha256` moves between runs whenever the seal it covers is re-made; what stays identical is two verifies of *one* case. A guard that excused a moving hash without saying why would be a guard that cannot fail.
- **The MISP export is a summary, not the case.** One `sha256` attribute per artefact, plus one text attribute carrying the case id, root, count and verdict - ten attributes for the nine-artefact measured case, three for the two-artefact web case, so the count follows the case rather than being a property of the export. Anyone who needs the artefacts themselves still needs the case folder.
- **Two different inputs are two different cases, and both are the tool's case.** The first section is the stranger's path: type files in, seal, download. `node scripts/check_seal_path.mjs --url <page>` seals two different sets, downloads each, unzips it and runs `dastavej.py verify` on the folder: the two seal roots and report hashes have to differ, the artefact counts with them, and the page's own check of the same bytes has to print the CLI's `report_sha256` on both. It needs a browser, so it is not in CI.
- **A manifest saved with a UTF-8 BOM is read, not refused.** An editor on Windows can put three bytes in front of the file; the tool drops them before parsing the lines, as the page already did, and the seal's own `manifest_sha256` still reports that the bytes on disk are not the bytes that were sealed (`DSV-006`).
- **CI runs Linux only, and the page footer says Windows and Termux.** Those two are supported by construction - standard library only, no POSIX-only calls beyond file modes - and nothing here has run them: no test in this repository has executed on Windows or Termux, so the footer is a claim about the code rather than a measurement. If it matters, the thing to run is `python3 dastavej.py init/add/seal/verify` there; it is the same four commands the tests use.
- **Three of the one hundred and eighteen tests need the package installed.** They drive the installed CLI and skip with a message when it is not; CI installs it, so they run there.
- **The tab exports the MISP event too.** The file it writes is the one `report --format misp` writes, byte for byte, checked by `node scripts/check_tab_report.mjs` on three cases: 1,196 bytes for `bench/web-case`, 919 for a case whose names are not ASCII, and 1,144 for a case whose case id is a list rather than a string.
- **The report prints the chain, not only the verdict.** For a case you hand the tab, the report carries the manifest's own six columns for every entry - seq, artefact, bytes, sha256, prev, entry hash - so the link the page claims ("each entry carries the hash of the one before it") is walkable instead of asserted, and a reader can see row 2's `prev` is row 1's `entry_hash`. Twenty rows, then a button naming the rest and showing every entry when pressed, so a 150-artefact case cannot bury the verdict and entry 21 is one press away rather than a number. Beside the root the report prints the manifest's own sha256 with whether it is the hash the seal covers, so the one value a printed seal can be checked against is on the page. The report also prints the seal's own count and the time it was sealed, and every one of the eleven check codes as a chip with the ones that fired marked, so "eleven checks" is a list a reader can see rather than a number they are told. The report also says what a download will contain before you download it: the MISP event's attribute types with counts and its total, built from the same function the export writes. A witness record prints who signed, when, and the first 16 hex of the key that signed, so a reader given a key out of band can match it to the record; a carried timestamp token prints the TSA, the time it was stored and the sha256 of the bytes the reader handed over, which is the hash `timestamp.json` names - the one thing this page can prove about a token it cannot verify. Held to the manifest bytes, the seal's own fields and the check registry by `node scripts/check_tab_report.mjs`.
- **What a phone pays for the page, measured.** At 390 px with a 4x CPU throttle and a 1.6 Mbps link, three runs with a cold cache each: the empty page paints its largest element at 320 ms (284-488) and loads in 360 ms, 10 requests, 81 KB, no layout shift and no long task. Hand it the sample case and the report is printed 369 ms (350-413) after navigation. Measured on the served page on 30 December 2026. What a phone pays for is the hero drawing, the single kilobyte between the page before the figure and the 81 KB here: `hero.js` is not among the ten requests, because a loader adds it only when the viewport is at least 641 px wide and the canvas never initialises at 390 - downloading it anyway cost 11 requests, 84 KB, 509 ms to load and one 61 ms task, for a script that returned immediately. Before the figure the same measurement read 300 ms (244-440), 323 ms to load, 10 requests, 80 KB, a report at 257 ms and no long task. Three runs on one machine is a measurement, not a distribution - quote the range with those conditions or do not quote it. `node scripts/check_phone_perf.mjs --url <page>` measures it and fails on a page that takes seconds to print a two-file case or that shifts while it does; it runs in CI's page job, so a regression of that size is a red build rather than a note.
- **The tab's report is the tool's report at 200 MB too.** One 200 MB artefact, sealed by the CLI and dropped into the page: the same `report_sha256` on both sides, 248-392 ms re-hashing, 565-947 ms from drop to report, 202 MB of heap (four runs, 28 December 2026; the timings move with the machine, and the hash changes each run because the case the script builds carries its own timestamp). `node scripts/check_big_case.mjs --url <page>` measures it; it needs a browser, so it is not in CI.
- **The tab's 250 MB cap names what it did not add.** The page says that, sealing your own files, the tab takes up to 200 files and 250 MB at a time (the check section takes more: a 201-artefact case verifies there intact, measured 29 December); the file count is measured by the harness and the byte cap by `node scripts/check_size_cap.mjs --url <page>`, which drops two 126 MiB files on the seal section. The first is taken, the second is refused by name - `past-cap-two.bin (the case would go past 250.00 MB)` - and the case line reads `1 artefact · 126.00 MB`, so the reader sees a case that is short rather than sealing one that quietly lost their evidence. It needs a browser, so it is not in CI.
- **A signing key can be made in the tab, and the case it seals verifies on the command line.** WebCrypto will not export an Ed25519 seed as raw bytes, but its PKCS#8 form is a 16-byte header and the 32-byte seed - the same file `keygen` writes and `seal --sign-key` reads - so the page takes the last 32 bytes, downloads them as `dastavej-key.seed`, and prints the public key. A case sealed with it verifies with `verify --public-key` and reports unverified without one, checked end to end by `node scripts/check_tab_report.mjs`. The page says what it cannot do: a browser download cannot set the 0600 mode `keygen` does, and a lost seed means the case can still be verified but never re-signed.
- **The tab checks an Ed25519 seal too, in the browser.** Paste the public key the seal carries into the key field and the tab verifies the signature over the seal's own body through WebCrypto, the same bytes and the same three sentences the tool prints: a different scheme, a different key, or a signature that does not hold. The report matches the tool's in all three states - key supplied (`verified`), no key (`unverified`), wrong key (`DSV-009`, the seal was signed by a different key) - so `report_sha256` still equals the CLI's with `--public-key`. A key is still an anchor a reader has to get from outside the case: the seal naming its own key proves the body was signed by that key, not who holds it.
- **The tab runs all eleven checks over a case you hand it, and fewer over a case it seals.** Content changed, artefact missing, unrecorded file, chain broken, seal mismatch, manifest bytes, order, unsealed, signature, a witness record when the folder carries one (Ed25519 through WebCrypto), and a carried RFC 3161 token - which it reports as unverified rather than checking, because a token needs X.509 and CMS. The tab verifies a witness record and can make one: it generates an Ed25519 key in the tab, signs the root it just checked, and hands back `witness.json` in the tool's shape, which `dastavej.py verify` reports as verified - the key stays in the tab and the record carries its public key, so the tool checks it without trusting the page. A case it seals itself has no unsealed state and no order to be wrong about, so the checks that cannot apply are not pretended. What the tab cannot do either way: prove the files you gave it are the files on your disk - it hashes what it is handed. `bench/web-case/`, `bench/web-case-signed/` and `bench/web-case-witnessed/` are cases sealed by the page and verified by the CLI, and `scripts/check_web_case.py` re-checks all three on every push, signature and witness record included.

**How each of these is checked.** A limit nobody tests is a sentence, so each one names the thing
that makes it true: a test function in `tests/`, a guard under `scripts/`, or a page script that
drives the served page. `scripts/check_limits_backed.py` fails if a name here stops existing, and it
prints how many limits have no holder yet.

| Limit | Held by |
|---|---|
| An archive is unpacked; a disk image is added, not read | `test_a_zip_is_intaked_and_every_member_gets_its_own_hash`, `test_a_member_that_climbs_out_is_refused_and_nothing_is_added`, `test_a_tar_member_that_is_a_link_is_refused`, `test_two_members_with_one_name_are_refused_rather_than_overwritten`, `test_a_file_that_is_not_an_archive_is_named_not_unpacked` |
| An unsigned seal is an unkeyed hash | `test_a_rewritten_manifest_line_is_caught`, `test_rewriting_the_seal_root_breaks_the_signature` |
| An HMAC is symmetric, so the key that verifies can also forge | `test_every_vector_signs_and_verifies`, `test_the_vectors_are_all_there`, `test_a_seal_signed_with_a_seed_verifies_with_the_public_key`, `test_anyone_with_the_public_key_can_check_it` |
| A signature says who sealed it, not when | `test_the_witness_signs_the_root_and_not_the_manifest`, `test_a_stored_token_is_reported_unverified_and_names_its_root`, `test_a_token_changed_after_it_was_stored_is_a_finding` |
| The seal carries a timestamp, by design, and that has two consequences | `test_the_same_files_sealed_twice_are_two_cases_and_one_case_verifies_to_one_hash` |
| The MISP export is a summary, not the case | `scripts/check_tab_report.mjs` |
| Two different inputs are two different cases, and both are the tool's case | `scripts/check_seal_path.mjs` |
| A manifest saved with a UTF-8 BOM is read, not refused | `test_a_bom_is_read_away_and_the_bytes_are_still_checked`, `test_init_does_not_call_a_manifest_with_a_bom_foreign` |
| CI runs Linux only, and the page footer says Windows and Termux | `untested - a run of init/add/seal/verify on Windows and on Termux, recorded with its date; until then this is a claim about the code, not a measurement` |
| Three of the one hundred and eighteen tests need the package installed | `scripts/check_no_skips.py` |
| The tab exports the MISP event too | `scripts/check_tab_report.mjs` |
| The report prints the chain, not only the verdict | `scripts/check_tab_report.mjs` |
| What a phone pays for the page, measured | `scripts/check_phone_perf.mjs` |
| The tab's report is the tool's report at 200 MB too | `scripts/check_big_case.mjs` |
| The tab's 250 MB cap names what it did not add | `scripts/check_size_cap.mjs` |
| A signing key can be made in the tab, and the case it seals verifies on the command line | `scripts/check_tab_report.mjs` |
| The tab checks an Ed25519 seal too, in the browser | `scripts/check_tab_report.mjs` |
| The tab runs all eleven checks over a case you hand it, and fewer over a case it seals | `scripts/check_tab_report.mjs`, `scripts/check_web_case.py` |

### Guards

`python3 scripts/check_all.py` runs every check in this repository, and [GUARDS.md](GUARDS.md) holds
the floor that stops one being deleted, the two rules that cost a red build on 28 December 2026, and
which file owns each number the README quotes. The short version:

```
python3 scripts/check_all.py > /tmp/check_all.log 2>&1; echo "exit=$?"; grep -E "PROBLEM|FAIL" /tmp/check_all.log
```

`python3 scripts/check_all.py | tail -3` looks fine and is not: a pipe returns the exit status of
`tail`, so a failing guard reads as success - which is how two red pushes happened here in one night.
And because CI's tests job runs `install`, `tests`, then `check_measurement.py` in that order, a
failure in the tests step skips the measurement step: the number of failures you can see is a lower
bound, not the count. The local run is not the CI run either - `tests/test_cli.py` skips without the
installed console script, and a skip reports as success, so `scripts/check_no_skips.py` fails on one.

### Layout

```
dastavej.py            the tool: init, add, seal, witness, verify, report, keygen
dastavej_ed25519.py    Ed25519 (RFC 8032), standard library only
demo.js                the in-tab implementation used by the page
measure.py             produces results/measurement.json from bench/corpus
bench/corpus/          the files the measurement seals
bench/web-case/        a case sealed in a browser tab, verified by the CLI in CI
bench/web-case-signed/ the same, sealed with a passphrase, checked with its key
bench/web-case-witnessed/ the unsigned case plus a witness record, signed by its committed seed
results/               measurement.json, misp-event.json, sample-verify.json, figures.json
tests/                 chain, CLI, signature and edge-case tests, plus the demo-code guard
scripts/check_all.py   every guard in one command
index.html, FACTS.md   the live page, and the method behind every number
```

MIT licence. Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).

### Roadmap

- [partial] An RFC 3161 timestamp token, so the seal's time comes from a party that stakes its reputation on it. Landed: the witness co-signature it puts first, and the token's storage half - `timestamp` stores a token a reader obtained, and `DSV-011` reports it as carried and unverified with the root it covers and the `openssl ts -verify` command that checks it, so a stored token is never a silent pass. Left: requesting a token from a TSA in-process and verifying one, which needs X.509 and CMS; an optional verifier that says "no TSA verifier installed" is the only honest way to ship a check the standard library cannot do. Design note: [docs/timestamp-anchoring.md](docs/timestamp-anchoring.md).
