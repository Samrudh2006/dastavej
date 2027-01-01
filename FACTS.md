# Facts

Every number on the page and in the README, with the method and the command that reproduces it.

Run date: 2026-12-27. Machine: Linux x86_64 container, Python 3.10.12, standard library only.

## 1. Intake: 9 artefacts, 1,270,643 bytes

`measure.py` creates a case, intakes nine real files, and seals it. The files are committed under
`bench/corpus/`, copied verbatim from a Linux host, so the total is fixed: it does not move when this
repository's own README or source changes, and it is the same on any machine that runs the measurement.

| File | Size | Why it is in the set |
| --- | --- | --- |
| `ca-certificates.crt` | 167,431 | a CA bundle: many small PEM blocks |
| `dpkg.log` | 951,276 | a package-manager log, the bulk of the case |
| `file` | 27,200 | an ELF binary |
| `GPL-3` | 35,147 | a licence text |
| `hosts` | 40 | a small configuration file |
| `mime.types` | 72,029 | a long tab-separated table |
| `passwd` | 1,775 | a small system file |
| `protocols` | 2,932 | a short table |
| `services` | 12,813 | a medium table |

Total 1,270,643 bytes across 9 artefacts. Each is copied into `case/artefacts/` and hashed with SHA-256.
`results/measurement.json` records the same total, and `scripts/check_measurement.py` fails if a fresh run
disagrees with it.

### Two behaviours that look like bugs and are not

**A zero-byte file is accepted.** An empty artefact is still an artefact: it gets a sequence number,
a manifest entry and the hash of nothing (`e3b0c442…`), and a case holding one verifies. Refusing it
would be a tool deciding which evidence counts.

**Sealing an already-sealed case is allowed, and it re-seals.** `seal` recomputes the root from the
manifest and writes a new `sealed_at`; on an unchanged manifest the root is the same and the time
moves (measured 29 December 2026: root `45506f2520d0f83c…` twice, one second apart). It is the
command to run after adding a file, and `add` on a sealed case says so: "the case was already
sealed, so the seal no longer covers this manifest: run seal again".

### A key file is the passphrase's exact bytes

`seal --key` and `verify --key` read the file's bytes as the passphrase, with nothing stripped. A
file written with `echo 'the passphrase' > key` ends with a newline, so it is a different passphrase
from the same text written with `printf '%s' 'the passphrase' > key`, and a seal made with one comes
back `DSV-009 Seal signature missing or wrong` under the other. That finding is true, so the tool
does not soften it: it prints the finding and, when the key it was given ends with a newline, one
line on stderr saying that is the likely cause and how to write the key without one. The page's
passphrase box has no newline, so a case sealed there needs a key file written with `printf`, not
`echo`. `tests/test_signature.py` holds both halves: the hint appears for an `echo`-written key and
not for an exact one.

## 2. Clean verification: 0 findings, same hash twice

`python3 dastavej.py verify work/case` on the untouched case reports `verdict: intact`, 0 findings, and the report
hash is identical on a second run. Verification of the 1.3 MB case took **0.0193 s** (19 ms) in the run recorded
in `results/measurement.json`, measured with `time.time()` around the `dastavej.verify` call in `measure.py`. That
is a timing, not a structural claim: it moves with the machine and with a cold or warm page cache, which is why the
page renders it from that file rather than printing a fixed figure, and why the number here is the recorded run's
and not a promise.

## 3. Tampering: 6 of 6 detected

Each scenario runs in its own copy of the sealed case, so one tamper cannot mask another.

| Scenario | What was done | Expected | Found | Detected |
| --- | --- | --- | --- | --- |
| `changed_byte` | first byte of the first artefact flipped | DSV-001 | DSV-001 | yes |
| `deleted_artefact` | first artefact removed | DSV-002 | DSV-002 | yes |
| `unrecorded_file` | `9999_extra.txt` dropped into the case folder | DSV-003 | DSV-003 | yes |
| `rewritten_manifest` | artefact appended to, then its manifest line rewritten with the new hash and a recomputed entry hash | DSV-004 | DSV-004, DSV-006 | yes |
| `truncated_manifest` | last manifest line removed | DSV-006 | DSV-003, DSV-005, DSV-006 | yes |

The fourth row is the one that matters. A plain `sha256sum` list would pass that case, because the file and its line
agree. dastavej catches it twice: the rewritten entry no longer links to the entry before it (DSV-004), and the
manifest bytes are not the bytes that were sealed (DSV-006).

The fifth row produces three findings because dropping the last entry also leaves an artefact unrecorded (DSV-003) and
changes the artefact count the seal records (DSV-005), as well as changing the manifest bytes (DSV-006). The check the
scenario expected is present; the extras are the same tamper seen from other angles.

## 4. Interop: MISP event, 10 attributes on the measured case

`python3 dastavej.py report work/case --format misp --out results/misp-event.json` writes one `sha256` attribute per
artefact plus one text attribute carrying the case id, seal root, count and verdict. The export is parsed back and the
attribute list checked before it is counted.

## 5. Determinism

The verify report contains no clock and no run id, and its keys are sorted; `report_sha256` is the SHA-256 of the
canonical JSON. Two consecutive verifies of the same case produce the same hash, which `measure.py` asserts.

The manifest and seal do contain timestamps, by design: a chain of custody needs to say when intake happened. That
means two *separate* intake runs of the same files produce different seal roots, and that is correct, not a defect.

## 5b. The sha256sum comparison, measured

The README's claim is that a plain hash list passes the case this tool exists for. Measured on
29 December 2026, one file, four steps:

| What the forger does | `sha256sum -c` | `dastavej verify` |
| --- | --- | --- |
| changes the file | `WARNING: 1 computed checksum did NOT match` | `DSV-001`, naming the artefact and both hashes |
| changes the file and edits its line in the list | `report.txt: OK` - the forgery passes | the list has no chain to break |
| changes the file and rewrites the manifest's `sha256` to match | - | `DSV-004` "entry 1 hash does not match its own content", and `DSV-006` |
| also recomputes the entry hash | - | `DSV-005` "seal root does not match the last manifest entry", and `DSV-006` |

The third and fourth rows are the chain doing its work: an entry's hash covers the entry's own
fields and the hash of the entry before it, and the seal covers the last entry and the manifest's
bytes, so a forger has to reproduce a hash they cannot compute without the values they are changing.
The unsigned case still has an end point - see the limits: someone who rebuilds the whole case and
seals it again produces a case that verifies intact, which is what a signature is for.

## 6. What this does not prove

An unsigned seal is an unkeyed hash. It detects accidental change and it detects an edit that does not rewrite the whole
case, but on its own it does not stop someone who rewrites every artefact, the manifest and the seal together.

`seal --key FILE` closes that: the seal carries an HMAC-SHA256 over its own body, computed with a key the examiner holds,
and `verify --key FILE` recomputes it. A seal whose signature does not verify, or that carries no signature when a key is
supplied, is reported as **DSV-009**. Five tests cover it in `tests/test_signature.py`: a signed seal verifies, the wrong
key is a finding, an unsigned seal is a finding when a key is supplied, rewriting the seal root breaks the signature, and
a verify run without a key reports the signature as unverified rather than passing it.

What it still does not prove: HMAC is symmetric, so the key that verifies can also forge. `keygen` and
`seal --sign-key` close that: the seal can carry an Ed25519 signature (RFC 8032) over the same body, and
`verify --public-key` checks it, so a third party can check the seal without holding anything of the
examiner's - only the seed can make it. The implementation is `dastavej_ed25519.py`, standard library
only, and it reproduces all four of the RFC's section 7.1 vectors exactly (public key, signature bytes,
verification, rejection of a changed message), which is what makes it the algorithm rather than an
algorithm.

What it still does not prove, even signed: the Ed25519 code is not audited and not constant-time - the
scalar multiply branches on the key bits - so it is for seals and case files, not for signing under an
attacker's clock. And a signature says who sealed it, not when: `sealed_at` is the examiner's own claim,
and signing it does not make the time independent of them.

`witness` closes part of that. A second key signs the root and the time it saw, in `witness.json`:

```json
{"case_id": "...", "root": "<the root they saw>", "seen_at": "...", "witness": "<their name>",
 "public_key": "<their Ed25519 key, hex>", "signature": "<Ed25519 over the canonical first four fields>"}
```

`verify` checks it with the public key the record carries, so the record verifies with nothing of the
witness's but their public key, after their seed is deleted - which is what the test does. A record that
names another root, another case, or that was edited after signing is **DSV-010**, and a case with no
record says nothing about a witness rather than passing one.

The report carries the answer, not only the verdict: `witness` is `{status, witness, seen_at}`, the same
three fields from the tool and from the tab, so a report says whose word it is and for what time without
the reader going back to the file. An invalid record's name is printed as a claim - "invalid (claims
second key generated for the test, ...)" - because what failed is the signature, not the person it names.

What it does not prove: the witness's own clock is still their claim, and the record names its own key, so
a record minted with a fresh key verifies too - which person holds a key is knowledge from outside the
case. It is two parties on one root instead of one: stronger than the examiner alone, weaker than a TSA. A key held by
whoever sealed the case is not a second party, though: it shows the record can carry a witness, not that anyone
else checked. The cases in `bench/` are witnessed that way, and the page says so.
`docs/timestamp-anchoring.md` has the RFC 3161 option and why it is not here: verifying a token needs
X.509 and CMS, and a hand-written parser that says "verified" wrongly is worse than no timestamp.

## 7. The tab and the tool agree

A page that seals your files in the browser is making a claim until the tool
accepts the result. `bench/web-case/` is a case the page produced in Chrome 159
(headless, 1280x900), unzipped exactly as the page wrote it and committed
without being touched: two artefacts, 115 bytes, `case.json`, `manifest.jsonl`,
`seal.json`.

- `python3 dastavej.py verify bench/web-case` reports **verdict intact, 0
  findings**, root `45506f2520d0f83c252f80be936b0d071efa72250cf806ff48556df30df4160b`.
- The entries carry exactly the keys `dastavej.cmd_add` writes: `seq`,
  `artefact`, `source`, `sha256`, `size`, `added_at`, `prev`, `entry_hash`. The
  canonical JSON is the tool's, so an entry hashes the same on both sides.
- The seal's `manifest_sha256` is the SHA-256 of the committed
  `manifest.jsonl`, so the browser seals the manifest bytes the way `seal` does.
- `bench/web-case-signed/` is a second case, sealed with a passphrase typed
  into the page. The page writes the same `signature` block `seal --key` writes:
  HMAC-SHA256 over the canonical seal body, plus `key_id`. `verify --key
  bench/web-case-signed.key` reports **seal signature: verified**; a wrong key
  reports `DSV-009`. The passphrase never leaves the tab, and the committed key
  file is the test key for that fixture.
- The unsigned case carries **no signature**, which is what the page does when
  no passphrase is given. `verify` without `--key` says the signature is
  unverified rather than passing it.
- `scripts/check_web_case.py` re-runs all of the above on every push: both
  cases, the entry keys, the manifest hash, the signature with the right key and
  `DSV-009` with a wrong one, and one changed byte in a copy of the unsigned
  case that must come back as `DSV-001`.

Measured in the tab with `performance.now()` around the seal and around the
verify walk, on this machine, on 28 December 2026 - and re-measured on 29 December at 1.0 ms
and 0.9 ms for the 124-byte case and 9.3 ms and 11 ms for an 8 MB one, so the rows below are
one run's numbers, not a floor:

| Case | Seal | Verify |
| --- | --- | --- |
| two small files, 124 bytes | 1 ms | 2 ms |
| one file, 8.00 MB | 11 ms | 13 ms |
| eight files, 8.00 MB in total | 11 ms | 13 ms |

Those are timings: they move with the machine and with a cold or warm page
cache, which is why they are not in `results/measurement.json` and are not
asserted by any guard.

The root needs the same care, because "the same input produces the same root" is true in one
sense and false in the other, and both were measured on 29 December 2026. Re-sealing the same
case folder gives the same root (`45506f2520d0f83c…` twice, one second apart, with a different
`sealed_at` each time), and two verifies of one case give the same `report_sha256`
(`e46b509f16b12822…` twice). But intaking the same two files again gives a different root
(`6cc420fc285aaa7a…` and `37d48defce361fe6…`), because the manifest records when each file was
added and where it came from - which is the point of a chain of custody, and is why the README's
limits say two intakes are two cases.

### The one-click path runs the same check

**Use now** loads `bench/web-case` into the tab's check section and verifies it, so the report a visitor gets without
owning any case is `report_sha256 e46b509f16b12822…`: the hash `python3 dastavej.py verify bench/web-case --json`
prints on the same folder. **Use now: change one byte** loads that case, changes byte 1 of `0001_notes.txt` and checks
it again: `DSV-001` naming that file, report `f59d56d9f65ea1a7…`, which is the CLI's hash for the folder with that one
byte changed. Both buttons are clicked by `scripts/check_tab_report.mjs` against the live page and compared with the
CLI, so neither number can drift from the tool.

`?run=1` is the same check with no button at all: the page loads the shipped case and verifies it on arrival, and the
harness navigates to that URL and requires a verdict and a hash without clicking anything. The header's **use now**
points at it, because an anchor (`#try`) scrolled the page and left the reader to find the button that runs: two
presses where the rest of the set takes one. `scripts/check_page_links.py` fails on an anchor there.

The same two functions sit in the hero card and in the workbench below it, where a loaded case can be changed and put
back (`Change one byte`, `Put it back`) with the report held in view, so the page is somewhere to work rather than a
run once and reload.

### Every figure is a file a reader can open at HEAD

`results/figures.json` carries every number this tool publishes with the file it lives in and the key
inside it: nine entries, eight derivable from `results/measurement.json` or `scripts/check_all.json`
and one (`Test functions`) marked `"derivable": false` because the suite owns it and the README
carries it. `scripts/render_figures.py --check` recomputes each value and fails on a disagreement -
proved by publishing 12 for a count of 11: "figures: 'Checks in the finding table' publishes 12;
results/measurement.json says 11", exit 1. The point is that a citation reads this file at HEAD, so
a commit is provenance rather than a gate.

### An archive is intaked, a disk image is not read

`add --unpack evidence.zip` intakes the archive as an artefact and then each member under its own
name, in that order, so the evidence as it arrived is sealed beside the files it carried and every
file has its own hash. A member whose path leaves the unpack folder, a tar link or device, an
archive that expands past 200x its size, and two members with one name are refused by name, with
nothing added: `tests/test_edge_cases.py::TestUnpackArchive` holds all four, and the archive case is
verified intact after sealing. A disk image is added whole, not read: ext4/NTFS/APFS parsing is a
dependency this tool does not take, and the reason is the same one that keeps X.509 out.

### The page can also close the loop in one click: **Check this case** builds the case the reader just
sealed into a zip in memory, opens it with the same zip reader, and hands it to the check section
with the passphrase, so the signature check runs too. `scripts/check_tab_report.mjs` downloads the
same case, unzips it, and requires the CLI on that folder with that key to print the hash the check
section shows.

The tab's report is the tool's report

The page also checks a case the reader already has: drop a folder's
`manifest.jsonl`, `seal.json`, `case.json` and artefacts, and it runs the same
verify. The report body is the tool's - the same findings, the same wording, the
same sort - so `report_sha256` is comparable between the two:

| Case | Page | `dastavej.py verify --json` |
| --- | --- | --- |
| `bench/web-case`, no key | `e46b509f16b12822…` | `e46b509f16b12822…` |
| `bench/web-case-signed`, its key | `20d11700e8d0cc70…` | `20d11700e8d0cc70…` |
| `bench/web-case-signed`, a wrong key | `a327a0c9a11066b6…` | `a327a0c9a11066b6…` |
| `bench/web-case-witnessed`, no key | `9b5e1b438350fa7a…` | `9b5e1b438350fa7a…` |
| the same, `seen_at` rewritten | DSV-010 | DSV-010 |

The hashes moved when the tool went to 1.1.0 and again at 1.2.0, because the report body carries the
version; they moved on both sides at once, which is the property the comparison exists to show. The
witnessed case is the unsigned case plus a `witness.json` signed by `bench/web-case-witnessed.seed`: the
page verifies that signature with WebCrypto Ed25519, and the row for the rewritten `seen_at` is the check
that it can fail.

One case there is not a fixture the tool made: `bench/nested-name` records an artefact as
`0001_sub/x.txt` with the file at `artefacts/0001_sub/x.txt`. dastavej never writes a name
with a directory in it, but another tool could, and the page has to match the file it is
handed to that entry by name and reach the same report - it does, `6627cd44...` on both
sides. Without that case the two implementations could part company on a folder neither
of them displays the same way.

`node scripts/check_tab_report.mjs --url <page>` runs both sides and compares the
five hashes, and then compares the MISP event the page exports with the one
`report --format misp` writes for `bench/web-case`: **1,196 bytes, identical**. The
same comparison runs on two more cases, each in its own browser target, because
the inputs that break it are not the ASCII one: `bench/web-case-unicode` (a case id
and artefact name outside ASCII) is **919 bytes, identical**, and a copy of the
unsigned case whose `case.json` carries a list where the case id belongs is
**1,144 bytes, identical** - that one exercises the type-naming path both sides
need, since a Python repr there would differ from the page's `String()`.
That export carries one `sha256` attribute per artefact plus one text attribute
with the case id, root, count and verdict, in the tool's key order, which is why
the files match rather than merely mean the same thing. Run against the deployed
page on 2026-12-28, all twenty assertions passed, plus one more that seals a pasted
artefact in the tab, takes the zip the page's own download button writes, extracts it
and runs `dastavej.py verify` on it: the root the CLI prints has to be the root the page
printed, and the case has to come back intact. That is the round trip a reader does, and
it is the only check that takes what the page writes out rather than handing it files it
already had. The same block types a passphrase into the tab before sealing, so the case comes back with an
HMAC-SHA256 seal, and runs `verify --key` on it twice: with the passphrase, where the signature
has to read verified, and with a wrong one, where it has to produce DSV-009. The passphrase never
leaves the tab, so the only proof that it was used correctly is a CLI on the other side of a
download accepting the signature.

It also drops `bench/web-case` into the check section, waits for the page to print that case's
report hash, clicks Download the report, and compares the file with `dastavej.py verify --json`
byte for byte: 331 bytes on both sides. A reader who keeps the page's report instead of the tool's
gets the tool's file, which is the point of the two implementations agreeing.

The same block then exports that case's MISP event from the tab and compares
it with `report --format misp` on the unzipped folder: 911 bytes, identical. The three
committed cases above exercise the export on cases the page did not make; this one is the
export of a case it did. The script prints the URL it
checked and refuses to run against a page without the case-check controls, because
the first version took its target from a flag that was passed as an environment
variable: it reported success from a local build while the report said the live
page had been tested. It needs a browser, so it is not in CI; run it before a push that
touches `demo.js`. It is the only way to keep two implementations of one
function from drifting apart, and it caught a real drift while it was written: a
missing severity in the page's table changed the body, and so the hash.

### A 200 MB case, where the claim could stop being true

The fixtures above are small. `node scripts/check_big_case.mjs --url <page>` seals
one 200 MB artefact with the CLI, drops the case into the page's check section, and
compares `report_sha256` for the same folder. The bytes are made inside the page,
because shipping 200 MB through the debugger would measure the harness.

Measured against the deployed page on 2026-12-28, four runs: **the same hash on both
sides every time**, 248-392 ms re-hashing the 200 MB artefact, 565-947 ms from drop to
report, JS heap 202 MB. The hash itself is not written down here because it changes
with every run: the case the script builds carries its own timestamp, so the report
differs run to run. What does not change is that the page and the CLI print the same
one, which is the claim. The timings move with the machine for the same reason they
are given as a range. It needs a browser and the CLI, so it is not in CI; run it with
`check_tab_report.mjs` before a push that touches `demo.js`.

The other side of that comparison is the CLI's own memory, measured on 2026-12-28 with
`python3 scripts/check_cli_memory.py`: a 200 MB artefact verified intact with a peak
resident set of 18.6 MB for the whole init-add-seal-verify run, against 202 MB of JS heap in
the tab for the same case. The 18.6 MB is the guard's own printed figure from the run on a
fresh clone of 368c04d at 14:51 IST that day, not a separate measurement: an earlier run on
the same code printed 18.4 MB, and the page now quotes the guard's number so the two cannot
read as two different claims. Runs of the same guard on other machines and days print 18.4,
18.6, 18.8, 18.9 and - after the module grew for `add --unpack` - 19.2, 19.3 and 19.4 MB, so the
honest citation is **18.4-19.4 MB across runs, 18.6 MB on the quoted run**, with `python3 scripts/check_cli_memory.py` as the command that prints the number
on your machine; the guard holds a 5 MB tolerance around the quoted figure and a 100 MB
ceiling, and that tolerance, not the last digit, is what the check enforces. That is the reason the page sends a few hundred megabytes to the
CLI. The guard is in CI and fails if the peak goes over 100 MB, so the shape of the claim -
memory flat in the size of the file - is checked on every push, while the number above is
the one measured on the day. The figure moves with the machine and the allocator; the
allowance is what holds.

### What the page costs a reader

The page makes no promise about speed, so nothing here is a claim it could break. It is the baseline
that makes a later regression visible, measured on 2026-12-29 against the deployed page with headless
Chrome at 1440x900, three runs:

| What | Measured |
| --- | --- |
| the document and its seven subresources | 40,348 bytes transferred, 8 requests |
| DOM nodes | 393 |
| time to first byte | 54-168 ms |
| DOMContentLoaded | 192-369 ms |
| load | 197-371 ms |
| cumulative layout shift | 0.0 |

The byte count and the node count were identical on all three runs; the three timings move with the
network and the machine, which is why they are given as a range and why no guard asserts them. Largest
Contentful Paint is not in the table because headless Chrome does not report it for a page it never
shows - the number would have been a zero that means "not measured", so it is left out rather than
printed as a fast page. `node scripts/check_widths.mjs --url <page>` measures the layout at six widths
and is the one part of this that is guarded.

A path that is not a folder at all is refused by name - `dastavej: no case folder at /tmp/typo`,
exit 2 - rather than answered with DSV-008, and the same for `seal`, `add`, `witness` and `report`,
which used to answer a mistyped path with "nothing to seal" or "seal the case first". Before 2026-12-28 it answered "Case is unsealed, no
seal.json in the case" with verdict altered, which is a true sentence about a folder that is not
there and the wrong thing to tell someone who mistyped a path. `tests/test_missing_folder.py`
holds both halves: a missing folder refuses, an empty folder is still the unsealed case.

`init` also refuses a folder that already holds a file called `manifest.jsonl` it did not
write, before it writes anything, and leaves the folder as it found it: a case built on
somebody else's bytes as its manifest is a case every later command refuses, and `init`
answering `{"created": true}` over it was a success about the wrong object. An empty
`manifest.jsonl` is still a chain and is accepted. `tests/test_foreign_manifest.py` holds
that: refused by name, nothing left behind, the refused file unchanged, and the empty case
still seals and verifies intact.

Nine paths it answers with a sentence rather than a Python stack trace, all of which used to
exit 1 on an uncaught `NotADirectoryError`, `FileNotFoundError`, `IsADirectoryError` or
`PermissionError`: `init` on a path that is a file rather than a folder, `init` or `add` into a
folder it cannot write, `report --out` or `verify --report` into a folder that is not there, a
case whose `seal.json` or `manifest.jsonl` is a directory, an artefact that cannot be read at
verify time, a source file that cannot be copied at add time, and `witness` on a case folder it
cannot write. `keygen` is the same shape, and when the seed lands but its public key does not it
says so and leaves the seed where it is rather than deleting a private key to tidy up. Every write
in the tool goes through one helper that turns the failure into that sentence, so a new write
cannot quietly reintroduce a traceback. Each is refused by name with exit 2; a failed copy leaves no artefact and no manifest
entry behind, and its summary says a file could not be copied rather than that no file was
given. `tests/test_refusals.py` holds them, and holds that the report bytes themselves did
not move.

What the tab cannot do, and does not claim: make a witness record (that needs the
witness's own seed, so `dastavej.py witness` does it), prove that the files you
handed it are the files on your disk (it hashes what it is given), check an
Ed25519-signed seal, which needs the public key rather than a passphrase, or hold a
case larger than the tab's memory: it re-hashes in the page, so a 200 MB case costs
about 200 MB of heap (202 MB measured on 2026-12-28), while `dastavej.py` hashes a
file in 1 MiB blocks and does not have that ceiling. All eleven
checks run over a case folder you hand it - the signature check when the passphrase it was signed
with is given, and an Ed25519 seal reported unverified because that needs the public key; a case it
seals itself has no unsealed state and no order to be wrong about, so seven apply there. It reads a
case folder or a zip of one, the zip opened in the page with the browser's own DecompressionStream, so
the download this page offers is an input the page can check; a zip64, encrypted or unusually
compressed entry is refused by name rather than half-decoded. It does
export the MISP event, and it does report a case as unsealed when the folder has
no `seal.json` - both were wrong in this section until 1.2.0, which is what a
limits paragraph written before the feature is worth.

## 8. Deliberate non-goals

Two things this tool could do and will not, written down so they read as choices
rather than as work nobody reached.

**No hand-written X.509 or CMS, so no token is ever called verified.** A token from
a Time-Stamping Authority is the honest way to get a time neither the examiner nor
the witness chose, and verifying one needs certificate-path validation and CMS
parsing, neither of which is in the standard library. Writing them by hand would
mean a parser whose failure mode is a false **verified**, on the one claim - when
- a chain of custody exists to establish. That trade is refused.

What did land is the part that needs no parser. `dastavej timestamp <case> --token
<file.tsr> --tsa <name>` stores a token a reader obtained from a TSA (the four commands
that request one are in `docs/timestamp-anchoring.md`, under "What shipped instead
of B's verifier"), and
`verify` then reports `DSV-011` every time a token is present: it proves the token
file has not changed since it was stored and names the root the token covers, and
says in the same sentence that the token itself is unchecked, with the `openssl ts
-verify` command that does check it. A stored token is never a silent pass. A case
without one is unaffected.

**No blockchain anchor.** Committing the root in a block inherits Bitcoin's
security story, which is another project's promise to make and needs a calendar
server and a block header to verify against. It is not this tool's to offer.

## 9. The comparison table's other three rows

The page's comparison table sets dastavej beside three commercial tools. The dastavej row is measured in
sections 1 to 7. The other three rows are the vendors' own descriptions of their products, quoted from the
pages linked in the row and read on 2027-01-01. None of them is a measurement of this tool and no guard
re-checks them on every push: they are recorded here so a reader can hold the page's words against the
vendor's, and so a quote cannot change on the page without this file changing with it.

| Tool | What the page quotes | Where it comes from | Read |
| --- | --- | --- | --- |
| Autopsy, Sleuth Kit Labs | "the premier end-to-end open source digital forensics platform" | autopsy.com | 2027-01-01 |
| FTK, Exterro | "combining eDiscovery, Digital Forensics, and Data Governance into a single, defensible platform" | exterro.com | 2027-01-01 |
| OpenText Forensic, formerly EnCase | "industry-leading digital forensic investigation software"; over 36,000 devices; AI-powered image classification; court-ready reports | opentext.com/products/encase-forensic | 2027-01-01 |

Two of those cells were paraphrases inside quotation marks until 1 January 2027: the page wrote "combines
eDiscovery, Digital Forensics, and Data Governance" where Exterro writes "combining ... into a single,
defensible platform", and "36,000+ device profiles" where OpenText writes "over 36,000 devices". A reader who
followed the link found different words. `scripts/check_compare_provenance.py` now fails when a quoted phrase
in that table is not in this file.

## Reproduce

```bash
python3 measure.py                 # the four measured files below
python3 scripts/render_figures.py  # results/figures.json, from the files above
```

`measure.py` writes `results/measurement.json`, `results/misp-event.json`, `results/checks-index.json` and
`results/sample-verify.json`, which are the files the site renders; `scripts/render_figures.py` then writes
`results/figures.json`, the citation file, from them and from `scripts/check_all.json`. This section listed three of
the four measured files until 29 December 2026 - `checks-index.json` was missing, so a reader reproducing the numbers
would have had a modified working tree and no explanation for one of the files in it.
