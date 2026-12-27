# dastavej

**[Live page: samrudh2006.github.io/dastavej](https://samrudh2006.github.io/dastavej/)** &nbsp;·&nbsp; runs in the browser, no install, no account, no key

Measured: **9 real artefacts, 1,270,643 bytes** intaked and sealed, and the seal re-checks.


A case evidence packer with a chain of custody that can be checked.

Live: **https://samrudh2006.github.io/dastavej/** · Install: `pip install git+https://github.com/Samrudh2006/dastavej.git` · CLI: `dastavej verify cases/2026-014`

Intake hashes every artefact, records it in an append-only manifest where each entry carries the hash of the entry
before it, and seals the set with one root hash. Verification re-hashes the files, re-walks the chain and compares both
to the seal, so it reports what changed and where.

## Why the chain matters

A `sha256sum` list proves the files matched when the list was made. It does not prove the list is the one you made. If
someone changes an artefact and edits its line in the list, a plain hash check passes. dastavej catches that: the
manifest line is part of a hash chain, and the chain root is sealed, so editing a line breaks the chain and the sealed
manifest bytes no longer match. That is the difference between a hash list and a chain of custody.

| Check | What it catches | Severity |
| --- | --- | --- |
| DSV-001 | Artefact content changed since intake | critical |
| DSV-002 | Artefact missing from the case | critical |
| DSV-003 | File in the case folder the manifest does not record | high |
| DSV-004 | Manifest chain broken (an entry edited, reordered or removed) | critical |
| DSV-005 | Seal does not match the manifest | critical |
| DSV-006 | Manifest bytes differ from the sealed bytes | critical |
| DSV-007 | Artefact sequence out of order | high |
| DSV-008 | Case is unsealed | low |

## Quick start

```bash
pip install git+https://github.com/Samrudh2006/dastavej.git

dastavej init cases/2026-014 --case-id 2026-014 --examiner "Samrudh Dwivedula"
dastavej add cases/2026-014 disk.img notes.txt
dastavej seal cases/2026-014
dastavej verify cases/2026-014
dastavej verify cases/2026-014 --json --report report.json --fail-on high
dastavej report cases/2026-014 --format misp --out misp.json
```

Standard library only, Python 3.10+. Windows, Linux, Termux. Artefacts are copied into the case folder, so the case
holds its own evidence; the manifest records where each one came from.

## Measured

From `results/measurement.json`, produced by `measure.py` (method and reproduction in [FACTS.md](FACTS.md)):

- **9 real artefacts, 1,270,643 bytes** intaked and sealed, from a corpus committed at `bench/corpus/`.
- **0 findings** on the untouched case, and the same report hash on a second run.
- **5 of 5 tamper scenarios detected**, each with the finding that names the right thing: a changed byte, a deleted
  artefact, an unrecorded file, an artefact changed with its manifest line rewritten to match, and a truncated manifest.
- Verification of the 1.3 MB case takes **1.2 ms**.
- The case exports to a MISP event with **10 attributes** that parses back.

## Limits

- It proves the case folder was not altered after sealing. It does not prove the artefacts were collected correctly.
- An unsigned seal is a hash, not a signature. Anyone who can rewrite the whole case, including the seal, can produce a
  self-consistent forged case. `seal --key FILE` signs the seal with HMAC-SHA256 and `verify --key FILE` checks it
  (DSV-009), which stops a rewrite by anyone who does not hold the key. HMAC is symmetric, so the key that verifies can
  also forge; a public-key signature is the next step and is not in this version.
- Verification trusts the local clock only for display. Nothing in the verdict depends on it.

## Licence

MIT, see [LICENSE](LICENSE). Built by [Samrudh Dwivedula](https://github.com/Samrudh2006).
