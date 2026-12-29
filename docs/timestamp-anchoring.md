# Timestamp anchoring: what it needs, and what this tool can honestly do

The roadmap's last item is "timestamp anchoring, so the seal's time can be checked
against something outside the case". This is the decision note for it, written
before any code, because the options differ by an order of magnitude in what they
cost and in what they can actually prove.

## The problem

`seal.json` carries `sealed_at`, written by the examiner's own machine. A
signature says *who* sealed the case; it says nothing about *when*, because the
signer controls the clock. Anyone can seal a case today and set the timestamp to
last year, and the signature will verify.

Anchoring means recording the seal's root somewhere the examiner does not
control, at a time they cannot choose after the fact.

## The options

| Option | What it proves | What it needs | Verifiable offline, no new dependency? |
| --- | --- | --- | --- |
| **A. Publish the root** (send it to a third party, post it, email it) | that someone outside the case saw this root by a date | a human on the other end | no - the proof is the other party's record, not this tool's |
| **B. RFC 3161 timestamp token** from a Time-Stamping Authority | that a TSA signed "this hash existed at this time" | network to a TSA, and a CMS/X.509 parser to check the token | no - X.509 path validation and CMS are not in the standard library |
| **C. OpenTimestamps / blockchain anchor** | that the root was committed in a block by a time | a calendar server to submit, a block header to verify against | no - needs a block header from somewhere, which is network again |
| **D. A witness co-signature** by a second examiner | that another key-holder saw this root at the time they signed | nothing but the Ed25519 code this tool already has | **yes** |

## What this tool will do, and in what order

**D first, because it is the only one that meets the constraint the rest of the
tool holds itself to: standard library only, verifiable offline, no network.**

A witness record is a small file in the case, `witness.json`:

```json
{
  "case_id": "2026-014",
  "root": "<the seal root they saw>",
  "seen_at": "2026-12-28T00:00:00Z",
  "witness": "Samrudh Dwivedula",
  "public_key": "<their Ed25519 public key, hex>",
  "signature": "<Ed25519 over the canonical {case_id, root, seen_at, witness}>"
}
```

`verify` checks it with the public key the record carries and reports a finding
when it does not verify, or when the root it names is not the case's root. That
is a real chain-of-custody step: two independent keys over one root, and anyone
can check both without holding either seed.

What it is **not**: a trusted timestamp. The witness's own clock is still their
claim. It is stronger than the examiner's alone (two parties, one of whom has no
reason to help), and weaker than a TSA (which stakes its reputation on the time).

**B second, and only as an optional path.** An RFC 3161 token is the honest way to
get a time this tool did not choose. It needs a dependency (`cryptography`, or a
hand-written DER/CMS parser). Hand-writing X.509 path validation to avoid a
dependency would be the wrong trade for a tool whose value is that its checks are
trustworthy: a parser bug there would be a false "verified", which is worse than
no timestamp at all. So the shape is: `dastavej anchor <case> --tsa <url>` writes
`seal.tsr`, and `verify` checks it **only when `cryptography` is installed**,
reporting `unverified: no TSA verifier installed` otherwise. The core stays
dependency-free; the optional part says what it is.

**A is what the tool already supports**, because the case folder can be sent
anywhere: an examiner who emails the root to a client has anchored it in the way
that most cases actually use.

**C is out of scope.** It needs a calendar server and a network verifier, and its
security story is Bitcoin's, which is a different project's promise to make.

## The test any implementation has to pass

A feature that claims to anchor a time has to be checked the way the Ed25519 work
was: against published vectors, not against itself.

- a witness record signed by a key, verified with only its public key, with the
  witness's seed deleted;
- a witness record whose root is not the case's root: a finding, not a pass;
- a witness record whose signature is over a different `seen_at`: a finding;
- an RFC 3161 token checked against the TSA's published certificate, when the
  optional verifier is installed.

## What shipped instead of B's verifier

The verification half of B still needs X.509 and CMS, and the trade above still
refuses to hand-write them. The storage half needs neither, so it is in the tool:

    openssl ts -query -data root.txt -sha256 -cert -out req.tsr      # the root as a file
    curl -s -H 'Content-Type: application/timestamp-query' \
         --data-binary @req.tsr https://<tsa>/ -o reply.tsr          # the TSA answers
    openssl ts -reply -in reply.tsr -token_out -out token.tsr        # unwrap the token
    dastavej timestamp <case> --token token.tsr --tsa <tsa name>     # store it with the case

`timestamp` refuses a file that is not a DER SEQUENCE, so a TSA's text error reply
is refused rather than stored as if it were a token. It writes `timestamp.token`
(the bytes) and `timestamp.json` (the root it covers, the TSA's name, when it was
stored, the token's sha256).

`verify` then reports `DSV-011` on every case that carries a token, and what it
says is exactly what it checked: the token file is the one that was stored (its
sha256), the root the record names is this case's root, and the token itself is
**unverified** - with the `openssl ts -verify -in timestamp.token -data <root file>
-CAfile <the TSA's certificate>` command that does verify it. A stored token never
turns into a silent pass, and a case with no token is unaffected. When the
verifier lands, DSV-011 becomes a check that can pass; until then it is a finding
that says a claim is present and unchecked, which is the honest reading of a
token this tool cannot read.

Until D is built, this note is the plan. Until the verifier half of B is built,
`sealed_at` is the examiner's claim and the tool says so in FACTS.md, which is the
sentence this work exists to earn the right to delete.
