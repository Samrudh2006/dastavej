# Where this came from

One real phishing email, sent on 11 February 2005, using the Washington Mutual (WaMu) name.

**Source.** Jose Nazario's phishing corpus, <https://monkey.org/~jose/phishing/>, file
`phishing0.mbox`, message 107 (block index 106 counting from zero). That corpus is published
under **CC-BY-4.0** (the `LICENSE.txt` served alongside the mbox files is the Attribution 4.0
International text); attribution: Jose Nazario. It is a public research corpus published for
exactly this kind of use.

**How the bytes here were taken.** The mbox was split on lines beginning with `From `, block
106 was kept, and the blank separator line the mbox format puts before the next message was
removed so the file ends with a single newline. That is the only change. Reproduce it with:

```python
import re, hashlib
raw = open('phishing0.mbox','rb').read()
b = re.split(rb'(?m)^From [^\n]*\n', raw)[1:][106].rstrip(b'\n') + b'\n'
print(len(b), hashlib.sha256(b).hexdigest())
```

which prints `4016 d5b69ac49e1a262aeb79515afd2b5e2666c12f1829235dd9e0a6527ce3b1afa2`, the
size and hash of the artefact next to this file.

## What is real in it

- The sending host. The last `Received` header says the mail came from `wamu.com (unknown
  [84.129.57.247])`: the name is the bank's, the address is the sender's.
- The `From` and `Return-Path`, both claiming `wamu.com` from an address that has nothing to do
  with the bank (`debit-fulfill45ghmf@wamu.com`).
- The harvest endpoint. The anchor's visible text reads
  `https://login.personal.wamu.com/verification.asp?d=1` and its `href` points at
  `http://211.220.228.204/logon/index.html`: a bare IP address over plain HTTP, on a page that
  tells the reader to confirm their online banking account.
- The body: the real 2005 WaMu logo hotlinked from `www.wamu.com`, a false "Encryption SSL
  Protection ID", and the usual suspension threat.

## What is not real in it, and what was not touched

The recipients. The corpus author anonymized them before publishing: every address in this
message is `username@domain.com` or `username@login.domain.com`, and the two internal hops in
the `Received` chain are private addresses (`10.23.1.4`, `192.168.64.8`). There is no victim
name, address or employer in these bytes.

Nothing was redacted by hand and nothing was altered after extraction, because nothing needed
to be: the attacker's infrastructure is the evidence and it is intact. The header fields
`Status`, `X-Status`, `X-Keywords` and `X-UID` are the mbox's own bookkeeping and were already
in the source block.
