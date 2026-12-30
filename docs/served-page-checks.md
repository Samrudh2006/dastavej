# Checking the deployed page, not the repository's copy

A deploy job proves it published something. A served sha proves the bytes match the repository. Neither
proves that the page a reader actually loads passes the checks the repository makes about it - and on
the night this was written, every browser check in every lane ran against `python3 -m http.server`.

This is the recipe that closes that gap, written to be wired into another repository's own scripts in
its own shape. It is not code to port blind: what travels is the four properties and the two notes.

## The four properties

**1. Never build a URL from a port, a path or a repository root.** The base URL is a parameter with a
local default, so "measure the deployed page" is a flag rather than an edit. In this repository both
browser scripts take `--url`, and nothing in either constructs an address:

```
node scripts/check_widths.mjs --url http://127.0.0.1:8765/            # local
node scripts/check_widths.mjs --url https://samrudh2006.github.io/dastavej/   # deployed
```

**2. Let the page's own links resolve against whatever origin served it.** Sample files, assets, the
versioned script tags - all of it must be fetched from the same origin as the page. That is what makes
the run a check of the deployment: the live tab loads the live assets, so a stale asset on the server
fails the check even when the repository's copy is perfect. A script that rewrites those links to
local paths turns the run back into a check of the repository.

**3. Capture from the Blob the page hands to a download, not from a file on disk.** Wrap
`URL.createObjectURL` in the page, read the Blob's text back, and compare that. A downloaded file lands
in whatever directory the browser picks, which differs between a local run and a remote one, and a
comparison that depends on that directory is one that can silently find nothing.

**4. Keep the comparison targets local.** The tool the page is compared against, the fixtures, and the
expected numbers stay in the repository, whatever URL the page came from. The assertion is then "the
deployed page agrees with the tool in this repository", which is the sentence worth having. The
convenient alternative - deploy both and compare one against the other - proves almost nothing, because
both sides move together.

## The two operational notes

**Set the CLI environment variable the harness expects.** A comparison against a tool needs the tool:
here that is `DASTAVEJ_CLI`, and without it the script falls back to a module path. The fallback
usually works, which is worse than failing - you want the same binary CI uses.

**Run the remote check after the deploy, not as a gate.** A transient 502 from the host would then read
as a broken build, and a job that goes red for reasons outside the repository teaches everyone to
ignore it within a week. A check that can fail for the host's reasons belongs after the thing it
checks, where its red means "look at the deployment".

## The one-line companion

Before spending a minute in a browser, answer "which build is served" in one command: fetch the served
page, hash it, and compare the asset token it carries with the token in the repository's copy.

```
python3 scripts/served_build.py
served index.html sha256 de6fae95735fea4f (39750 bytes), asset token 97916304
ok   the served page is 62101f7
```

That is cheap enough to run on every pass and precise enough to catch a deploy that published the
previous commit.

## What it costs

A remote run of this repository's two browser scripts: 42 width checks in 51 s, 123 report checks in
72 s, against 50 s and 66 s locally. The difference is the network, and it is not enough to matter.

## What it does not do

It does not prove the page is reachable by everyone, cached correctly at every edge, or identical
across browsers. It proves one thing: the bytes a reader gets, served from the real host, agree with
the tool in the repository on every case the checks cover. That is the gap between a deploy that
succeeded and a deployment that works.
