#!/usr/bin/env node
/* The page's report has to be the tool's report, field for field.
 *
 * The tab reproduces dastavej.verify(): same findings, same wording, same sort,
 * same body, so report_sha256 from the page equals report_sha256 from
 * `dastavej.py verify --json` for the same case. That is a claim about two
 * implementations agreeing, so it is checked by running both, on the two cases
 * committed under bench/.
 *
 * This needs a browser, and it drives Chrome over the DevTools protocol, so it runs
 * where Chrome is: the `page` job in .github/workflows runs it on every push, and it
 * can be run by hand against a local server.
 *
 *   node scripts/check_tab_report.mjs [--url http://127.0.0.1:8765/]
 */
import { spawn, execFileSync } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const URL_BASE = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:8765/";

const CASES = [
  { dir: "bench/web-case", key: "", label: "unsigned, no key" },
  { dir: "bench/web-case-signed", key: "correct horse battery staple", label: "signed, right key" },
  { dir: "bench/web-case-signed", key: "wrong", label: "signed, wrong key" },
  { dir: "bench/web-case-witnessed", key: "", label: "witness record, verified", expect: /witness record verified/ },
  /* an Ed25519 seal with a passphrase typed in: the tool names the scheme instead of
     reporting an HMAC mismatch, and the page has to say the same thing */
  { dir: "bench/web-case-ed25519", key: "any passphrase", label: "ed25519 seal, passphrase given" },
  /* non-ASCII case id and artefact name: the canonical form escapes them, and the
     page has to escape them the same way or the hashes part company */
  { dir: "bench/web-case-unicode", key: "", label: "non-ASCII names" },
  /* an artefact name with a directory in it, which the tool never writes but another tool
     could: the page has to match the file it is handed to that entry by name and reach the
     same report as the CLI, or the two disagree on a case neither of them can display */
  { dir: "bench/nested-name", key: "", label: "artefact name inside a directory" },
];

function where(dir) { return path.isAbsolute(dir) ? dir : path.join(ROOT, dir); }

function cliHash(dir, key) {
  const argv = [path.join(ROOT, "dastavej.py"), "verify", where(dir), "--json"];
  if (key) {
    const keyFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-key-")), "key");
    fs.writeFileSync(keyFile, key);
    argv.push("--key", keyFile);
  }
  const out = execFileSync("python3", argv, { encoding: "utf8" });
  return JSON.parse(out).report_sha256;
}

function payload(dir) {
  const files = [];
  const base = where(dir);
  for (const rel of ["manifest.jsonl", "seal.json", "case.json", "witness.json"]) {
    const full = path.join(base, rel);
    if (fs.existsSync(full)) files.push({ name: rel, b64: fs.readFileSync(full).toString("base64") });
  }
  const walk = (dir) => {
    for (const f of fs.readdirSync(dir)) {
      const full = path.join(dir, f);
      if (fs.statSync(full).isDirectory()) walk(full);
      else files.push({ name: f, b64: fs.readFileSync(full).toString("base64") });
    }
  };
  walk(path.join(base, "artefacts"));
  return files;
}

/* a fixed port made a second run fail while the first run's browser was still
   dying, which reads as "chrome did not start" and wastes a minute; a free port
   per run removes the collision */
const PORT = 9400 + (process.pid % 500);
const chrome = spawn("google-chrome", [
  "--headless=new", "--remote-debugging-port=" + PORT, "--no-sandbox", "--disable-gpu",
  "--user-data-dir=" + fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-chrome-")), "about:blank",
], { stdio: "ignore" });

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function main() {
  let target = null;
  for (let i = 0; i < 100 && !target; i++) {
    try {
      const r = await fetch("http://127.0.0.1:" + PORT + "/json/new?" + encodeURIComponent(URL_BASE), { method: "PUT" });
      if (r.ok) target = await r.json();
    } catch { await sleep(150); }
  }
  if (!target) throw new Error("chrome did not start");
  const ws = new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
  let id = 0;
  const pending = new Map();
  /* every request the page makes, so "nothing is uploaded" is measured rather than read off
     the source. Network.requestWillBeSent fires before the request leaves the renderer. */
  const netLog = [];
  /* a page that logs an error while it works is a glitch the reader may never see and a
     developer always does. Nothing here should throw, so any entry is a finding. */
  const pageErrors = [];
  ws.onmessage = (m) => {
    const d = JSON.parse(m.data);
    if (d.method === "Network.requestWillBeSent") {
      const r = d.params.request;
      netLog.push({ method: r.method, url: r.url, hasBody: !!r.postData, type: d.params.type });
    }
    if (d.method === "Runtime.exceptionThrown") {
      const det = d.params.exceptionDetails || {};
      pageErrors.push("exception: " + String(det.exception?.description || det.text || "").split("\n")[0]);
    }
    if (d.method === "Runtime.consoleAPICalled" && d.params.type === "error") {
      pageErrors.push("console.error: " + (d.params.args || []).map((a) => a.value ?? a.description ?? a.type).join(" "));
    }
    if (d.method === "Log.entryAdded" && d.params.entry?.level === "error") {
      pageErrors.push("log: " + d.params.entry.text + (d.params.entry.url ? " (" + d.params.entry.url + ")" : ""));
    }
    if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); }
  };
  const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const evaluate = async (expression) => {
    const d = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (d.result?.exceptionDetails) throw new Error(JSON.stringify(d.result.exceptionDetails.exception?.description));
    return d.result?.result?.value;
  };
  await send("Runtime.enable");
  await send("Log.enable");
  await sleep(2000);
  // say which page was actually checked, and refuse to pass against one that is
  // not this page: a run pointed at the wrong URL would otherwise report success
  // from a local build while claiming the deployed page was tested
  console.log(`checking ${URL_BASE}`);
  const ready = await evaluate("!!document.getElementById('case-clear') && !!document.getElementById('case-drop')");
  if (!ready) throw new Error(`${URL_BASE} does not have the case-check controls: not the page this checks`);

  // a witness record edited after it was signed: the page has to check the
  // signature with WebCrypto and report DSV-010, not skip a file it cannot read
  {
    const edited = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-witness-"));
    const from = path.join(ROOT, "bench/web-case-witnessed");
    for (const rel of ["manifest.jsonl", "seal.json", "case.json"]) fs.copyFileSync(path.join(from, rel), path.join(edited, rel));
    fs.mkdirSync(path.join(edited, "artefacts"));
    for (const f of fs.readdirSync(path.join(from, "artefacts"))) fs.copyFileSync(path.join(from, "artefacts", f), path.join(edited, "artefacts", f));
    const record = JSON.parse(fs.readFileSync(path.join(from, "witness.json"), "utf8"));
    record.seen_at = "2020-01-01T00:00:00Z";
    fs.writeFileSync(path.join(edited, "witness.json"), JSON.stringify(record, null, 2) + "\n");
    /* the verdict line names the state, not the code: the code is in the findings table */
    CASES.push({ dir: edited, key: "", label: "witness record edited after signing", expect: /witness record invalid/ });

    /* a witness record with a field that is not a string: the tool names the type,
       and a Python repr here would make the page's sentence differ from the CLI's
       on a case neither of them can verify */
    const typed = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-witness-typed-"));
    for (const rel of ["manifest.jsonl", "seal.json", "case.json"]) fs.copyFileSync(path.join(from, rel), path.join(typed, rel));
    fs.mkdirSync(path.join(typed, "artefacts"));
    for (const f of fs.readdirSync(path.join(from, "artefacts"))) fs.copyFileSync(path.join(from, "artefacts", f), path.join(typed, "artefacts", f));
    const typedRecord = JSON.parse(fs.readFileSync(path.join(from, "witness.json"), "utf8"));
    typedRecord.root = ["a", "b"];
    fs.writeFileSync(path.join(typed, "witness.json"), JSON.stringify(typedRecord, null, 2) + "\n");
    CASES.push({ dir: typed, key: "", label: "witness root is an array", expect: /witness record invalid/ });
  }
  let bad = 0;
  for (const c of CASES) {
    const expected = cliHash(c.dir, c.key);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(payload(c.dir))}.forEach(f => {
        const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        dt.items.add(new File([buf], f.name));
      });
      document.getElementById('case-key').value = ${JSON.stringify(c.key)};
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 100; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} ${c.label}: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
    if (c.expect) {
      const said = await evaluate("document.getElementById('case-verdict').innerText");
      const ok = c.expect.test(said);
      if (!ok) bad++;
      console.log(`${ok ? "ok  " : "FAIL"} ${c.label}: page says ${said.replace(/\n/g, " ").slice(0, 90)}`);
    }
  }

  /* "nothing is uploaded" is a promise on the page and in the README, and the only way to
     hold it is to watch the network: a tab that posted the reader's case would look exactly
     like one that did not. Drop the shipped case and count what leaves the page. */
  {
    await send("Network.enable");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(300);
    netLog.length = 0;
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(payload("bench/web-case"))}.forEach(f => {
        const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        dt.items.add(new File([buf], f.name));
      });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 100; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    await sleep(300);
    const left = netLog.filter((r) => !/^(data|blob):/.test(r.url));
    const ok = left.length === 0 && !!got && got !== "not checked";
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} nothing is uploaded: ${left.length} request(s) left the page while it checked`
      + (left.length ? " - " + left.slice(0, 3).map((r) => r.method + " " + r.url + (r.hasBody ? " with a body" : "")).join(", ") : "")
      + (got && got !== "not checked" ? "" : " (and no report came back)"));
  }

  // seal here, check there: one click, and the report has to be the CLI's for the same bytes
  /* "Check this case" builds the case's zip in memory and feeds it to the check section with the
     passphrase the reader sealed with. The proof is the hash: download the same case, unzip it,
     and the CLI on that folder with that key has to print the hash the check section shows. */
  {
    const dl = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-loop-"));
    await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl });
    await evaluate("document.getElementById('case-clear').click()");
    await evaluate("document.getElementById('demo-reset').click()");
    await sleep(200);
    await evaluate(`(() => {
      document.getElementById('demo-paste-name').value = 'loop.txt';
      document.getElementById('demo-paste-text').value = 'sealed and then checked in one page';
      document.getElementById('demo-paste-add').click();
      document.getElementById('demo-key').value = 'loop passphrase';
      document.getElementById('demo-seal').click();
      return true;
    })()`);
    await sleep(600);
    await evaluate("document.getElementById('demo-download').click()");
    await sleep(1200);
    const zips = fs.readdirSync(dl).filter((f) => f.endsWith(".zip"));
    if (!zips.length) {
      bad++;
      console.log("FAIL one-click loop: the demo's download produced no zip to compare against");
    } else {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-loop-case-"));
      execFileSync("python3", ["-c", `
import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])
`, path.join(dl, zips[0]), dir]);
      const keyFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-loop-key-")), "key");
      fs.writeFileSync(keyFile, "loop passphrase");
      const expected = JSON.parse(execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", dir, "--json", "--key", keyFile],
        { encoding: "utf8" })).report_sha256;
      await evaluate("document.getElementById('demo-check').click()");
      let got = "";
      for (let i = 0; i < 100; i++) {
        got = await evaluate("document.getElementById('case-hash').textContent");
        if (got && got !== "not checked") break;
        await sleep(100);
      }
      const same = got === expected;
      if (!same) bad++;
      const verdict = await evaluate("document.getElementById('case-verdict').innerText");
      console.log(`${same ? "ok  " : "FAIL"} one-click loop (seal, then check): page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}… | ${verdict.replace(/\n/g, " ").slice(0, 70)}`);
      if (!/seal signature/.test(verdict)) {
        bad++;
        console.log("FAIL one-click loop: the check section did not carry the passphrase, so the signature went unchecked");
      }
    }
  }

  // the zip this page hands a stranger has to be an input this page can check
  /* The page offers two cases as zips and tells the reader to unzip them. Before the tab
     read zips itself, dropping the download straight back in said "no manifest.jsonl", so the
     one file the page gives you was the one file it could not open. Each zip is dropped as a
     single file here and has to reach the same report_sha256 as the CLI on the unzipped folder:
     if the tab decoded a byte differently, the hashes part company. */
  const ZIPS = [
    { zip: "docs/downloads/web-case.zip", dir: "bench/web-case", label: "zip of the web case" },
    { zip: "docs/downloads/phish-case.zip", dir: "bench/phish-case", label: "zip of the phishing case" },
  ];
  for (const z of ZIPS) {
    const expected = cliHash(z.dir, "");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const b64 = fs.readFileSync(path.join(ROOT, z.zip)).toString("base64");
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], ${JSON.stringify(path.basename(z.zip))}));
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 100; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} ${z.label}: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
    const said = await evaluate("document.getElementById('case-count').textContent");
    const counted = /unpacked into \d+ files/.test(said);
    if (!counted) bad++;
    console.log(`${counted ? "ok  " : "FAIL"} ${z.label}: page says ${said.slice(0, 80)}`);
  }

  // a link that carries a case has to open that case and print the tool's report
  /* ?case=phish is what someone shares instead of a paragraph of instructions. It has to work
     without a click, and the hash has to be the CLI's, or the link is a dead end with a URL. */
  for (const b of [
    { query: "?case=web", dir: "bench/web-case", label: "?case=web" },
    { query: "?case=phish", dir: "bench/phish-case", label: "?case=phish" },
  ]) {
    const expected = cliHash(b.dir, "");
    await send("Page.navigate", { url: URL_BASE + b.query + "&cb=" + Date.now() });
    await sleep(2500);
    let got = "";
    for (let i = 0; i < 150; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} ${b.label} on load: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
  }

  // the two buttons that load a shipped case have to print the tool's report
  /* A stranger's shortest path is now one click, so the click is what gets checked: the page
     fetches the zip from its own folder, opens it, and has to reach the same report_sha256 the
     CLI prints on the unzipped fixture. If a download were renamed or the fetch path broke, the
     button would say so here rather than on the page. */
  for (const b of [
    { id: "case-sample-web", dir: "bench/web-case", label: "example-case button" },
    { id: "case-sample-phish", dir: "bench/phish-case", label: "phishing-case button" },
  ]) {
    const expected = cliHash(b.dir, "");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`document.getElementById(${JSON.stringify(b.id)}).click()`);
    let got = "";
    for (let i = 0; i < 150; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    console.log(`${same ? "ok  " : "FAIL"} ${b.label}: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}… | ${said.replace(/\n/g, " ").slice(0, 60)}`);
  }

  // one click with nothing of the reader's own: the Use now buttons
  /* A stranger arrives with no case folder, so the page has to produce a real report about a
     real case without one. Both buttons are checked against the CLI: the clean case, and the
     same case with one byte changed by the page, which has to come back as DSV-001 on the file
     the page changed. */
  {
    const expected = cliHash("bench/web-case");
    await send("Page.navigate", { url: URL_BASE + "?usenow=" + Date.now() });
    await sleep(2500);
    const ready = await evaluate("!!document.getElementById('use-now-check') && !!document.getElementById('use-now-tamper')");
    if (!ready) { bad++; console.log("FAIL Use now: the buttons are not on the page"); }
    else {
      await evaluate("document.getElementById('use-now-check').click()");
      let got = "";
      for (let i = 0; i < 200; i++) {
        got = await evaluate("document.getElementById('case-hash').textContent");
        if (got && got !== "not checked") break;
        await sleep(100);
      }
      const same = got === expected;
      if (!same) bad++;
      console.log(`${same ? "ok  " : "FAIL"} Use now, example case: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);

      /* the loaded case is a workbench: change a byte of it, check again, put it back */
      const bench = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-bench-"));
      fs.cpSync(path.join(ROOT, "bench/web-case"), bench, { recursive: true });
      const benchFile = fs.readdirSync(path.join(bench, "artefacts")).sort()[0];
      const benchPath = path.join(bench, "artefacts", benchFile);
      const benchBytes = fs.readFileSync(benchPath);
      benchBytes[0] = benchBytes[0] ^ 0xff;
      fs.writeFileSync(benchPath, benchBytes);
      const benchTampered = cliHash(bench);
      await evaluate("document.getElementById('case-tamper').click()");
      let changed = "";
      for (let i = 0; i < 200; i++) {
        changed = await evaluate("document.getElementById('case-hash').textContent");
        if (changed && changed !== "not checked" && changed !== got) break;
        await sleep(100);
      }
      const tamperSame = changed === benchTampered;
      if (!tamperSame) bad++;
      console.log(`${tamperSame ? "ok  " : "FAIL"} workbench, change one byte of a loaded case: page ${changed.slice(0, 16)}… cli ${benchTampered.slice(0, 16)}…`);
      await evaluate("document.getElementById('case-restore').click()");
      let back = "";
      for (let i = 0; i < 200; i++) {
        back = await evaluate("document.getElementById('case-hash').textContent");
        if (back && back === expected) break;
        await sleep(100);
      }
      const restored = back === expected;
      if (!restored) bad++;
      console.log(`${restored ? "ok  " : "FAIL"} workbench, put it back: page ${back.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);

      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-usenow-"));
      fs.cpSync(path.join(ROOT, "bench/web-case"), dir, { recursive: true });
      const first = fs.readdirSync(path.join(dir, "artefacts")).sort()[0];
      const flipped = path.join(dir, "artefacts", first);
      const bytes = fs.readFileSync(flipped);
      bytes[0] = bytes[0] ^ 0xff;
      fs.writeFileSync(flipped, bytes);
      const tampered = cliHash(dir);
      await evaluate("document.getElementById('use-now-tamper').click()");
      let got2 = "";
      for (let i = 0; i < 200; i++) {
        got2 = await evaluate("document.getElementById('case-hash').textContent");
        if (got2 && got2 !== "not checked" && got2 !== got) break;
        await sleep(100);
      }
      const same2 = got2 === tampered;
      if (!same2) bad++;
      const table = await evaluate("document.getElementById('case-findings').innerText");
      const named = /DSV-001/.test(table) && table.indexOf(first) >= 0;
      if (!named) bad++;
      console.log(`${same2 ? "ok  " : "FAIL"} Use now, one byte changed: page ${got2.slice(0, 16)}… cli ${tampered.slice(0, 16)}…`);
      console.log(`${named ? "ok  " : "FAIL"} Use now, one byte changed: the report names DSV-001 and ${first}`);
    }
  }

  // a name the case cannot hold: refused at the door, not sealed into an unopenable zip
  /* The page used to accept a file whose name was already at the 255-byte filesystem limit, prefix
     it with a sequence number, and seal it: the zip it handed back could not be unzipped, so the
     case it produced could never be verified. The tool refuses the same file by name now, and so
     does the page, in its own words. */
  {
    await evaluate("document.getElementById('demo-reset').click()");
    await sleep(300);
    const longName = "x".repeat(251) + ".txt";
    await evaluate(`(() => {
      document.getElementById('demo-paste-name').value = ${JSON.stringify(longName)};
      document.getElementById('demo-paste-text').value = "a name at the limit";
      document.getElementById('demo-paste-add').click();
      return true;
    })()`);
    await sleep(400);
    const said = (await evaluate("document.getElementById('demo-verdict').innerText")).replace(/\n/g, " ");
    const count = await evaluate("document.getElementById('demo-count').textContent");
    const refused = /over the 250 a case can hold/.test(said) && /could not be unzipped/.test(said) && /empty case/.test(count);
    if (!refused) bad++;
    console.log(`${refused ? "ok  " : "FAIL"} a name too long for the sequence prefix is refused: ${said.slice(0, 110)}`);
  }

  // the copy button puts the report hash on the clipboard, or says it could not
  /* A reader's next act after reading a report is to paste the hash somewhere, so the workbench
     offers it on the clipboard. This grants the page clipboard permission, clicks the button and
     reads the clipboard back: the value has to be the report hash, and the page has to say so. */
  {
    try {
      await send("Browser.grantPermissions", {
        origin: new URL(URL_BASE).origin,
        permissions: ["clipboardReadWrite", "clipboardSanitizedWrite"],
      });
    } catch (e) {
      console.log("note: could not grant clipboard permission: " + e.message);
    }
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate("document.getElementById('case-sample-web').click()");
    let hash = "";
    for (let i = 0; i < 200; i++) {
      hash = await evaluate("document.getElementById('case-hash').textContent");
      if (hash && hash !== "not checked") break;
      await sleep(100);
    }
    await evaluate("document.getElementById('case-copy-hash').click()");
    await sleep(500);
    let clip = "";
    try { clip = await evaluate("navigator.clipboard.readText()"); } catch (e) { clip = ""; }
    const said = await evaluate("document.getElementById('case-copy-said').textContent");
    const same = clip === hash && hash.length === 64;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} copy the report hash: clipboard ${clip.slice(0, 16)}… hash ${hash.slice(0, 16)}…`);
    const told = /copied the report sha256/.test(said);
    if (!told) bad++;
    console.log(`${told ? "ok  " : "FAIL"} copy the report hash: the page says what it did: ${said.slice(0, 70)}`);
  }

  // a folder with a file the manifest does not record: the finding has to be the tool's
  /* This is the case a reader is most likely to hand the page - their own folder with one extra
     file in it - and it was the case nobody had tried. The page called DSV-003 "File in the case
     that the manifest does not record" where the tool says "File in the case folder that ...",
     one word and a different report_sha256, so the page's claim that its report is the tool's
     report was false for it. The hash comparison below is what catches that class. */
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-extra-"));
    fs.cpSync(path.join(ROOT, "bench/web-case"), dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "artefacts", "9999_extra.txt"), "not in the manifest\n");
    const zip = path.join(path.dirname(dir), "with-extra-" + process.pid + ".zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
base, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(base):
        for f in sorted(files):
            full = os.path.join(root, f)
            z.write(full, os.path.relpath(full, base))
`, dir, zip]);
    const expected = cliHash(dir);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const b64 = fs.readFileSync(zip).toString("base64");
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "with-extra.zip"));
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 100; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    const table = await evaluate("document.getElementById('case-findings').innerText");
    /* the table renders the check id and the detail, not the title: the title is compared
       with the tool's by scripts/check_tab_check_count.py, and the hash here covers the rest */
    const named = /DSV-003/.test(table) && /9999_extra\.txt is in the case folder and not in the manifest/.test(table);
    if (!named) bad++;
    console.log(`${same ? "ok  " : "FAIL"} zip with an unrecorded file: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
    console.log(`${named ? "ok  " : "FAIL"} zip with an unrecorded file: page names DSV-003 in the tool's words`);
  }

  // a case folder that carries something outside artefacts/ has to reach the tool's report
  /* A reader's case folder is rarely only the four files and artefacts/: it holds their
     notes, a report they exported, the .DS_Store Finder leaves, and a Mac's Compress adds
     __MACOSX and ._ copies of every file. The tool reads none of those. The page used to
     call every one of them an unrecorded artefact, so a case the tool calls intact came
     back "Not intact" with a DSV-003 against the reader's own notes - a finding about the
     folder that the folder does not support, and a hash no run of the tool prints. */
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-outside-"));
    fs.cpSync(path.join(ROOT, "bench/web-case"), dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "notes.md"), "my notes on this case\n");
    fs.writeFileSync(path.join(dir, ".DS_Store"), Buffer.from([0, 0, 0, 1, 66, 117, 100, 49]));
    const zip = path.join(path.dirname(dir), "outside-" + process.pid + ".zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
top, out = sys.argv[1], sys.argv[2]
base = sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(base):
        for f in sorted(files):
            full = os.path.join(root, f)
            z.write(full, top + "/" + os.path.relpath(full, base))
    z.writestr("__MACOSX/" + top + "/._manifest.jsonl", b"\\x00\\x05\\x16\\x07apple")
`, path.basename(dir), zip, dir]);
    const expected = cliHash(dir);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const b64 = fs.readFileSync(zip).toString("base64");
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "case-with-notes.zip"));
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 120; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    const verdict = await evaluate("document.getElementById('case-verdict').innerText");
    const table = await evaluate("document.getElementById('case-findings').innerText");
    console.log(`${same ? "ok  " : "FAIL"} zip with files outside artefacts/: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}… | ${verdict.replace(/\n/g, " ").slice(0, 60)}`);
    if (/DSV-/.test(table)) {
      bad++;
      console.log(`FAIL zip with files outside artefacts/: page invents a finding: ${table.replace(/\n/g, " | ").slice(0, 160)}`);
    }
    const counted = await evaluate("document.getElementById('case-count').textContent");
    const told = /ignored 3 files outside artefacts\//.test(counted);
    if (!told) bad++;
    console.log(`${told ? "ok  " : "FAIL"} zip with files outside artefacts/: page says what it left out: ${counted.slice(0, 120)}`);
  }

  // a file added inside an artefact subfolder: reported by both, with the same name
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-nested-extra-"));
    fs.cpSync(path.join(ROOT, "bench/nested-name"), dir, { recursive: true });
    fs.writeFileSync(path.join(dir, "artefacts", "0001_sub", "extra.txt"), "added after the case was sealed\n");
    const expected = cliHash(dir);
    const zip = path.join(path.dirname(dir), "nested-extra-" + process.pid + ".zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
top, out, base = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(base):
        for f in sorted(files):
            full = os.path.join(root, f)
            z.write(full, top + "/" + os.path.relpath(full, base))
`, path.basename(dir), zip, dir]);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const b64 = fs.readFileSync(zip).toString("base64");
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "nested-extra.zip"));
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 120; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    const table = await evaluate("document.getElementById('case-findings').innerText");
    const named = /0001_sub\/extra\.txt is in the case folder and not in the manifest/.test(table);
    if (!named) bad++;
    console.log(`${same ? "ok  " : "FAIL"} unrecorded file inside a subfolder: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
    console.log(`${named ? "ok  " : "FAIL"} unrecorded file inside a subfolder: page names 0001_sub/extra.txt`);
  }

  // a case whose manifest is named manifest.json: refused by both, in one sentence
  /* The page used to accept manifest.json as the manifest and print "Intact" for a folder the
     tool reports as altered (seal count disagrees, every artefact unrecorded). A page that
     reassures a reader about a case the tool will not read is the wrong direction to be wrong
     in. Both now refuse it, and this checks the page's sentence against the tool's own stderr. */
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-wrongname-"));
    fs.cpSync(path.join(ROOT, "bench/web-case"), dir, { recursive: true });
    fs.renameSync(path.join(dir, "manifest.jsonl"), path.join(dir, "manifest.json"));
    let toolSaid = "";
    try {
      execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", dir, "--json"], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
    } catch (e) {
      toolSaid = String(e.stderr || "").trim().replace(/^dastavej: /, "");
    }
    const zip = path.join(path.dirname(dir), "wrongname-" + process.pid + ".zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
top, out, base = sys.argv[1], sys.argv[2], sys.argv[3]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for root, dirs, files in os.walk(base):
        for f in sorted(files):
            full = os.path.join(root, f)
            z.write(full, top + "/" + os.path.relpath(full, base))
`, path.basename(dir), zip, dir]);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const b64 = fs.readFileSync(zip).toString("base64");
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "manifest-renamed.zip"));
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    await sleep(800);
    const said = (await evaluate("document.getElementById('case-verdict').innerText")).replace(/\n/g, " ").trim();
    const hash = await evaluate("document.getElementById('case-hash').textContent");
    const refused = /manifest\.json is not a manifest dastavej reads/.test(said) && !/Intact/.test(said);
    if (!refused) bad++;
    console.log(`${refused ? "ok  " : "FAIL"} manifest.json refused by name: page says ${said.slice(0, 90)}`);
    const same = toolSaid && said.indexOf(toolSaid) >= 0;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} manifest.json: the page's sentence is the tool's: tool "${toolSaid.slice(0, 70)}" page "${said.slice(0, 70)}"`);
    if (hash && hash !== "not checked") {
      bad++;
      console.log(`FAIL manifest.json: the page printed a report hash for a case the tool refuses: ${hash}`);
    }
  }

  // every check the page can reach has to report in the tool's words
  /* The DSV-003 title was one word off, which nothing caught because no fixture carried an
     unrecorded file. These mutations are the answer to that: one per finding the page can
     produce, each built from a real sealed case, each compared by report_sha256 with the CLI
     on the same folder. A page that words any of them differently fails here by hash. */
  /* A case that carries an RFC 3161 timestamp token. The tool reports DSV-011 on every such
     case - the token is stored and unchecked - and the page knew nothing about the two files, so
     it either called them unrecorded artefacts or, when they arrived with the case's own paths,
     ignored them and printed "Intact" for a case the tool calls altered. False reassurance about
     evidence integrity is the worst failure this page can have. */
  function writeToken(d, over) {
    const seal = JSON.parse(fs.readFileSync(path.join(d, "seal.json"), "utf8"));
    const token = Buffer.from("3082010203040506", "hex");
    const record = Object.assign({
      root: seal.root,
      tsa: "tsa.example",
      stored_at: "2026-12-29T00:00:00Z",
      token_sha256: crypto.createHash("sha256").update(token).digest("hex"),
      note: "a token this build cannot check, stored the way the tool stores one",
    }, over || {});
    fs.writeFileSync(path.join(d, "timestamp.token"), token);
    fs.writeFileSync(path.join(d, "timestamp.json"), JSON.stringify(record, null, 2) + "\n");
  }
  const MUTATIONS = [
    { label: "changed byte", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "artefacts", "0001_notes.txt");
      const b = fs.readFileSync(f); b[0] = b[0] ^ 0x01; fs.writeFileSync(f, b);
    } },
    { label: "deleted artefact", from: "bench/web-case", mutate: (d) => {
      fs.unlinkSync(path.join(d, "artefacts", "0002_chain-log.txt"));
    } },
    { label: "manifest entry hash edited", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "manifest.jsonl");
      const lines = fs.readFileSync(f, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      lines[0].sha256 = "0".repeat(64);
      fs.writeFileSync(f, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    } },
    { label: "manifest lines swapped", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "manifest.jsonl");
      const lines = fs.readFileSync(f, "utf8").trim().split("\n");
      fs.writeFileSync(f, [lines[1], lines[0]].join("\n") + "\n");
    } },
    /* a seal written without a count: the tool used to print Python's None inside the
       sentence and the page printed JavaScript's undefined, so the two reports differed
       on a case either of them could describe. Both say "no artefact count" now. */
    { label: "seal with no count", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "seal.json");
      const seal = JSON.parse(fs.readFileSync(f, "utf8"));
      delete seal.count;
      fs.writeFileSync(f, JSON.stringify(seal, null, 2) + "\n");
    } },
    { label: "seal root edited", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "seal.json");
      const seal = JSON.parse(fs.readFileSync(f, "utf8"));
      seal.root = "0".repeat(64);
      fs.writeFileSync(f, JSON.stringify(seal, null, 2) + "\n");
    } },
    { label: "seal count edited", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "seal.json");
      const seal = JSON.parse(fs.readFileSync(f, "utf8"));
      seal.count = 7;
      fs.writeFileSync(f, JSON.stringify(seal, null, 2) + "\n");
    } },
    { label: "seal removed", from: "bench/web-case", mutate: (d) => {
      fs.unlinkSync(path.join(d, "seal.json"));
    } },
    { label: "case id edited", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "case.json");
      const doc = JSON.parse(fs.readFileSync(f, "utf8"));
      doc.case_id = "renamed-by-the-reader";
      fs.writeFileSync(f, JSON.stringify(doc, null, 2) + "\n");
    } },
    /* the same file recorded twice: the tool resolves each entry by name on disk and finds
       it both times. The page used to consume its dropped files one per entry, so the second
       entry found nothing left and reported the file missing - a finding about the folder
       that the folder does not support, and a report hash the CLI never printed. */
    { label: "manifest names one file twice", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "manifest.jsonl");
      const lines = fs.readFileSync(f, "utf8").trim().split("\n");
      fs.writeFileSync(f, lines.concat([lines[lines.length - 1]]).join("\n") + "\n");
    } },
    /* a manifest saved by an editor on Windows carries a UTF-8 BOM. The tool used to refuse it
       ("line 1 is not JSON") while the page's decoder dropped it and printed a report, so one
       folder got two answers. Both now read it, and both report the one true finding: the bytes
       on disk are no longer the bytes that were sealed. */
    /* an entry that names a file outside the case folder. verify used to join artefacts/ with
       the name and read whatever it pointed at, so it hashed a file beside the case and reported
       on it; the page could only say the file is not in the case folder. Both now say that. */
    { label: "entry that climbs out of the case folder", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "manifest.jsonl");
      const lines = fs.readFileSync(f, "utf8").trim().split("\n").map((l) => JSON.parse(l));
      lines[0].artefact = "../outside.txt";
      fs.writeFileSync(f, lines.map((l) => JSON.stringify(l)).join("\n") + "\n");
    } },
    { label: "manifest saved with a UTF-8 BOM", from: "bench/web-case", mutate: (d) => {
      const f = path.join(d, "manifest.jsonl");
      fs.writeFileSync(f, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), fs.readFileSync(f)]));
    } },
    /* The witness record's signature is a hex string, and a probe that assumed an object
       crashed before reaching the page, so none of these had been compared. A page that
       quietly skips a signature check it cannot run is the failure that matters here, so
       every shape of "no usable signature" is checked by hash against the tool. */
    { label: "witness signature replaced by zeros", from: "bench/web-case-witnessed", mutate: (d) => {
      const f = path.join(d, "witness.json");
      const rec = JSON.parse(fs.readFileSync(f, "utf8"));
      rec.signature = "00".repeat(64);
      fs.writeFileSync(f, JSON.stringify(rec, null, 2) + "\n");
    } },
    { label: "witness signature is empty", from: "bench/web-case-witnessed", mutate: (d) => {
      const f = path.join(d, "witness.json");
      const rec = JSON.parse(fs.readFileSync(f, "utf8"));
      rec.signature = "";
      fs.writeFileSync(f, JSON.stringify(rec, null, 2) + "\n");
    } },
    { label: "witness signature key removed", from: "bench/web-case-witnessed", mutate: (d) => {
      const f = path.join(d, "witness.json");
      const rec = JSON.parse(fs.readFileSync(f, "utf8"));
      delete rec.signature;
      fs.writeFileSync(f, JSON.stringify(rec, null, 2) + "\n");
    } },
    { label: "witness signature is null", from: "bench/web-case-witnessed", mutate: (d) => {
      const f = path.join(d, "witness.json");
      const rec = JSON.parse(fs.readFileSync(f, "utf8"));
      rec.signature = null;
      fs.writeFileSync(f, JSON.stringify(rec, null, 2) + "\n");
    } },
    { label: "witness public key swapped for another key", from: "bench/web-case-witnessed", mutate: (d) => {
      const f = path.join(d, "witness.json");
      const rec = JSON.parse(fs.readFileSync(f, "utf8"));
      rec.public_key = fs.readFileSync(path.join(ROOT, "bench/web-case-ed25519.seed"), "utf8").trim().slice(0, 64);
      fs.writeFileSync(f, JSON.stringify(rec, null, 2) + "\n");
    } },
    { label: "carries a timestamp token", from: "bench/web-case", mutate: (d) => writeToken(d) },
    { label: "timestamp token changed after storage", from: "bench/web-case", mutate: (d) => {
      writeToken(d);
      fs.appendFileSync(path.join(d, "timestamp.token"), Buffer.from([0x00]));
    } },
    { label: "timestamp for another root", from: "bench/web-case", mutate: (d) => {
      writeToken(d, { root: "0".repeat(64) });
    } },
    { label: "timestamp.json with no tsa", from: "bench/web-case", mutate: (d) => {
      writeToken(d, { tsa: undefined });
    } },
    { label: "witness root edited", from: "bench/web-case-witnessed", mutate: (d) => {
      const f = path.join(d, "witness.json");
      const rec = JSON.parse(fs.readFileSync(f, "utf8"));
      rec.root = "0".repeat(64);
      fs.writeFileSync(f, JSON.stringify(rec, null, 2) + "\n");
    } },
  ];
  function folderPayload(dir) {
    const files = [];
    const walk = (at) => {
      for (const f of fs.readdirSync(at)) {
        const full = path.join(at, f);
        if (fs.statSync(full).isDirectory()) walk(full);
        else files.push({ name: f, b64: fs.readFileSync(full).toString("base64") });
      }
    };
    walk(dir);
    return files;
  }
  for (const m of MUTATIONS) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-mut-"));
    fs.cpSync(path.join(ROOT, m.from), dir, { recursive: true });
    m.mutate(dir);
    const expected = cliHash(dir, "");
    const cliOut = execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", dir, "--json"],
      { encoding: "utf8" });
    const checks = JSON.parse(cliOut).findings.map((f) => f.check).join("+");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(() => {
      const dt = new DataTransfer();
      ${JSON.stringify(folderPayload(dir))}.forEach(f => {
        const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        dt.items.add(new File([buf], f.name));
      });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let got = "";
    for (let i = 0; i < 100; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} mutation ${m.label} (${checks || "no findings"}): page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
  }

  /* the same token, dropped the way a stranger drops it: a zip of the case folder, so the
     files arrive with the folder's own paths and the two token files sit at the root beside
     seal.json. payload() sends only the four files it knows plus artefacts/, so this one is
     built as a real zip - the drop that used to print Intact for a case the tool calls
     altered, because the page had never heard of the two files and ignored them. */
  {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-token-"));
    fs.cpSync(path.join(ROOT, "bench/web-case"), dir, { recursive: true });
    writeToken(dir);
    const expected = cliHash(dir, "");
    const zipPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-tokenzip-")), "token-case.zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for base, _, names in os.walk(src):
        for n in names:
            full = os.path.join(base, n)
            z.write(full, os.path.relpath(full, src))
`, dir, zipPath]);
    const b64 = fs.readFileSync(zipPath).toString("base64");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(async () => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "token-case.zip"));
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    let got = "", said = "";
    for (let i = 0; i < 100; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      said = await evaluate("document.getElementById('case-verdict').innerText");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} token case dropped as a zip: page says "${said.replace(/\n/g, " ").slice(0, 50)}" ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
  }

  // a truncated zip is refused by name, not crashed on
  {
    const full = fs.readFileSync(path.join(ROOT, "docs/downloads/web-case.zip"));
    const cut = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-cut-"));
    fs.writeFileSync(path.join(cut, "broken.zip"), full.subarray(0, Math.floor(full.length / 2)));
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const b64 = fs.readFileSync(path.join(cut, "broken.zip")).toString("base64");
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "broken.zip"));
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    await sleep(400);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const ok = /broken\.zip/.test(said) && /zip|truncat|end-of-directory|header/i.test(said);
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} truncated zip refused by name: ${said.replace(/\n/g, " ").slice(0, 110)}`);
  }

  /* a zip entry the tab does not read is refused by name, not inflated as if it were
     deflate. The page's copy promises exactly that ("anything else in the zip is refused
     by name"), and the refusal path is the one nobody exercises by accident: a bzip2
     entry fed to a deflate-raw stream fails somewhere inside the decompressor, and the
     reader gets a decode error with no file name in it. */
  {
    const bz = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-bz-"));
    const zipPath = path.join(bz, "bzip2-case.zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
src, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_BZIP2) as z:
    for n in ["case.json", "manifest.jsonl", "seal.json"]:
        z.write(os.path.join(src, n), n)
    for n in sorted(os.listdir(os.path.join(src, "artefacts"))):
        full = os.path.join(src, "artefacts", n)
        z.write(full, os.path.relpath(full, src))
`, path.join(ROOT, "bench/web-case"), zipPath]);
    const b64 = fs.readFileSync(zipPath).toString("base64");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "bzip2-case.zip"));
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    await sleep(400);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const hash = await evaluate("document.getElementById('case-hash').textContent");
    const ok = /compression method 12/.test(said) && /case\.json/.test(said) && hash === "not checked";
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} bzip2 entry refused by name: ${said.replace(/\n/g, " ").slice(0, 110)} (hash ${hash})`);
  }

  /* a zip this tab cannot read at all is refused by name too. The page's copy says "stored and
     deflated entries ... anything else in the zip is refused by name", and zip64 is the shape a
     big case folder takes: 65,536 entries sets the count field to 0xffff, and a tab that read it
     as a plain zip would walk a directory that is not there. */
  {
    const big = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-z64-"));
    const zipPath = path.join(big, "many-entries.zip");
    execFileSync("python3", ["-c", `
import sys, zipfile
with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_STORED) as z:
    for i in range(65536):
        z.writestr("f%05d.txt" % i, "")
`, zipPath]);
    const b64 = fs.readFileSync(zipPath).toString("base64");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "many-entries.zip"));
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    await sleep(800);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const hash = await evaluate("document.getElementById('case-hash').textContent");
    const ok = /many-entries\.zip/.test(said) && /zip64/.test(said) && hash === "not checked";
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} a zip64 archive is refused by name: ${said.replace(/\n/g, " ").slice(0, 120)} (hash ${hash})`);
  }

  /* two cases in one zip: the reader who zips both of theirs must be told which, not handed a
     verdict about a case they never made. Before this the tab took the first manifest and the
     second case's artefacts came in as unrecorded files, so two intact cases reported altered. */
  {
    const two = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-two-"));
    const zipPath = path.join(two, "two-cases.zip");
    execFileSync("python3", ["-c", `
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
    for name, src in (("first", sys.argv[2]), ("second", sys.argv[3])):
        for root, dirs, files in os.walk(src):
            for f in files:
                full = os.path.join(root, f)
                z.write(full, os.path.join(name, os.path.relpath(full, src)))
`, zipPath, path.join(ROOT, "bench/web-case"), path.join(ROOT, "bench/web-case-signed")]);
    const b64 = fs.readFileSync(zipPath).toString("base64");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(() => {
      const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      const dt = new DataTransfer();
      dt.items.add(new File([buf], "two-cases.zip"));
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    await sleep(600);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const hash = await evaluate("document.getElementById('case-hash').textContent");
    const ok = /holds 2 cases/.test(said) && /first\/manifest\.jsonl/.test(said) && /second\/manifest\.jsonl/.test(said)
      && /open one at a time/.test(said) && hash === "not checked";
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} a zip holding two cases is refused by name: ${said.replace(/\n/g, " ").slice(0, 130)} (hash ${hash})`);
  }

  /* the same case dropped twice: a stranger who re-drops a zip must see the case they have, not
     two copies of it. Appending the second drop doubled every artefact, so an intact case came
     back with two findings and "Verdict altered". */
  {
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    const dropOnce = async () => {
      await evaluate(`(() => {
        const dt = new DataTransfer();
        ${JSON.stringify(payload("bench/web-case"))}.forEach(f => {
          const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
          dt.items.add(new File([buf], f.name));
        });
        document.getElementById('case-key').value = "";
        document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
        return true;
      })()`);
      let hash = "";
      for (let i = 0; i < 100; i++) {
        hash = await evaluate("document.getElementById('case-hash').textContent");
        if (hash && hash !== "not checked") break;
        await sleep(100);
      }
      await sleep(300);
      return { hash, count: await evaluate("document.getElementById('case-count').textContent"),
               verdict: await evaluate("document.getElementById('case-verdict').innerText") };
    };
    const first = await dropOnce();
    const second = await dropOnce();
    const ok = first.hash === second.hash && second.hash === cliHash("bench/web-case")
      && /replaced the case that was loaded before/.test(second.count)
      && !/altered/i.test(second.verdict);
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} the same case dropped twice: ${first.hash.slice(0, 16)}… then ${second.hash.slice(0, 16)}…, "${second.count.replace(/\s+/g, " ").slice(0, 70)}"`);
  }

  // the MISP export has to be the same file, byte for byte
  /* One case in this tab: Chrome refuses a second synthetic download in the same
     tab, and a loop over two cases compared nothing and printed ok. The non-ASCII
     case gets its own target below, so the byte comparison is measured there. */
  for (const mispCase of ["bench/web-case"]) {
  const cliMisp = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-misp-")), "event.json");
  execFileSync("python3", [path.join(ROOT, "dastavej.py"), "report", path.join(ROOT, mispCase),
    "--format", "misp", "--out", cliMisp], { encoding: "utf8" });
  const dl = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-dl-"));
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl });
  await evaluate("document.getElementById('case-clear').click()");
  await sleep(200);
  await evaluate(`(async () => {
    const dt = new DataTransfer();
    ${JSON.stringify(payload(mispCase))}.forEach(f => {
      const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      dt.items.add(new File([buf], f.name));
    });
    document.getElementById('case-key').value = "";
    document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    return true;
  })()`);
  for (let i = 0; i < 100; i++) {
    const h = await evaluate("document.getElementById('case-hash').textContent");
    if (h && h !== "not checked") break;
    await sleep(100);
  }
  await evaluate("document.getElementById('case-misp').click()");
  await sleep(1200);
  const downloaded = fs.readdirSync(dl).filter((f) => f.endsWith(".json"));
  if (!downloaded.length) {
    console.log("FAIL the MISP button produced no file");
    bad++;
  } else {
    const pageBytes = fs.readFileSync(path.join(dl, downloaded[0]));
    const cliBytes = fs.readFileSync(cliMisp);
    const same = pageBytes.equals(cliBytes);
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} MISP event, ${mispCase}: page ${pageBytes.length} bytes, cli ${cliBytes.length} bytes${same ? ", identical" : ", different"}`);
    if (!same) {
      const a = pageBytes.toString("utf8").split("\n"), b = cliBytes.toString("utf8").split("\n");
      for (let i = 0; i < Math.max(a.length, b.length); i++) {
        if (a[i] !== b[i]) { console.log(`     first difference at line ${i + 1}:`); console.log(`     page: ${a[i]}`); console.log(`     cli : ${b[i]}`); break; }
      }
    }
  }
  }

  /* MISP bytes for a case that needs its own tab: Chrome refuses a second
     synthetic download in one tab, so each of these gets a fresh target, and the
     bytes come from the Blob the button hands to the download rather than from a
     downloaded file - a fresh target routes downloads to the browser's default
     directory, and a comparison that depends on which folder Chrome picked is one
     that can silently find nothing. */
  const mispFromNewTab = async (label, dir) => {
    const cliPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-misp-")), "event.json");
    execFileSync("python3", [path.join(ROOT, "dastavej.py"), "report", where(dir),
      "--format", "misp", "--out", cliPath], { encoding: "utf8" });
    let target = null;
    for (let i = 0; i < 100 && !target; i++) {
      try {
        const r = await fetch("http://127.0.0.1:" + PORT + "/json/new?" + encodeURIComponent(URL_BASE), { method: "PUT" });
        if (r.ok) target = await r.json();
      } catch { await sleep(150); }
    }
    if (!target) {
      console.log(`FAIL MISP event, ${label}: could not open a tab for it`);
      bad++;
      return;
    }
    const ws = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
    let n = 0;
    const pending = new Map();
    ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } };
    const send = (method, params = {}) => new Promise((res) => { const i = ++n; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
    const ev = async (expression) => {
      const d = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (d.result?.exceptionDetails) throw new Error(JSON.stringify(d.result.exceptionDetails.exception?.description));
      return d.result?.result?.value;
    };
    await send("Runtime.enable");
    await sleep(2000);
    await ev(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(payload(dir))}.forEach(f => {
        const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        dt.items.add(new File([buf], f.name));
      });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true;
    })()`);
    let hash = "";
    for (let i = 0; i < 100; i++) {
      hash = await ev("document.getElementById('case-hash').textContent");
      if (hash && hash !== "not checked") break;
      await sleep(100);
    }
    await ev(`(() => {
      window.__captured = null;
      const orig = URL.createObjectURL;
      URL.createObjectURL = function (blob) {
        blob.text().then(function (t) { window.__captured = t; });
        return orig.call(URL, blob);
      };
      return true;
    })()`);
    await ev("document.getElementById('case-misp').click()");
    let captured = null;
    for (let i = 0; i < 50 && captured === null; i++) {
      await sleep(100);
      captured = await ev("window.__captured");
    }
    if (captured === null || captured === undefined) {
      console.log(`FAIL MISP event, ${label}: the button produced no bytes`);
      bad++;
    } else {
      const a = Buffer.from(captured, "utf8");
      const b = fs.readFileSync(cliPath);
      const same = a.equals(b);
      if (!same) bad++;
      console.log(`${same ? "ok  " : "FAIL"} MISP event, ${label}: page ${a.length} bytes, cli ${b.length} bytes${same ? ", identical" : ", different"}`);
      if (!same) {
        const al = a.toString("utf8").split("\n"), bl = b.toString("utf8").split("\n");
        for (let i = 0; i < Math.max(al.length, bl.length); i++) {
          if (al[i] !== bl[i]) { console.log(`     first difference at line ${i + 1}:`); console.log(`     page: ${al[i]}`); console.log(`     cli : ${bl[i]}`); break; }
        }
      }
    }
    /* and the bundle: `report --format json` writes the case, its seal, its witness record,
       the verify body and every manifest entry - the file a second examiner re-verifies with.
       The hook above is still installed, so this capture needs no second tab. Sorted keys and
       escaped non-ASCII are the two places a hand-written serialiser drifts from the tool. */
    const cliBundle = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-bundle-")), "case.json");
    execFileSync("python3", [path.join(ROOT, "dastavej.py"), "report", where(dir),
      "--format", "json", "--out", cliBundle], { encoding: "utf8" });
    await ev("window.__captured = null");
    await ev("document.getElementById('case-json').click()");
    let bundle = null;
    for (let i = 0; i < 50 && (bundle === null || bundle === undefined); i++) {
      await sleep(100);
      bundle = await ev("window.__captured");
    }
    if (bundle === null || bundle === undefined) {
      console.log(`FAIL case JSON, ${label}: the button produced no bytes`);
      bad++;
    } else {
      const a = Buffer.from(bundle, "utf8");
      const b = fs.readFileSync(cliBundle);
      const same = a.equals(b);
      if (!same) bad++;
      console.log(`${same ? "ok  " : "FAIL"} case JSON, ${label}: page ${a.length} bytes, cli ${b.length} bytes${same ? ", identical" : ", different"}`);
      if (!same) {
        const al = a.toString("utf8").split("\n"), bl = b.toString("utf8").split("\n");
        for (let i = 0; i < Math.max(al.length, bl.length); i++) {
          if (al[i] !== bl[i]) { console.log(`     first difference at line ${i + 1}:`); console.log(`     page: ${al[i]}`); console.log(`     cli : ${bl[i]}`); break; }
        }
      }
    }
    ws.close();
  };

  // the non-ASCII case, and a case whose case id is a list: the two inputs where
  // the page's serialisation and the tool's disagree unless both escape and name
  // types the same way
  const doctored = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-doctored-"));
  for (const rel of ["manifest.jsonl", "seal.json"]) fs.copyFileSync(path.join(ROOT, "bench/web-case", rel), path.join(doctored, rel));
  fs.mkdirSync(path.join(doctored, "artefacts"));
  for (const f of fs.readdirSync(path.join(ROOT, "bench/web-case/artefacts"))) fs.copyFileSync(path.join(ROOT, "bench/web-case/artefacts", f), path.join(doctored, "artefacts", f));
  const doctoredCase = JSON.parse(fs.readFileSync(path.join(ROOT, "bench/web-case/case.json"), "utf8"));
  doctoredCase.case_id = ["not", "an", "id"];
  fs.writeFileSync(path.join(doctored, "case.json"), JSON.stringify(doctoredCase, null, 2) + "\n");

  await mispFromNewTab("bench/web-case-unicode", "bench/web-case-unicode");
  await mispFromNewTab("a case id that is a list", doctored);

  // a case folder that is not a case: the page has to say so, not print undefined
  // and not throw
  const junk = [
    { label: "manifest that is not JSON", files: { "manifest.jsonl": "not json at all\n", "seal.json": "{}" } },
    { label: "entries with no fields", files: { "manifest.jsonl": "{}\n{}\n", "seal.json": "{}" } },
    { label: "seal that is not JSON", files: { "manifest.jsonl": "", "seal.json": "nope" } },
    { label: "seal that is a list", files: { "manifest.jsonl": "", "seal.json": "[1, 2]" } },
    { label: "case.json that is not JSON", files: { "manifest.jsonl": "", "seal.json": "{}", "case.json": "nope" } },
  ];
  for (const c of junk) {
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    const files = Object.entries(c.files).map(([name, text]) => ({ name, b64: Buffer.from(text, "utf8").toString("base64") }));
    const threw = await evaluate(`(async () => { try {
      const dt = new DataTransfer();
      ${JSON.stringify(files)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return null; } catch (e) { return String(e && e.message || e); } })()`);
    await sleep(700);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const hash = await evaluate("document.getElementById('case-hash').textContent");
    const clear = !threw && hash === "not checked" && /not JSON|no |has no|is not a/.test(said) && !/undefined/.test(said);
    if (!clear) bad++;
    console.log(`${clear ? "ok  " : "FAIL"} ${c.label}: ${said.slice(0, 80).replace(/\n/g, " ")}`);
  }

  // a case whose manifest is gone is altered, not unreadable: the tool reads an empty
  // manifest and reports DSV-005, and the page has to say the same thing rather than
  // "nothing to verify against". A file beside seal.json is not an artefact either.
  {
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    const files = [["seal.json", "{}"], ["notes.txt", "hello"]].map(([name, text]) =>
      ({ name, b64: Buffer.from(text, "utf8").toString("base64") }));
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(files)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    await sleep(900);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const hash = await evaluate("document.getElementById('case-hash').textContent");
    const findings = await evaluate("document.getElementById('case-findings').innerText");
    const ok = /altered|Not intact/i.test(said) && /DSV-005/.test(findings) && hash !== "not checked" && !/undefined/.test(said);
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} no manifest at all reads as altered, not unreadable: ${said.slice(0, 70).replace(/\n/g, " ")}`);
  }

  // a drop with nothing under artefacts/ examines nothing: the tool still prints a verdict and
  // a report hash, and the page used to print "Not intact" over a folder it never looked inside,
  // silently discarding the one file it was handed. The file has to be named and the verdict has
  // to say nothing was examined, or the reader reads a finding about their own notes as a
  // finding about a case.
  {
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    const files = [["notes.txt", "my own notes, not a case"]]
      .map(([name, text]) => ({ name, b64: Buffer.from(text, "utf8").toString("base64") }));
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(files)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    await sleep(900);
    const said = await evaluate("document.getElementById('case-verdict').innerText");
    const count = await evaluate("document.getElementById('case-count').innerText");
    const findings = await evaluate("document.getElementById('case-findings').innerText");
    const ok = /DSV-008/.test(findings) && /Nothing was examined/.test(said) &&
      /ignored 1 file outside artefacts\/ \(notes\.txt\)/.test(count) && !/undefined/.test(said + count);
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} a drop with nothing to examine names the file it left out: ${String(count).replace(/\s+/g, " ").slice(0, 80)}`);
  }

  /* a case with more entries than the chain shows. "and N more entries" was a number where the
     reader needs the evidence, and the machine route (the JSON bundle) is not the only route a
     reader with a browser should have. The case is built with the tool itself, so the manifest is
     a real chain rather than a fixture with 25 rows in it. */
  {
    const bigDir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-bigchain-"));
    const srcDir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-bigsrc-"));
    const cli = (args) => execFileSync("python3", [path.join(ROOT, "dastavej.py"), ...args], { encoding: "utf8" });
    cli(["init", bigDir, "--case-id", "chain-of-25", "--examiner", "harness"]);
    for (let i = 1; i <= 25; i++) {
      fs.writeFileSync(path.join(srcDir, "f" + String(i).padStart(2, "0") + ".txt"), "artefact " + i + "\n");
    }
    cli(["add", bigDir, ...fs.readdirSync(srcDir).map((f) => path.join(srcDir, f))]);
    cli(["seal", bigDir]);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    const bigFiles = payload(bigDir);
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(bigFiles)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    for (let i = 0; i < 120; i++) {
      const h = await evaluate("document.getElementById('case-hash').textContent");
      if (h && h !== "not checked") break;
      await sleep(100);
    }
    /* entry rows only: the header and the toggle row are trs too, and counting them is how this
       check first said 22 where it meant 20 */
    const rowsBefore = await evaluate("document.querySelectorAll('#case-chain td.id').length");
    const toggleText = await evaluate("(document.getElementById('case-chain-more') || {}).textContent || ''");
    /* the toggle may not exist at all - that is the failure this check exists to catch - and a
       null.click() aborts the whole harness instead of failing one line, so ask first */
    const hasToggle = await evaluate("!!document.getElementById('case-chain-more')");
    if (hasToggle) await evaluate("document.getElementById('case-chain-more').click()");
    await sleep(300);
    const rowsAfter = await evaluate("document.querySelectorAll('#case-chain td.id').length");
    /* more rows is not the same as the rest of the chain: the last entry has to be entry 25, and
       its entry hash has to be the seal's root, or the redraw could be showing twenty-five of
       something else */
    const last = JSON.parse(await evaluate(`(function(){var r=document.querySelectorAll('#case-chain td.id');
      if(!r.length) return "{}"; var tr=r[r.length-1].closest('tr');
      var cells=tr.querySelectorAll('td'); return JSON.stringify({seq:cells[0].textContent.trim(),
        artefact:(cells[1].querySelector('.name') || cells[1]).textContent.trim(), entry:cells[6].textContent.trim()});})()`));
    const root = JSON.parse(fs.readFileSync(path.join(bigDir, "seal.json"), "utf8")).root;
    const ok = hasToggle && rowsBefore === 20 && /show the other 5 entries/.test(toggleText) && rowsAfter === 25 &&
      last.seq === "25" && /^0025_f25\.txt$/.test(last.artefact) && root.startsWith(last.entry.replace("\u2026", ""));
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} a 25-entry chain shows twenty and hands over the other five: ${rowsBefore} rows, "${String(toggleText).slice(0, 40)}", ${rowsAfter} after the press, last ${last.seq} ${last.artefact} ending ${last.entry}`);
  }

  // the two things a case can carry beyond its seal, as rows under the verdict: a reader
  // has to be able to see what the tab checks, and what this case holds, without reading
  // the verdict sentence. A witness that does not verify must say so; a token must say it
  // is carried and unverified rather than imply it was checked.
  {
    const dropFiles = async (files, name) => {
      await evaluate("document.getElementById('case-clear').click()");
      await sleep(150);
      const payloadFiles = files.map(([n, text]) => ({ name: n, b64: Buffer.from(text, "utf8").toString("base64") }));
      await evaluate(`(async () => {
        const dt = new DataTransfer();
        ${JSON.stringify(payloadFiles)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
        document.getElementById('case-key').value = "";
        document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
        return true; })()`);
      let seen = "";
      for (let i = 0; i < 80; i++) { seen = await evaluate("document.getElementById('case-hash').textContent"); if (seen && seen !== "not checked") break; await sleep(100); }
    };
    const baseFiles = payload("bench/web-case").map((f) => [f.name, Buffer.from(f.b64, "base64").toString("utf8")]);
    const seal = JSON.parse(fs.readFileSync(path.join(where("bench/web-case"), "seal.json"), "utf8"));

    await dropFiles(baseFiles.concat([["witness.json", JSON.stringify({
      case_id: seal.case_id, root: seal.root, seen_at: "2026-01-01T00:00:00Z", witness: "Second examiner",
      public_key: "0".repeat(64), signature: "0".repeat(128),
    }, null, 1)]]));
    const witRow = await evaluate("document.getElementById('carry-witness').textContent");
    const witOk = /does not verify/.test(witRow) && /DSV-010/.test(witRow);
    if (!witOk) bad++;
    console.log(`${witOk ? "ok  " : "FAIL"} a witness row that does not verify says so: ${witRow.slice(0, 70)}`);

    /* a witness row that names a person and a time but not the key that signed leaves a reader
       unable to match the record to a key they were handed out of band. The row prints the key's
       first 16 hex, taken from the record, and witness.json still holds all of it. */
    const witFiles = payload("bench/web-case-witnessed").map((f) => [f.name, Buffer.from(f.b64, "base64").toString("utf8")]);
    const witDoc = JSON.parse(fs.readFileSync(path.join(where("bench/web-case-witnessed"), "witness.json"), "utf8"));
    await dropFiles(witFiles);
    const witKeyRow = await evaluate("document.getElementById('carry-witness').textContent");
    const witKeyOk = witKeyRow.includes(witDoc.public_key.slice(0, 16) + "\u2026") &&
      /signed by/.test(witKeyRow) && /witness\.json/.test(witKeyRow);
    if (!witKeyOk) bad++;
    console.log(`${witKeyOk ? "ok  " : "FAIL"} a verified witness row names the key that signed it: ${witKeyRow.slice(0, 110)}`);

    const token = "not a real token\n";
    await dropFiles(baseFiles.concat([
      ["timestamp.token", token],
      ["timestamp.json", JSON.stringify({ root: seal.root, token: "timestamp.token", tsa: "https://tsa.example.test",
        stored_at: "2026-01-01T00:00:00Z", token_sha256: crypto.createHash("sha256").update(token).digest("hex") }, null, 1)],
    ]));
    const stampRow = await evaluate("document.getElementById('carry-stamp').textContent");
    const stampClass = await evaluate("document.getElementById('carry-stamp').className");
    /* and what the token claims, plus the hash of the bytes the reader handed over: "carried and
       unverified" alone leaves a reader unable to tell whether the token they hold is the token
       that was stored, which is the one thing this page can prove about it. */
    const tokenSha = crypto.createHash("sha256").update(token).digest("hex");
    const stampOk = /carried, unverified/.test(stampRow) && /DSV-011/.test(stampRow) &&
      /tsa\.example\.test/.test(stampRow) && stampRow.includes("stored 2026-01-01T00:00:00Z") &&
      stampRow.includes(tokenSha.slice(0, 12) + "\u2026");
    if (!stampOk) bad++;
    console.log(`${stampOk ? "ok  " : "FAIL"} a carried token reads as carried and unverified: ${stampRow.slice(0, 70)}`);

    /* and it is not painted as an error: an unchecked token is this build's limit, not the
       case's failure, and red on the row says the case failed something it never took */
    const stampCalm = stampClass !== "bad";
    if (!stampCalm) bad++;
    console.log(`${stampCalm ? "ok  " : "FAIL"} an unchecked token is not painted as an error: class "${stampClass}"`);

    await dropFiles(baseFiles);
    const ident = await evaluate("document.getElementById('case-ident').textContent");
    const doc = JSON.parse(fs.readFileSync(path.join(where("bench/web-case"), "case.json"), "utf8"));
    const identOk = ident.includes(doc.case_id) && ident.includes(doc.created_at) &&
      /examiner not named/.test(ident);
    if (!identOk) bad++;
    console.log(`${identOk ? "ok  " : "FAIL"} the report names the case, its examiner and its date: ${ident.slice(0, 70)}`);

    const sealRow = await evaluate("document.getElementById('carry-seal').textContent");
    const sealDoc = JSON.parse(fs.readFileSync(path.join(where("bench/web-case"), "seal.json"), "utf8"));
    const sealOk = sealDoc.signature
      ? sealRow.includes(sealDoc.signature.scheme)
      : /unsigned/.test(sealRow) && /unkeyed hash/.test(sealRow);
    if (!sealOk || /verified:/.test(sealRow)) bad++;
    console.log(`${sealOk && !/verified:/.test(sealRow) ? "ok  " : "FAIL"} the seal row names the scheme and does not claim a check it did not do: ${sealRow.slice(0, 70)}`);

    const descRow = await evaluate("(function(){var d=document.getElementById('case-desc'); return JSON.stringify({text:d.textContent, hidden:d.hidden});})()");
    const desc = JSON.parse(descRow);
    const wantDesc = (doc.description || "").trim();
    const descOk = wantDesc ? (!desc.hidden && desc.text === wantDesc) : desc.hidden;
    if (!descOk) bad++;
    console.log(`${descOk ? "ok  " : "FAIL"} case.json's own description is shown when it has one: ${desc.text.slice(0, 60) || "(none)"}`);

    /* --fail-on high is the tool's exit-code rule, and a low finding does not trip it: the page
       must not claim a build would fail on a case the tool passes. The threshold is a control
       now, so the sentence is read with the control set to high. */
    const pickThreshold = async (th) => {
      await evaluate(`(function(){var s=document.getElementById('case-fail-on'); s.value=${JSON.stringify(th)}; s.dispatchEvent(new Event('change')); return true;})()`);
      await sleep(120);
      return await evaluate("document.getElementById('case-sev').textContent");
    };
    await dropFiles(baseFiles.filter(([n]) => n !== "seal.json"));
    const sevLow = await pickThreshold("high");
    const lowOk = /this case exits 0/.test(sevLow) && /1 low/.test(sevLow);
    if (!lowOk) bad++;
    console.log(`${lowOk ? "ok  " : "FAIL"} a low-only case says --fail-on high would still pass: ${sevLow.slice(0, 70)}`);

    await dropFiles(baseFiles.concat([["planted.txt", "not in the manifest\n"]]));
    const sevHigh = await pickThreshold("high");
    const highOk = /this case exits 1/.test(sevHigh) && /1 high/.test(sevHigh);
    if (!highOk) bad++;
    console.log(`${highOk ? "ok  " : "FAIL"} a high finding says --fail-on high would fail: ${sevHigh.slice(0, 70)}`);
    await pickThreshold("none");

    await dropFiles(baseFiles);
    const mispLine = await evaluate("document.getElementById('case-misp-line').textContent");
    const wantAttrs = fs.readFileSync(path.join(where("bench/web-case"), "manifest.jsonl"), "utf8")
      .split("\n").filter((l) => l.trim()).length + 1;
    /* the preview has to describe the event the button downloads, not a second opinion: built
       from the same mispDoc(), so the types and the total are the file's own. */
    const preview = JSON.parse(await evaluate(`(function(){var d=document.getElementById('case-misp-preview');
      var items=Array.prototype.slice.call(document.getElementById('case-misp-attrs').children).map(function(li){return li.textContent;});
      return JSON.stringify({hidden:d.hidden, items:items});})()`));
    const previewOk = !preview.hidden && preview.items.some((t) => /^sha256 ×2$/.test(t)) &&
      preview.items.some((t) => /^text ×1$/.test(t)) && preview.items.some((t) => /^3 attributes in one event$/.test(t));
    if (!previewOk) bad++;
    console.log(`${previewOk ? "ok  " : "FAIL"} the MISP preview names the event's types and total: ${preview.items.join(" · ").slice(0, 80)}`);

    /* the event's own fields, against the file the tool writes: a reader handing this to a MISP
       instance sees the title, the threat level, the analysis state and the tag before any
       attribute, and the page showed none of them. Compared with the CLI's export, not with a
       second copy of the same constants. */
    const cliEventPath = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-misp-")), "event.json");
    execFileSync("python3", [path.join(ROOT, "dastavej.py"), "report", where("bench/web-case"),
      "--format", "misp", "--out", cliEventPath], { encoding: "utf8" });
    const cliEvent = JSON.parse(fs.readFileSync(cliEventPath, "utf8")).Event;
    const evLine = await evaluate("(document.getElementById('case-misp-event')||{}).textContent||''");
    const evOk = evLine.includes(cliEvent.info) && evLine.includes("threat level " + cliEvent.threat_level_id) &&
      evLine.includes("analysis " + cliEvent.analysis) && evLine.includes("distribution " + cliEvent.distribution) &&
      (cliEvent.Tag || []).every((t) => evLine.includes(t.name));
    if (!evOk) bad++;
    console.log(`${evOk ? "ok  " : "FAIL"} the MISP preview names the event's own title, threat level, analysis and tag: ${String(evLine).slice(0, 110)}`);

    /* and the button that downloads the event still reads as a button: the count sentence was
       once written into it, which turned the affordance into a paragraph of capitals */
    const mispButton = await evaluate("document.getElementById('case-misp').textContent");
    const mispOk = new RegExp(String(wantAttrs) + " attribute").test(mispLine) && /sha256 per artefact/.test(mispLine) &&
      /^MISP event$/.test(String(mispButton).trim());
    if (!mispOk) bad++;
    console.log(`${mispOk ? "ok  " : "FAIL"} the MISP line counts this case's attributes: ${mispLine.slice(0, 70)}`);

    /* the counts alone hide a seal that covers a different number of entries than the case
       carries, and the seal's own time is half of what a printed seal asserts. */
    const countLine = await evaluate("document.getElementById('case-count').textContent");
    const sealDocC = JSON.parse(fs.readFileSync(path.join(where("bench/web-case"), "seal.json"), "utf8"));
    const countOk = countLine.includes("the seal covers " + sealDocC.count + " entr") &&
      countLine.includes(sealDocC.sealed_at) && !/undefined|NaN/.test(countLine);
    if (!countOk) bad++;
    console.log(`${countOk ? "ok  " : "FAIL"} the count line names what the seal covers and when: ${countLine.slice(0, 90)}`);

    /* who wrote the case and who checked it are two different claims. The ident line carried
       only the case's own authoring tool, with no label, so a reader matching a report to a
       folder read it as the verifier. Both have to be there, each named. */
    const identLine = await evaluate("document.getElementById('case-ident').textContent");
    const caseTool = JSON.parse(fs.readFileSync(path.join(where("bench/web-case"), "case.json"), "utf8")).tool;
    const identTwo = identLine.includes("case written by " + caseTool) &&
      /checked by dastavej [\d.]+ in this tab/.test(identLine) && !/undefined/.test(identLine);
    if (!identTwo) bad++;
    console.log(`${identTwo ? "ok  " : "FAIL"} the ident line separates who wrote the case from who checked it: ${identLine.slice(0, 120)}`);

    /* the seal carries its own tool string, and a case can be written by one version and sealed by
       another. The line has to name the seal's version too, and a mismatch has to read as the
       record it is: verify compares no versions at all, so the page says a difference is not an
       error instead of leaving two numbers side by side for the reader to interpret. */
    const sealTool = JSON.parse(fs.readFileSync(path.join(where("bench/web-case"), "seal.json"), "utf8")).tool;
    const sealToolOk = identLine.includes("sealed by " + sealTool);
    if (!sealToolOk) bad++;
    console.log(`${sealToolOk ? "ok  " : "FAIL"} the ident line names the version that sealed the case, not only the one that wrote it: ${identLine.slice(0, 150)}`);

    const noteNow = JSON.parse(await evaluate("(function(){var n=document.getElementById('case-toolnote');return JSON.stringify({hidden:n.hidden,text:n.textContent});})()"));
    const noteQuiet = noteNow.hidden === (caseTool === sealTool) && (noteNow.hidden || noteNow.text === "");
    if (!noteQuiet) bad++;
    console.log(`${noteQuiet ? "ok  " : "FAIL"} matching versions raise no note: ${JSON.stringify(noteNow).slice(0, 90)}`);

    /* the same case sealed by an older version: the note names both and says the difference is not
       an error, and the verdict stays intact - a record must not become a finding */
    const resealed = baseFiles.map(([n, text]) => [n, n === "seal.json"
      ? JSON.stringify(Object.assign(JSON.parse(text), { tool: "dastavej 1.1.0" }), null, 1) : text]);
    await dropFiles(resealed);
    const differ = JSON.parse(await evaluate("(function(){var n=document.getElementById('case-toolnote');return JSON.stringify({hidden:n.hidden,text:n.textContent,verdict:document.getElementById('case-verdict').textContent});})()"));
    const differOk = !differ.hidden && /dastavej 1\.1\.0/.test(differ.text) && /not an error/.test(differ.text) &&
      differ.text.includes(caseTool) && /intact/i.test(differ.verdict);
    if (!differOk) bad++;
    console.log(`${differOk ? "ok  " : "FAIL"} a case sealed by another version says so and calls it a difference, not a fault: ${differ.text.slice(0, 100)} / verdict ${differ.verdict.slice(0, 40)}`);
    await dropFiles(baseFiles);

    const witNone = await evaluate("document.getElementById('carry-witness').textContent");
    const stampNone = await evaluate("document.getElementById('carry-stamp').textContent");
    const noneOk = /not in this case/.test(witNone) && /not in this case/.test(stampNone);
    if (!noneOk) bad++;
    console.log(`${noneOk ? "ok  " : "FAIL"} a case carrying neither says so in both rows: ${witNone.slice(0, 50)}`);

    /* A case the page cannot read must not leave the last one's report on screen: drop the good
       case, then the same case with a manifest that is not JSON, and every field below the verdict
       has to be back to "not checked". A hash and a chain from another case are a plausible answer
       to the wrong question, and the reader cannot tell from the page that they are stale. */
    await dropFiles(baseFiles);
    const goodHash = await evaluate("document.getElementById('case-hash').textContent");
    const brokenFiles = baseFiles.map(([n, text]) => [n, n === "manifest.jsonl" ? "this is not json\n" : text]);
    /* dropped onto the loaded case the way a reader does it, with no Clear in between: dropFiles
       clicks Clear first, and a cleared card cannot go stale, so that path would never see this */
    const brokenPayload = brokenFiles.map(([n, text]) => ({ name: n, b64: Buffer.from(text, "utf8").toString("base64") }));
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(brokenPayload)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    await sleep(2500);
    const afterBroken = JSON.parse(await evaluate(`(function(){var t=function(id){var e=document.getElementById(id);return e?e.textContent.trim():"";};
      return JSON.stringify({hash:t('case-hash'), root:t('case-root'), verdict:t('case-verdict'),
        findings:document.getElementById('case-findings').innerHTML.trim(),
        chain:document.getElementById('case-chain').innerHTML.trim()});})()`));
    const staleOk = afterBroken.hash === "not checked" && afterBroken.root === "not checked" &&
      afterBroken.findings === "" && afterBroken.chain === "" && /not JSON/.test(afterBroken.verdict) &&
      goodHash !== "not checked";
    if (!staleOk) bad++;
    console.log(`${staleOk ? "ok  " : "FAIL"} a case that cannot be read leaves nothing of the last one behind: ${afterBroken.verdict.slice(0, 60)}`);

    /* the chain, entry by entry. The page said "each entry carries the hash of the one before
       it" and printed counts; these rows are the manifest's own fields, so the claim is
       walkable. Checked against the manifest bytes rather than against the page's own text. */
    await dropFiles(baseFiles);
    const man = fs.readFileSync(path.join(where("bench/web-case"), "manifest.jsonl"), "utf8")
      .split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l));
    const chainRows = JSON.parse(await evaluate(`(function(){
      var t = document.getElementById('case-chain');
      var rows = Array.prototype.slice.call(t.rows).map(function (r) {
        return Array.prototype.slice.call(r.cells).map(function (c) { return c.textContent.trim(); });
      });
      var head = t.querySelector('th') ? rows[0] : null;
      /* the name and the source sit in their own nodes inside the artefact cell, so each can be
         compared with the manifest field it came from instead of with a concatenation of both */
      var pick = function (sel) { return Array.prototype.slice.call(t.querySelectorAll('td ' + sel)).map(function (n) { return n.textContent.trim(); }); };
      return JSON.stringify({ head: head, body: head ? rows.slice(1) : rows, names: pick('.name'), srcs: pick('.src'),
        empty: document.getElementById('case-chain-empty') ? getComputedStyle(document.getElementById('case-chain-empty')).display : null });
    })()`));
    const short = (h) => String(h).slice(0, 12) + "\u2026";
    const bytesOf = (n) => Number(n).toLocaleString("en-US");
    /* every field the manifest records, against the manifest's own bytes. The intake time is the
       one the page used to drop, so it is asserted here by value: a column that renders but reads
       "not recorded" everywhere, or a constant, fails this line. */
    const rowsOk = chainRows.body.length === man.length &&
      chainRows.body.every((r, i) => r.length === 7 && r[0] === String(man[i].seq) && chainRows.names[i] === man[i].artefact &&
        r[2] === (man[i].added_at || "not recorded") && r[3] === bytesOf(man[i].size) &&
        r[4] === short(man[i].sha256) && r[5] === short(man[i].prev) && r[6] === short(man[i].entry_hash));
    if (!rowsOk) bad++;
    console.log(`${rowsOk ? "ok  " : "FAIL"} the chain table carries one row per manifest entry, every field the manifest records: ${chainRows.body.length} rows for ${man.length} entries, intake time ${chainRows.body[0] ? JSON.stringify(chainRows.body[0][2]) : "(none)"} against the manifest's ${JSON.stringify(man[0] ? man[0].added_at : null)}`);
    const headOk = !!chainRows.head && /added/i.test(chainRows.head[2]) && /prev/i.test(chainRows.head[5]) && /entry hash/i.test(chainRows.head[6]) && chainRows.empty === "none";
    if (!headOk) bad++;
    console.log(`${headOk ? "ok  " : "FAIL"} the chain table names the added, prev and entry-hash columns and hides its empty note: ${(chainRows.head || []).join(" | ").slice(0, 80)}`);
    /* the intake path is the last manifest field the page dropped, and the one that tells two files
       of the same name apart. Asserted per row against the manifest, so a missing or wrong path fails
       here rather than reading as a formatting choice. */
    const srcOk = chainRows.srcs.length === man.length &&
      chainRows.srcs.every((v, i) => v === "from " + man[i].source);
    if (!srcOk) bad++;
    console.log(`${srcOk ? "ok  " : "FAIL"} every row says where its artefact came from, as the manifest records it: ${JSON.stringify(chainRows.srcs.slice(0, 2))} against ${JSON.stringify(man.slice(0, 2).map((m) => "from " + m.source))}`);
    /* a real intake path runs past a hundred characters and every bench case carries a short one, so
       the wrapping is measured rather than assumed: a long path put into a row must wrap inside its
       cell, not widen the table and not be clipped. The DOM is restored after the measurement. */
    /* the last segment is a 96-character hash-named file with nothing to break on: Chrome breaks a
       path at its slashes by itself, so a slash-rich sample passed with the wrapping rule removed and
       proved nothing. This one only fits if the cell is told to break anywhere. */
    const longSrc = "/home/examiner/cases/2026-12-30-acme-breach/evidence/" +
      "9f2c1d7e4b8a63f05d1c9b7a2e4f6d8c0b3a5e7f9c1d2b4a6e8f0c2d4b6a8e0f1c3d5b7a9e1f2c4d6b8a0";
    const longFit = JSON.parse(await evaluate(`(function(){
      var t = document.getElementById('case-chain');
      var cell = t.querySelector("td[data-label=artefact] .src");
      if (!cell) return JSON.stringify({ ok: false, why: "no source cell to measure" });
      var keep = cell.textContent;
      cell.textContent = "from ${longSrc}";
      var tableFits = t.scrollWidth <= t.clientWidth + 1;
      var cellFits = cell.scrollWidth <= cell.clientWidth + 1;
      var kept = cell.textContent.length > 100;
      cell.textContent = keep;
      return JSON.stringify({ ok: tableFits && cellFits && kept, table: [t.scrollWidth, t.clientWidth],
        cell: [cell.scrollWidth, cell.clientWidth], chars: kept });
    })()`));
    if (!longFit.ok) bad++;
    console.log(`${longFit.ok ? "ok  " : "FAIL"} a 128-character intake path wraps inside its cell instead of widening the chain: table ${JSON.stringify(longFit.table)} cell ${JSON.stringify(longFit.cell)} ${longFit.why || ""}`);
    const linksOk = chainRows.body.length > 1 && chainRows.body[0][5] === short(man[0].prev) &&
      chainRows.body.slice(1).every((r, i) => r[5] === chainRows.body[i][6]);
    if (!linksOk) bad++;
    console.log(`${linksOk ? "ok  " : "FAIL"} every row's prev is the entry hash of the row above it: ${chainRows.body[0] ? chainRows.body[0][5] : "(none)"}`);
    /* the note under the empty table is the only sentence that says what the table holds, so it
       has to name the column that was added - otherwise the page gains a field and the copy keeps
       describing the table it had before. */
    const chainNote = await evaluate("(document.getElementById('case-chain-empty')||{}).textContent||''");
    const noteOk = /taken in/i.test(chainNote) && /hash of the entry above it/i.test(chainNote);
    if (!noteOk) bad++;
    console.log(`${noteOk ? "ok  " : "FAIL"} the note under the chain names the intake time it now shows: "${String(chainNote).replace(/\s+/g, " ").trim().slice(0, 80)}"`);
    /* the seal covers the manifest's bytes, and that hash is the one value a reader can check
       against a printed seal without re-hashing anything: the line must show the hash of the
       bytes this tab read, and must say when those bytes are not the ones the seal covers. */
    const manSha = crypto.createHash("sha256").update(fs.readFileSync(path.join(where("bench/web-case"), "manifest.jsonl"))).digest("hex");
    const readMan = async () => JSON.parse(await evaluate(`(function(){var l=document.getElementById('case-manifest-line');
      return JSON.stringify({hidden:l.hidden, sha:document.getElementById('case-manifest').textContent,
        note:document.getElementById('case-manifest-note').textContent});})()`));
    const mOk = await readMan();
    const mOkGood = !mOk.hidden && mOk.sha === manSha && mOk.note === "the manifest the seal covers";
    if (!mOkGood) bad++;
    console.log(`${mOkGood ? "ok  " : "FAIL"} the manifest line shows the hash of the bytes read and that it is the sealed manifest: ${mOk.sha.slice(0, 12)}… / ${mOk.note}`);
    await dropFiles(baseFiles.map(([n, t]) => n === "manifest.jsonl" ? [n, t + "\n"] : [n, t]));
    const mBad = await readMan();
    const mBadOk = !mBad.hidden && mBad.sha !== manSha && /^not the manifest the seal covers/.test(mBad.note);
    if (!mBadOk) bad++;
    console.log(`${mBadOk ? "ok  " : "FAIL"} a manifest edited after sealing says it is not the sealed manifest: ${mBad.sha.slice(0, 12)}… / ${mBad.note.slice(0, 40)}`);
    await dropFiles(baseFiles);

    /* the eleven checks, visible per case: a reader told "eleven checks" should see which
       fired on their case, and the list has to be the tool's own registry, not a copy. */
    await dropFiles(baseFiles);
    const chipsOk = JSON.parse(await evaluate(`(function(){var w=document.getElementById('case-checks-wrap');
      var c=Array.prototype.slice.call(document.getElementById('case-checks').children);
      /* where it lives is part of the claim: "what the eleven checks look for" and the summary line
         below it are statements about the report, so they belong on the report side. Asserted by
         containment, not by finding the text somewhere on the page. */
      return JSON.stringify({hidden:w.hidden, inReport:!!document.querySelector('.bench-out #case-checks-wrap'),
        inInput:!!document.querySelector('.bench-in #case-checks-wrap'),
        n:c.length, bad:c.filter(function(e){return e.classList.contains('bad');}).map(function(e){var k=e.querySelector('.code');return (k||e).textContent;}),
        said:document.getElementById('case-checks-said').textContent});})()`));
    const registry = Number(JSON.parse(fs.readFileSync(path.join(where("results/measurement.json")), "utf8")).checks);
    const chipsCleanOk = !chipsOk.hidden && chipsOk.inReport && !chipsOk.inInput && chipsOk.n === registry &&
      chipsOk.bad.length === 0 && /none fired/.test(chipsOk.said);
    if (!chipsCleanOk) bad++;
    console.log(`${chipsCleanOk ? "ok  " : "FAIL"} an intact case shows ${registry} checks and none fired: ${chipsOk.n} chips, ${chipsOk.said}`);

    await dropFiles(baseFiles.filter(([n]) => n !== "seal.json"));
    const chipsBad = JSON.parse(await evaluate(`(function(){var c=Array.prototype.slice.call(document.getElementById('case-checks').children);
      return JSON.stringify({bad:c.filter(function(e){return e.classList.contains('bad');}).map(function(e){var k=e.querySelector('.code');return (k||e).textContent;}),
        said:document.getElementById('case-checks-said').textContent});})()`));
    const chipsFiredOk = chipsBad.bad.length === 1 && chipsBad.bad[0] === "DSV-008" && /1 fired \(DSV-008\)/.test(chipsBad.said);
    if (!chipsFiredOk) bad++;
    console.log(`${chipsFiredOk ? "ok  " : "FAIL"} a case with one finding marks exactly that check: ${chipsBad.said}`);

    /* An Ed25519 seal: the tab checks it with the public key the reader supplies, through
       WebCrypto, and the report has to be the tool's report in all three states - key
       supplied, no key, wrong key. The seal carries its own public key, which is what makes
       the check possible in a browser at all; who holds that key is still knowledge from
       outside the case, which is why the tool asks for it rather than trusting the seal. */
    {
      /* the case comes from the repository, not from a scratch directory on the machine
         that wrote this: an Ed25519 case in /tmp passed locally for a day and failed the
         moment this harness ran in CI, which is the whole reason a guard nobody's CI runs
         is decorative */
      const edDir = where("bench/web-case-ed25519");
      const edPub = JSON.parse(fs.readFileSync(path.join(edDir, "seal.json"), "utf8")).signature.public_key;
      const edNames = ["case.json", "manifest.jsonl", "seal.json"]
        .concat(fs.readdirSync(path.join(edDir, "artefacts")).map((f) => "artefacts/" + f));
      const edFiles = edNames.map((n) => [n, fs.readFileSync(path.join(edDir, n), "utf8")]);
      const dropWithKey = async (key) => {
        await evaluate("document.getElementById('case-clear').click()");
        await sleep(150);
        const payloadFiles = edFiles.map(([n, text]) => ({ name: n, b64: Buffer.from(text, "utf8").toString("base64") }));
        await evaluate(`(async () => {
          const dt = new DataTransfer();
          ${JSON.stringify(payloadFiles)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
          document.getElementById('case-key').value = ${JSON.stringify(key)};
          document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
          return true; })()`);
        let seen = "";
        for (let i = 0; i < 150; i++) { seen = await evaluate("document.getElementById('case-hash').textContent"); if (seen && seen !== "not checked") break; await sleep(120); }
        return seen;
      };
      const cliPub = (key) => JSON.parse(execFileSync("python3",
        [path.join(ROOT, "dastavej.py"), "verify", edDir, "--json", "--public-key", key], { encoding: "utf8" })).report_sha256;

      const withKey = await dropWithKey(edPub);
      const sealRowKey = await evaluate("document.getElementById('carry-seal').textContent");
      const edOk = withKey === cliPub(edPub) && /^verified: ed25519/.test(sealRowKey);
      if (!edOk) bad++;
      console.log(`${edOk ? "ok  " : "FAIL"} an ed25519 seal checks in the tab with the public key supplied: page ${String(withKey).slice(0, 16)}… cli ${cliPub(edPub).slice(0, 16)}…`);

      const noKey = await dropWithKey("");
      const sealRowNoKey = await evaluate("document.getElementById('carry-seal').textContent");
      const edNoKeyOk = noKey === cliHash(edDir) && /unverified/.test(sealRowNoKey) && /paste the public key/.test(sealRowNoKey);
      if (!edNoKeyOk) bad++;
      console.log(`${edNoKeyOk ? "ok  " : "FAIL"} the same seal without a key is unverified, as the tool reports it: page ${String(noKey).slice(0, 16)}… cli ${cliHash(edDir).slice(0, 16)}…`);

      const wrong = "0".repeat(64);
      const badKey = await dropWithKey(wrong);
      const badSeal = await evaluate("document.getElementById('carry-seal').textContent");
      const badFindings = await evaluate("document.getElementById('case-findings').innerText");
      const edBadOk = badKey === cliPub(wrong) && /does not check it/.test(badSeal) &&
        /the seal was signed by a different key/.test(badFindings);
      if (!edBadOk) bad++;
      console.log(`${edBadOk ? "ok  " : "FAIL"} a public key that did not sign the seal fails in the tab and in the tool: page ${String(badKey).slice(0, 16)}… cli ${cliPub(wrong).slice(0, 16)}…`);
    }

    await dropFiles(baseFiles);
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    const clearedChain = await evaluate("document.getElementById('case-chain').rows.length");
    const clearedOk = clearedChain === 0;
    if (!clearedOk) bad++;
    console.log(`${clearedOk ? "ok  " : "FAIL"} clearing a case empties the chain table: ${clearedChain} rows`);
    await dropFiles(baseFiles);
  }

  // a case that arrives incomplete, which is what a real person sends: no seal,
  // and artefacts with no manifest entry. Each has to produce the tool's finding,
  // not a refusal and not silence.
  const partial = [
    { label: "no seal.json (DSV-008)", dir: "bench/web-case", drop: ["seal.json"], expect: /DSV-008/ },
    { label: "one artefact missing (DSV-002)", dir: "bench/web-case", drop: ["0002_chain-log.txt"], expect: /DSV-002/ },
    { label: "an extra file (DSV-003)", dir: "bench/web-case", extra: { "planted.txt": "not in the manifest\n" }, expect: /DSV-003/ },
  ];
  for (const c of partial) {
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    const files = payload(c.dir).filter((f) => !(c.drop || []).includes(f.name));
    for (const [name, text] of Object.entries(c.extra || {})) files.push({ name, b64: Buffer.from(text, "utf8").toString("base64") });
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(files)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    let seen = "";
    for (let i = 0; i < 60; i++) {
      seen = await evaluate("document.getElementById('case-findings').innerText");
      if (/DSV-/.test(seen)) break;
      await sleep(100);
    }
    const ok = c.expect.test(seen);
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} ${c.label}: ${seen.split("\n").slice(1, 2).join(" ").slice(0, 90)}`);
  }

  // a seal whose fields have the wrong types: both sides must survive it and
  // agree on the report, because a doctored seal is a finding, not a crash
  const mutations = [
    { label: "seal count is a string", mutate: (s) => { s.count = "two"; } },
    { label: "seal root is a number", mutate: (s) => { s.root = 12345; } },
    { label: "signature with no mac", mutate: (s) => { s.signature = { scheme: "hmac-sha256" }; } },
  ];
  for (const m of mutations) {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-seal-"));
    fs.cpSync(path.join(ROOT, "bench/web-case-signed"), dir, { recursive: true });
    const sealPath = path.join(dir, "seal.json");
    const seal = JSON.parse(fs.readFileSync(sealPath, "utf8"));
    m.mutate(seal);
    fs.writeFileSync(sealPath, JSON.stringify(seal, null, 2) + "\n");
    const expected = cliHash(dir, "correct horse battery staple");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(150);
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(payload(dir))}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "correct horse battery staple";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    let got = "";
    for (let i = 0; i < 60; i++) {
      got = await evaluate("document.getElementById('case-hash').textContent");
      if (got && got !== "not checked") break;
      await sleep(100);
    }
    const same = got === expected;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} ${m.label}: page ${got.slice(0, 16)}… cli ${expected.slice(0, 16)}…`);
  }

  // the round trip a stranger actually does: seal in the tab, download the case, verify it
  // on the command line. Every check above hands the page files it already had; this is the
  // only one that takes what the page writes out and puts it through the CLI.
  {
    const dl = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-dl-"));
    await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl });
    await evaluate("document.getElementById('demo-reset').click()");
    await sleep(400);
    await evaluate(`(() => {
      /* a name with a separator in it: the tab has to save it as a file name, or the zip
         carries a path, extractors disagree about it, and the case comes back DSV-002 */
      document.getElementById('demo-paste-name').value = '../../roundtrip.txt';
      document.getElementById('demo-paste-text').value = 'a case sealed in the tab, downloaded, and verified on the command line';
      document.getElementById('demo-paste-add').click();
      /* a passphrase typed into the tab: the case has to come back with a signature the
         CLI can check, or the promise that it never leaves the tab is worth nothing */
      document.getElementById('demo-key').value = 'correct horse battery staple';
      return true; })()`);
    await sleep(400);
    await evaluate("document.getElementById('demo-seal').click()");
    let pageRoot = "";
    for (let i = 0; i < 80; i++) {
      pageRoot = (await evaluate("document.getElementById('demo-root').textContent")) || "";
      if (/^[0-9a-f]{16}/.test(pageRoot)) break;
      await sleep(100);
    }
    await evaluate("document.getElementById('demo-download').click()");
    let zip = null;
    for (let i = 0; i < 80 && !zip; i++) {
      zip = fs.readdirSync(dl).find((f) => f.endsWith(".zip"));
      if (!zip) await sleep(100);
    }
    let ok = false;
    let detail = "no zip appeared in the download directory";
    if (zip && /^[0-9a-f]{16}/.test(pageRoot)) {
      const out = path.join(dl, "case");
      fs.mkdirSync(out);
      /* no entry may carry a traversal or a nested directory: a case folder holds names */
      const entries = execFileSync("unzip", ["-Z1", path.join(dl, zip)], { encoding: "utf8" })
        .split("\n").filter(Boolean);
      const escaped = entries.filter((n) => n.includes("..") || /^artefacts\/.*\//.test(n));
      if (escaped.length) {
        bad++;
        console.log(`FAIL the downloaded zip carries a path, not a file name: ${escaped.join(", ")}`);
      }
      execFileSync("unzip", ["-q", path.join(dl, zip), "-d", out]);
      const report = JSON.parse(execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", out, "--json"],
        { encoding: "utf8" }));
      const keyFile = path.join(dl, "key");
      fs.writeFileSync(keyFile, "correct horse battery staple");
      const signed = JSON.parse(execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", out,
        "--key", keyFile, "--json"], { encoding: "utf8" }));
      const wrongKey = path.join(dl, "wrong-key");
      fs.writeFileSync(wrongKey, "not the passphrase");
      const refused = JSON.parse(execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", out,
        "--key", wrongKey, "--json"], { encoding: "utf8" }));
      const signedOk = signed.seal_signature === "verified"
        && (refused.findings || []).some((f) => f.check === "DSV-009");
      if (!signedOk) {
        bad++;
        console.log("FAIL the seal signed in the tab does not verify with the passphrase: signature "
          + signed.seal_signature + ", wrong key "
          + ((refused.findings || []).map((f) => f.check).join(",") || "no finding"));
      }
      ok = report.verdict === "intact" && report.seal_root.startsWith(pageRoot.slice(0, 16))
        && entries.includes("artefacts/0001_roundtrip.txt");
      detail = `page ${pageRoot.slice(0, 16)}… cli ${report.seal_root.slice(0, 16)}… ${report.verdict}`;
    }
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} sealed in the tab, downloaded, verified by the CLI: ${detail}`);

    /* the same case, exported as MISP from the tab, has to be the file the CLI writes for
       that case: the committed cases are compared above, this is the one the tab just made */
    let mispOk = false;
    let mispDetail = "the tab did not export a MISP event for the case it just sealed";
    await evaluate("document.getElementById('demo-verify').click()");
    await sleep(1200);
    await evaluate("document.getElementById('demo-misp').click()");
    let misp = null;
    for (let i = 0; i < 80 && !misp; i++) {
      misp = fs.readdirSync(dl).find((f) => /^misp-event-.*\.json$/.test(f));
      if (!misp) await sleep(100);
    }
    if (misp && zip) {
      const out = path.join(dl, "case");
      const cliMisp = path.join(dl, "cli-misp.json");
      execFileSync("python3", [path.join(ROOT, "dastavej.py"), "report", "--format", "misp", "--out", cliMisp, out]);
      const a = fs.readFileSync(path.join(dl, misp));
      const b = fs.readFileSync(cliMisp);
      mispOk = a.equals(b);
      mispDetail = mispOk ? `${a.length} bytes, identical to the CLI's` : `tab ${a.length} bytes, cli ${b.length} bytes`;
    }
    if (!mispOk) bad++;
    console.log(`${mispOk ? "ok  " : "FAIL"} MISP event from a case sealed in the tab: ${mispDetail}`);
  }

  // the three buttons a visitor presses in the demo, in the order the copy tells them to:
  // seal the sample, change one byte, see the finding, put it back, see it intact again.
  {
    await evaluate("document.getElementById('demo-reset').click()");
    await sleep(400);
    await evaluate("document.getElementById('demo-sample').click()");
    await sleep(500);
    const sampleCount = (await evaluate("document.getElementById('demo-count').innerText")) || "";
    await evaluate("document.getElementById('demo-seal').click()");
    await sleep(1200);
    const root = (await evaluate("document.getElementById('demo-root').innerText")) || "";
    await evaluate("document.getElementById('demo-tamper').click()");
    await sleep(400);
    await evaluate("document.getElementById('demo-verify').click()");
    let afterTamper = "";
    for (let i = 0; i < 60; i++) {
      afterTamper = await evaluate("document.getElementById('demo-verdict').innerText");
      if (/DSV-/.test(afterTamper)) break;
      await sleep(100);
    }
    await evaluate("document.getElementById('demo-restore').click()");
    await sleep(400);
    await evaluate("document.getElementById('demo-verify').click()");
    let afterRestore = "";
    for (let i = 0; i < 60; i++) {
      afterRestore = await evaluate("document.getElementById('demo-verdict').innerText");
      if (/Intact/.test(afterRestore)) break;
      await sleep(100);
    }
    const ok = /DSV-001/.test(afterTamper) && /Intact/.test(afterRestore) && /^[0-9a-f]{16}/.test(root);
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} sample sealed, one byte changed, put back: `
      + `${sampleCount.split("·").slice(0, 2).join("·").trim()}, root ${root.slice(0, 16)}…, `
      + `${/DSV-001/.test(afterTamper) ? "DSV-001 after the change" : "no DSV-001 after the change"}, `
      + `${/Intact/.test(afterRestore) ? "intact after the restore" : "not intact after the restore"}`);

    /* a key made in the tab: WebCrypto will not export an Ed25519 seed raw, so the page takes the
       last 32 bytes of PKCS#8. That is only right if the seed it downloads is the seed the tool
       reads, so the case sealed here has to verify on the CLI with the public key the page
       printed - and stay unverified without it. */
    {
      const dl2 = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-signed-"));
      await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl2 });
      await evaluate("document.getElementById('demo-reset').click()");
      await sleep(300);
      await evaluate(`(() => {
        document.getElementById('demo-paste-name').value = 'signed.txt';
        document.getElementById('demo-paste-text').value = 'sealed with a key made in the tab';
        document.getElementById('demo-paste-add').click();
        document.getElementById('demo-key').value = '';
        return true; })()`);
      await sleep(300);
      await evaluate("document.getElementById('demo-keygen').click()");
      let said = "";
      for (let i = 0; i < 80; i++) {
        said = (await evaluate("document.getElementById('demo-key-said').textContent")) || "";
        if (/[0-9a-f]{64}/.test(said)) break;
        await sleep(100);
      }
      const pub = (said.match(/[0-9a-f]{64}/) || [""])[0];
      await evaluate("document.getElementById('demo-seal').click()");
      let root = "";
      for (let i = 0; i < 80; i++) {
        root = (await evaluate("document.getElementById('demo-root').textContent")) || "";
        if (/^[0-9a-f]{16}/.test(root)) break;
        await sleep(100);
      }
      const before = new Set(fs.readdirSync(dl2));
      await evaluate("document.getElementById('demo-download').click()");
      let zip2 = null;
      for (let i = 0; i < 80 && !zip2; i++) {
        zip2 = fs.readdirSync(dl2).find((f) => f.endsWith(".zip") && !before.has(f));
        if (!zip2) await sleep(100);
      }
      let okSigned = false;
      let detail2 = "no zip appeared";
      if (zip2 && pub) {
        const out2 = path.join(dl2, "signed");
        fs.mkdirSync(out2, { recursive: true });
        execFileSync("unzip", ["-qo", path.join(dl2, zip2), "-d", out2]);
        const withPub = JSON.parse(execFileSync("python3",
          [path.join(ROOT, "dastavej.py"), "verify", out2, "--public-key", pub, "--json"], { encoding: "utf8" }));
        const noKey = JSON.parse(execFileSync("python3",
          [path.join(ROOT, "dastavej.py"), "verify", out2, "--json"], { encoding: "utf8" }));
        const seed = path.join(dl2, "dastavej-key.seed");
        const seedOk = fs.existsSync(seed) && fs.statSync(seed).size === 32;
        okSigned = withPub.seal_signature === "verified" && withPub.verdict === "intact" &&
          noKey.seal_signature === "unverified" && seedOk;
        detail2 = `${pub.slice(0, 12)}… ${withPub.seal_signature} / without a key ${noKey.seal_signature}` +
          (seedOk ? ", seed 32 bytes" : ", no 32-byte seed downloaded");
      }
      if (!okSigned) bad++;
      console.log(`${okSigned ? "ok  " : "FAIL"} a key made in the tab seals a case the CLI verifies with its public key: ${detail2}`);
    }
  }

  // the report a reader downloads from the check section, against the file the CLI writes
  {
    const dl = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-report-"));
    await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl });
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(200);
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(payload("bench/web-case"))}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('case-key').value = "";
      document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    /* wait for the hash of the case just dropped, not merely for any hash: after the blocks
       above the tab still holds a previous case, and a report downloaded too early is that
       case's report - which is how this check first reported 577 bytes against 331 */
    const expectedReport = cliHash("bench/web-case", "");
    for (let i = 0; i < 60; i++) {
      const h = await evaluate("document.getElementById('case-hash').textContent");
      if (h === expectedReport) break;
      await sleep(100);
    }
    await evaluate("document.getElementById('case-report').click()");
    let file = null;
    for (let i = 0; i < 60 && !file; i++) {
      file = fs.readdirSync(dl).find((f) => f.endsWith(".json"));
      if (!file) await sleep(100);
    }
    const cliText = execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", where("bench/web-case"), "--json"],
      { encoding: "utf8" });
    const pageText = file ? fs.readFileSync(path.join(dl, file), "utf8") : "";
    const same = Boolean(file) && pageText === cliText;
    if (!same) bad++;
    console.log(`${same ? "ok  " : "FAIL"} the downloaded report is the CLI's report file: `
      + `${file ? pageText.length + " bytes vs " + cliText.length : "no report was downloaded"}`);
  }

  /* ?run=1 is the entry point the landing page's "Use now" needs: the page has to arrive
     already computing and printing a verdict, not wait for a second press. Measured as the
     verdict text and hash with no click at all. */
  {
    await send("Page.navigate", { url: URL_BASE + (URL_BASE.includes("?") ? "&" : "?") + "run=1" });
    await sleep(1500);
    let said = "", hash = "";
    for (let i = 0; i < 100; i++) {
      said = await evaluate("document.getElementById('case-verdict').innerText").catch(() => "");
      hash = await evaluate("document.getElementById('case-hash').textContent").catch(() => "");
      if (hash && hash !== "not checked") break;
      await sleep(100);
    }
    const ok = /intact|altered|finding/i.test(said) && hash && hash !== "not checked";
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} ?run=1 arrives with a verdict, no click: "${String(said).replace(/\n/g, " ").slice(0, 60)}" ${String(hash).slice(0, 16)}…`);
  }

  /* The page says it takes up to 200 files "and past either it names the files it did not add
     rather than dropping them quietly". Measured here: 205 one-byte files go in, 200 are taken,
     and the five that are not are named with the reason. A cap that silently drops evidence would
     be the worst version of this page, so the sentence and the behaviour are held together. */
  {
    await send("Page.navigate", { url: URL_BASE });
    await sleep(2000);
    const many = [];
    for (let i = 0; i < 205; i++) many.push({ name: "f" + String(i).padStart(3, "0") + ".txt", b64: Buffer.from("x").toString("base64") });
    await evaluate(`(async () => {
      const dt = new DataTransfer();
      ${JSON.stringify(many)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
      document.getElementById('demo-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
      return true; })()`);
    let said = "", count = "";
    for (let i = 0; i < 150; i++) {
      said = await evaluate("document.getElementById('demo-verdict').innerText");
      count = await evaluate("document.getElementById('demo-count') ? document.getElementById('demo-count').innerText : ''");
      if (/Not added|added/i.test(said)) break;
      await sleep(100);
    }
    const named = (String(said).match(/f\d{3}\.txt/g) || []).length;
    const ok = /\b200 artefacts\b/.test(String(count)) && named === 5 && /more than 200 files/.test(String(said));
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} the 200-file cap names what it did not add: ${named} named, count "${String(count).replace(/\s+/g, " ").slice(0, 40)}"`);
  }

  /* `add --unpack` takes a zip and records the archive and each member as its own artefact. The tab
     could not do it at all, so the one step an examiner most often starts with was CLI-only. The
     guard builds the archives here, reads their member list with python's zipfile - the archive's own
     central directory, not what the page says it recorded - and compares the page's manifest against
     it: names in archive order, and each member's sha256 against the sha256 of the bytes python read
     out of that member. The three refusals are checked one at a time, in the tool's own words. */
  {
    const zipDir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-zip-"));
    const build = [
      "import sys, zipfile, os",
      "d = sys.argv[1]",
      "def w(path, entries, symlink=None):",
      "    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as z:",
      "        for name, data in entries:",
      "            z.writestr(name, data)",
      "w(os.path.join(d, 'good.zip'), [('m.txt', b'alpha\\n'), ('n.txt', b'beta beta beta\\n' * 20)])",
      "w(os.path.join(d, 'unsafe.zip'), [('../evil.txt', b'x')])",
      "w(os.path.join(d, 'dup.zip'), [('a/x.txt', b'one'), ('b/x.txt', b'two')])",
      "with zipfile.ZipFile(os.path.join(d, 'link.zip'), 'w') as z:",
      "    i = zipfile.ZipInfo('link.txt'); i.external_attr = (0o120777 << 16); z.writestr(i, 'target')",
      "import json",
      "out = {}",
      "for n in ('good.zip',):",
      "    with zipfile.ZipFile(os.path.join(d, n)) as z:",
      "        out[n] = [(i.filename, z.read(i.filename).hex()) for i in z.infolist()]",
      "print(json.dumps(out))",
    ].join("\n");
    const zipInfo = JSON.parse(execFileSync("python3", ["-c", build, zipDir], { encoding: "utf8" }));
    const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex");
    const dropIntoDemo = async (filePath) => {
      const bytes = fs.readFileSync(filePath).toString("base64");
      const name = path.basename(filePath);
      await evaluate(`(async () => {
        const dt = new DataTransfer();
        const bin = atob(${JSON.stringify(bytes)});
        const buf = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
        dt.items.add(new File([buf], ${JSON.stringify(name)}));
        document.getElementById('demo-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
        return true; })()`);
      let said = "";
      for (let i = 0; i < 120; i++) {
        said = await evaluate("document.getElementById('demo-verdict').innerText");
        if (/added|Not added/i.test(said)) break;
        await sleep(100);
      }
      return said;
    };

    await send("Page.navigate", { url: URL_BASE });
    await sleep(2000);
    const goodSaid = await dropIntoDemo(path.join(zipDir, "good.zip"));
    const wanted = [["good.zip", fs.readFileSync(path.join(zipDir, "good.zip"))]]
      .concat(zipInfo["good.zip"].map(([n, hex]) => [n, Buffer.from(hex, "hex")]));
    let rows = [];
    for (let i = 0; i < 40; i++) {
      rows = JSON.parse(await evaluate(`(function(){var t=document.getElementById('demo-files');var out=[];for(var i=1;i<t.rows.length;i++){var c=t.rows[i].cells;out.push([c[0].textContent.trim(),c[1].textContent.trim(),c[2].textContent.trim(),c[3].textContent.trim()]);}return JSON.stringify(out);})()`));
      if (rows.length >= 3) break;
      await sleep(100);
    }
    /* seal, so the hashes are the page's own and can be compared with python's bytes */
    await evaluate("document.getElementById('demo-seal').click()");
    let man = [];
    for (let i = 0; i < 120; i++) {
      man = JSON.parse(await evaluate(`(function(){var t=document.getElementById('demo-manifest');var out=[];for(var i=1;i<t.rows.length;i++){var c=t.rows[i].cells;out.push([c[0].textContent.trim(),c[1].textContent.trim(),c[2].textContent.trim(),c[3].textContent.trim()]);}return JSON.stringify(out);})()`));
      if (man.length >= 3) break;
      await sleep(100);
    }
    const namesOk = man.length === wanted.length &&
      man.every((r, i) => r[1] === String(i + 1).padStart(4, "0") + "_" + wanted[i][0]);
    const bytesOk = man.length === wanted.length &&
      man.every((r, i) => r[3] === sha(wanted[i][1]).slice(0, 12) + "\u2026");
    if (!namesOk || !bytesOk) bad++;
    console.log(`${namesOk && bytesOk ? "ok  " : "FAIL"} a dropped zip becomes the archive and each member, in archive order and byte for byte: ${man.map((r) => r[1]).join(" | ")} (${goodSaid.slice(0, 60)})`);

    const refusals = [
      ["unsafe.zip", /leaves the folder it is unpacked into/, "a member whose path leaves the folder"],
      ["link.zip", /holds a symlink/, "a symlink"],
      ["dup.zip", /two members named/, "two members with one name"],
    ];
    for (const [file, want, label] of refusals) {
      await send("Page.navigate", { url: URL_BASE });
      await sleep(1500);
      const said = await dropIntoDemo(path.join(zipDir, file));
      const ok = want.test(said) && /Not added/.test(said);
      if (!ok) bad++;
      console.log(`${ok ? "ok  " : "FAIL"} the tab refuses ${label}: ${String(said).replace(/\s+/g, " ").slice(0, 110)}`);
    }
  }

  /* what `--fail-on` would exit with, at every threshold. The page used to print one hardcoded
     sentence about `--fail-on high`; now it computes the exit code for the threshold the reader
     picks, so the tool is run at each threshold on the same cases and the two have to agree. A
     page that says "exits 0" where the tool exits 1 is a build that passes in the browser and
     fails in CI, which is the whole reason the flag exists. */
  {
    const copyCase = (mutate) => {
      const dir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-failon-"));
      for (const rel of ["manifest.jsonl", "seal.json", "case.json"]) {
        const from = path.join(ROOT, "bench/web-case", rel);
        if (fs.existsSync(from)) fs.copyFileSync(from, path.join(dir, rel));
      }
      fs.mkdirSync(path.join(dir, "artefacts"));
      for (const f of fs.readdirSync(path.join(ROOT, "bench/web-case/artefacts"))) {
        fs.copyFileSync(path.join(ROOT, "bench/web-case/artefacts", f), path.join(dir, "artefacts", f));
      }
      if (mutate) mutate(dir);
      return dir;
    };
    const cases = [
      { dir: copyCase((d) => fs.rmSync(path.join(d, "seal.json"))), label: "no seal (one low finding)" },
      { dir: copyCase((d) => {
          const f = path.join(d, "artefacts", fs.readdirSync(path.join(d, "artefacts"))[0]);
          const b = fs.readFileSync(f); b[0] = b[0] ^ 0xff; fs.writeFileSync(f, b);
        }), label: "one byte changed" },
    ];
    const thresholds = ["none", "informational", "low", "medium", "high", "critical"];
    for (const { dir, label } of cases) {
      await evaluate("document.getElementById('case-clear').click()");
      await sleep(150);
      const files = payload(dir);
      await evaluate(`(async () => {
        const dt = new DataTransfer();
        ${JSON.stringify(files)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
        document.getElementById('case-key').value = "";
        document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
        return true; })()`);
      for (let i = 0; i < 120; i++) {
        const h = await evaluate("document.getElementById('case-hash').textContent");
        if (h && h !== "not checked") break;
        await sleep(100);
      }
      const disagree = [];
      for (const th of thresholds) {
        await evaluate(`(function(){var s=document.getElementById('case-fail-on'); s.value=${JSON.stringify(th)}; s.dispatchEvent(new Event('change')); return true;})()`);
        await sleep(120);
        const line = String(await evaluate("document.getElementById('case-sev').textContent"));
        let cliCode = 0;
        if (th !== "none") {
          try {
            execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", dir, "--fail-on", th], { encoding: "utf8", stdio: "pipe" });
          } catch (e) { cliCode = e.status; }
        }
        const m = line.match(/this case exits (\d)/);
        const pageCode = m ? Number(m[1]) : (th === "none" && /no --fail-on the tool exits 0/.test(line) ? 0 : null);
        if (pageCode !== cliCode) disagree.push(`${th}: page ${pageCode}, cli ${cliCode}`);
      }
      const ok = disagree.length === 0;
      if (!ok) bad++;
      console.log(`${ok ? "ok  " : "FAIL"} --fail-on, ${label}: the page's exit code is the tool's at all six thresholds${ok ? "" : " - " + disagree.join("; ")}`);
    }
  }

  /* a witness record made in the tab: the page could verify one and not make one, which left the
     CLI as the only way to produce the claim the page is built to check. The proof is the tool's
     own verdict - the record the tab hands over is written into the case folder and `verify` has to
     report it verified, naming the witness - and then the page has to verify its own record when
     the case comes back with it. */
  {
    const wDir = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-witness-tab-"));
    const wSrc = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-witness-src-"));
    const cli = (args) => execFileSync("python3", [path.join(ROOT, "dastavej.py"), ...args], { encoding: "utf8" });
    cli(["init", wDir, "--case-id", "witnessed-in-the-tab", "--examiner", "harness"]);
    fs.writeFileSync(path.join(wSrc, "a.txt"), "first artefact\n");
    fs.writeFileSync(path.join(wSrc, "b.txt"), "second artefact\n");
    cli(["add", wDir, path.join(wSrc, "a.txt"), path.join(wSrc, "b.txt")]);
    cli(["seal", wDir]);
    const dropDir = async (dir) => {
      await evaluate("document.getElementById('case-clear').click()");
      await sleep(150);
      const files = payload(dir);
      await evaluate(`(async () => {
        const dt = new DataTransfer();
        ${JSON.stringify(files)}.forEach(f => { const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
          for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i); dt.items.add(new File([buf], f.name)); });
        document.getElementById('case-key').value = "";
        document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
        return true; })()`);
      for (let i = 0; i < 120; i++) {
        const h = await evaluate("document.getElementById('case-hash').textContent");
        if (h && h !== "not checked") break;
        await sleep(100);
      }
    };
    await dropDir(wDir);
    await evaluate(`(() => {
      window.__witness = null;
      const orig = URL.createObjectURL;
      URL.createObjectURL = function (blob) {
        blob.text().then(function (t) { window.__witness = t; });
        return orig.call(URL, blob);
      };
      document.getElementById('case-witness-name').value = "second examiner";
      return true; })()`);
    await evaluate("document.getElementById('case-witness-sign').click()");
    let made = null;
    for (let i = 0; i < 60 && (made === null || made === undefined); i++) {
      await sleep(100);
      made = await evaluate("window.__witness");
    }
    if (made === null || made === undefined) {
      bad++;
      console.log("FAIL a witness record made in the tab: the button produced no bytes");
    } else {
      fs.writeFileSync(path.join(wDir, "witness.json"), made);
      const verified = JSON.parse(execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", wDir, "--json"], { encoding: "utf8" }));
      const cliOk = verified.witness && verified.witness.status === "verified" && verified.witness.witness === "second examiner";
      if (!cliOk) bad++;
      console.log(`${cliOk ? "ok  " : "FAIL"} the tool verifies the witness record the tab made: ${JSON.stringify(verified.witness || null).slice(0, 90)}`);
      await dropDir(wDir);
      const row = String(await evaluate("document.getElementById('carry-witness').textContent"));
      const pageOk = /verified/.test(row) && /second examiner/.test(row);
      if (!pageOk) bad++;
      console.log(`${pageOk ? "ok  " : "FAIL"} and the page verifies its own record when the case comes back: ${row.slice(0, 90)}`);
    }
  }

  /* the console, last, over every scenario above: a thrown exception or a failed subresource
     is a glitch even when every hash matched */
  {
    const ok = pageErrors.length === 0;
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} the page logged no errors while it worked: ${pageErrors.length}`
      + (pageErrors.length ? " - " + pageErrors.slice(0, 3).join(" | ").slice(0, 220) : ""));
  }

  console.log(bad ? `${bad} case(s) disagree with the tool` : "the page's report hash is the tool's report hash on all cases");
  process.exitCode = bad ? 1 : 0;
}

main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => { chrome.kill("SIGKILL"); });
