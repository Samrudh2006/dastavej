#!/usr/bin/env node
/* The page's first section, measured the way a stranger meets it: type files in, seal, download,
 * and let the tool verify the zip that lands on disk. Two genuinely different inputs have to
 * produce two genuinely different cases - different seal roots, different report hashes,
 * different artefact counts - and on both the page's own check of the same bytes has to be the
 * CLI's report, down to report_sha256. Nothing here is precomputed: every number comes from the
 * run, and the case is the file the button handed the browser.
 *
 * This needs a browser, so it is not in CI. Run it against the live page before a push that
 * touches demo.js, and after the Pages build:
 *
 *   node scripts/check_seal_path.mjs --url https://samrudh2006.github.io/dastavej/
 */

import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = "/workspace/dastavej";
const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const URL_BASE = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:8765/";

const PORT = 9700 + (process.pid % 90);
const chrome = spawn("google-chrome", [
  "--headless=new", "--remote-debugging-port=" + PORT, "--no-sandbox", "--disable-gpu",
  "--user-data-dir=" + fs.mkdtempSync(path.join(os.tmpdir(), "seal-chrome-")), "about:blank",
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
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } };
  const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const evaluate = async (expression) => {
    const d = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (d.result?.exceptionDetails) throw new Error(JSON.stringify(d.result.exceptionDetails.exception?.description));
    return d.result?.result?.value;
  };
  await send("Runtime.enable");
  await sleep(2500);
  console.log("checking " + URL_BASE);

  const dl = fs.mkdtempSync(path.join(os.tmpdir(), "seal-dl-"));
  await send("Browser.setDownloadBehavior", { behavior: "allow", downloadPath: dl });

  async function sealSet(label, files, passphrase) {
    await evaluate("document.getElementById('demo-reset').click()");
    await evaluate("document.getElementById('case-clear').click()");
    await sleep(300);
    for (const [name, text] of files) {
      await evaluate(`(() => {
        document.getElementById('demo-paste-name').value = ${JSON.stringify(name)};
        document.getElementById('demo-paste-text').value = ${JSON.stringify(text)};
        document.getElementById('demo-paste-add').click();
        return true;
      })()`);
      await sleep(150);
    }
    const count = await evaluate("document.getElementById('demo-count').textContent");
    await evaluate(`(() => {
      document.getElementById('demo-key').value = ${JSON.stringify(passphrase)};
      document.getElementById('demo-seal').click();
      return true;
    })()`);
    await sleep(900);
    const root = await evaluate("document.getElementById('demo-root').textContent");
    const verdict = (await evaluate("document.getElementById('demo-verdict').innerText")).replace(/\n/g, " ").slice(0, 120);
    // the download is the case on disk: unzip it and let the CLI verify it
    const before = fs.readdirSync(dl).filter((f) => f.endsWith(".zip"));
    await evaluate("document.getElementById('demo-download').click()");
    await sleep(1500);
    const after = fs.readdirSync(dl).filter((f) => f.endsWith(".zip"));
    const fresh = after.filter((f) => !before.includes(f));
    if (!fresh.length) throw new Error(label + ": the download produced no zip");
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "seal-case-"));
    execFileSync("python3", ["-c", `
import sys, zipfile
zipfile.ZipFile(sys.argv[1]).extractall(sys.argv[2])
`, path.join(dl, fresh[0]), dir]);
    const argv = [path.join(ROOT, "dastavej.py"), "verify", dir, "--json"];
    let cliBody;
    if (passphrase) {
      const kf = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "seal-key-")), "key");
      fs.writeFileSync(kf, passphrase);
      argv.push("--key", kf);
    }
    cliBody = JSON.parse(execFileSync("python3", argv, { encoding: "utf8" }));
    // and the page's own check of the same bytes
    await evaluate("document.getElementById('demo-check').click()");
    let pageHash = "";
    for (let i = 0; i < 120; i++) {
      pageHash = await evaluate("document.getElementById('case-hash').textContent");
      if (pageHash && pageHash !== "not checked") break;
      await sleep(100);
    }
    const artefactNames = fs.readdirSync(path.join(dir, "artefacts")).sort();
    console.log(`\n== ${label}`);
    console.log(`   page count : ${count}`);
    console.log(`   seal root  : ${root}`);
    console.log(`   artefacts  : ${artefactNames.join(", ")} (${cliBody.artefacts})`);
    console.log(`   cli        : ${cliBody.verdict} ${cliBody.report_sha256.slice(0, 16)}… signature ${cliBody.seal_signature || "none"}`);
    console.log(`   page check : ${pageHash.slice(0, 16)}… ${pageHash === cliBody.report_sha256 ? "(the cli's report)" : "(DIFFERENT)"}`);
    return { root, hash: cliBody.report_sha256, artefacts: cliBody.artefacts, verdict: cliBody.verdict, agree: pageHash === cliBody.report_sha256, zip: fresh[0] };
  }

  const a = await sealSet("input A: two files, sealed with a passphrase", [["notes.txt", "first note"], ["list.csv", "a,b\n1,2\n"]], "case alpha passphrase");
  const b = await sealSet("input B: one different file, sealed with no passphrase", [["different-name.md", "a completely different exhibit, longer than the other one\n"]], "");
  console.log("\n== the two inputs");
  console.log(`   roots differ     : ${a.root !== b.root}`);
  console.log(`   report hashes differ: ${a.hash !== b.hash}`);
  console.log(`   artefact counts  : ${a.artefacts} vs ${b.artefacts}`);
  console.log(`   page == cli on both: ${a.agree && b.agree}`);
  const ok = a.root !== b.root && a.hash !== b.hash && a.artefacts === 2 && b.artefacts === 1 && a.agree && b.agree;
  console.log(ok ? "PASS" : "FAIL");
  if (!ok) process.exitCode = 1;
}
main().then(() => { chrome.kill(); process.exit(0); }, (e) => { console.error(e); chrome.kill(); process.exit(1); });
