#!/usr/bin/env node
/* A 200 MB case, dropped into the deployed page: same report, and how long it takes.
 *
 * The tab's report is the tool's report for the committed fixtures, which are
 * small. This is the same claim at the size where it could stop being true: one
 * 200 MB artefact, sealed by the CLI, dropped into the page's check-case section,
 * with report_sha256 compared against `dastavej.py verify --json` for the same
 * case. The bytes are made inside the page (MB megabytes of zeros) because
 * shipping them through the debugger would mean ~270 MB of base64 and would
 * measure the harness, not the page.
 *
 * Needs a browser and the CLI, so it is not in CI. Run it before a push that
 * touches demo.js, alongside check_tab_report.mjs.
 *
 *   node scripts/check_big_case.mjs --url https://samrudh2006.github.io/dastavej/
 *   node scripts/check_big_case.mjs --url http://127.0.0.1:8765/ --mb 50
 */
import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const URL_BASE = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:8765/";
const mbFlag = args.indexOf("--mb");
const MB = mbFlag >= 0 ? Number(args[mbFlag + 1]) : 200;
const PORT = 9400 + (process.pid % 500);

// the case: one artefact of MB megabytes of zeros, sealed by the tool
const work = fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-big-"));
const caseDir = path.join(work, "case");
const artefact = path.join(work, "zeros.bin");
fs.writeFileSync(artefact, Buffer.alloc(MB * 1024 * 1024));
for (const argv of [["init", caseDir, "--case-id", "BIG-" + MB],
                    ["add", caseDir, artefact],
                    ["seal", caseDir]]) {
  execFileSync("python3", [path.join(ROOT, "dastavej.py")].concat(argv), { stdio: "ignore" });
}
const cliHash = JSON.parse(execFileSync("python3", [path.join(ROOT, "dastavej.py"), "verify", caseDir, "--json"],
  { encoding: "utf8" })).report_sha256;

const b64 = (p) => fs.readFileSync(p).toString("base64");
const small = ["manifest.jsonl", "seal.json", "case.json"].map((name) => ({
  name, b64: b64(path.join(caseDir, name)),
}));
const artefactName = fs.readdirSync(path.join(caseDir, "artefacts"))[0];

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
  ws.onmessage = (m) => { const d = JSON.parse(m.data); if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); } };
  const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
  const evaluate = async (expression) => {
    const d = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
    if (d.result?.exceptionDetails) throw new Error(JSON.stringify(d.result.exceptionDetails.exception?.description));
    return d.result?.result?.value;
  };
  await send("Runtime.enable");
  await sleep(2000);
  console.log(`checking ${URL_BASE} with a ${MB} MB case`);
  const ready = await evaluate("!!document.getElementById('case-clear') && !!document.getElementById('case-drop')");
  if (!ready) throw new Error(`${URL_BASE} does not have the case-check controls: not the page this checks`);

  const script = `(async () => {
    const dt = new DataTransfer();
    ${JSON.stringify(small)}.forEach(f => {
      const bin = atob(f.b64); const buf = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
      dt.items.add(new File([buf], f.name));
    });
    const chunk = new Uint8Array(1024 * 1024);
    const parts = []; for (let i = 0; i < ${MB}; i++) parts.push(chunk);
    dt.items.add(new File(parts, ${JSON.stringify(artefactName)}));
    document.getElementById('case-key').value = "";
    const t0 = performance.now();
    document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    let hash = "";
    for (let i = 0; i < 1200; i++) {
      hash = document.getElementById('case-hash').textContent;
      if (hash && hash !== "not checked") break;
      await new Promise(r => setTimeout(r, 50));
    }
    const ms = Math.round(performance.now() - t0);
    const heap = performance.memory ? Math.round(performance.memory.usedJSHeapSize / (1024 * 1024)) : null;
    return JSON.stringify({
      ms, hash, heapMB: heap,
      verdict: document.getElementById('case-verdict').innerText.replace(/\\n/g, " ").slice(0, 120),
      count: document.getElementById('case-count').textContent
    });
  })()`;
  const got = JSON.parse(await evaluate(script));
  const same = got.hash === cliHash;
  console.log(`${same ? "ok  " : "FAIL"} ${MB} MB case: page ${String(got.hash).slice(0, 16)}… cli ${cliHash.slice(0, 16)}…`);
  console.log(`     ${got.count}, ${got.ms} ms from drop to report, heap ${got.heapMB} MB`);
  if (!same) console.log(`     page said: ${got.verdict}`);
  ws.close();
  process.exitCode = same ? 0 : 1;
}

main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => { chrome.kill("SIGKILL"); });
