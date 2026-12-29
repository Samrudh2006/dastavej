#!/usr/bin/env node
/* The tab's 250 MB cap, dropped on: the page promises it names what it did not add.
 *
 * The page says "Sealing your own files, the tab takes up to 200 files and 250 MB at a time, and past either it names the
 * files it did not add rather than dropping them quietly". The file count is measured in
 * check_tab_report.mjs; the byte cap was measured nowhere, and a cap that silently dropped the
 * reader's evidence would be the worst failure this page can have, so it is measured here.
 *
 * The two files are 126 MiB each, built from repeated references to one 1 MiB chunk: the Blob
 * sizes add up to 252 MiB while the tab holds a megabyte, so this measures the cap and not the
 * machine's memory.
 *
 *   node scripts/check_size_cap.mjs --url https://samrudh2006.github.io/dastavej/
 *   node scripts/check_size_cap.mjs --url http://127.0.0.1:8765/
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const URL_BASE = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:8765/";
const PORT = 9900 + (process.pid % 400);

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
  console.log(`checking ${URL_BASE} with two 126 MiB files`);
  const ready = await evaluate("!!document.getElementById('demo-drop') && !!document.getElementById('demo-verdict')");
  if (!ready) throw new Error(`${URL_BASE} does not have the seal drop zone: not the page this checks`);

  const said = await evaluate(`(async () => {
    const chunk = new Uint8Array(1024 * 1024);
    const parts = []; for (let i = 0; i < 126; i++) parts.push(chunk);
    const dt = new DataTransfer();
    dt.items.add(new File(parts, "past-cap-one.bin"));
    dt.items.add(new File(parts, "past-cap-two.bin"));
    const zone = document.getElementById('demo-drop');
    zone.dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    await new Promise(r => setTimeout(r, 500));
    const box = document.getElementById('demo-verdict');
    return JSON.stringify({ text: box.innerText.replace(/\\n/g, " "), cls: box.className,
      count: (document.getElementById('demo-count') || {}).textContent || "" });
  })()`);
  const got = JSON.parse(said);
  /* the cap is on the case's total, so the first 126 MiB file is taken and the second is the
     one that would go past it. What the page promises is that the one it did not add is named:
     a silent drop would leave the reader sealing a case that is missing their evidence. */
  const named = /past-cap-two\.bin/.test(got.text);
  const cap = /250(\.00)? MB/.test(got.text);
  const refused = /\bbad\b/.test(got.cls) && !/sealed/i.test(got.text);
  const counted = /1 artefact · 126\.00 MB/.test(got.count);
  const ok = named && cap && refused && counted;
  console.log(`${ok ? "ok  " : "FAIL"} 252 MiB across two files: ${got.text.slice(0, 160)} | ${got.count}`);
  ws.close();
  process.exitCode = ok ? 0 : 1;
}

main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => { chrome.kill("SIGKILL"); });
