#!/usr/bin/env node
/* The page has to fit the phone it is opened on.
 *
 * A reader on a 320 px phone is the smallest screen this page is meant for, and horizontal
 * overflow is the glitch that makes a page feel broken: the text runs off the side, a table
 * pushes the layout wide, and the reader scrolls sideways to read a sentence. This loads the
 * page at six widths and fails if anything sticks out past the viewport, naming the element
 * that did.
 *
 *   node scripts/check_widths.mjs --url https://samrudh2006.github.io/dastavej/
 *   node scripts/check_widths.mjs --url http://127.0.0.1:8765/
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const URL_BASE = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:8765/";
const WIDTHS = [320, 360, 390, 414, 768, 1024];
const PORT = 9450 + (process.pid % 140);

const chrome = spawn("google-chrome", [
  "--headless=new", "--remote-debugging-port=" + PORT, "--no-sandbox", "--disable-gpu",
  "--hide-scrollbars", "--user-data-dir=" + fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-w-")),
  "about:blank",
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
  const evaluate = async (expression) => (await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true })).result?.result?.value;
  await send("Runtime.enable");
  console.log(`checking ${URL_BASE} at ${WIDTHS.join(", ")} px`);
  let bad = 0;
  for (const width of WIDTHS) {
    await send("Emulation.setDeviceMetricsOverride", { width, height: 800, deviceScaleFactor: 1, mobile: width < 500 });
    await send("Page.navigate", { url: URL_BASE });
    await sleep(2200);
    /* measured against the width this run asked for, not window.innerWidth: a body wider than
       the viewport makes Chrome widen the layout viewport instead of scrolling, so
       scrollWidth - innerWidth reads 0 on exactly the page this guard exists to catch. */
    const overflow = await evaluate(`document.documentElement.scrollWidth - ${width}`);
    const worst = await evaluate(`(() => {
      let worst = null;
      for (const el of document.querySelectorAll('*')) {
        const r = el.getBoundingClientRect();
        if (r.right > ${width} + 1) {
          const over = Math.round(r.right - ${width});
          if (!worst || over > worst.over) worst = { over, what: el.tagName.toLowerCase() + (el.id ? "#" + el.id : "") };
        }
      }
      return JSON.stringify(worst);
    })()`);
    const ok = overflow <= 0;
    if (!ok) bad++;
    console.log(`${ok ? "ok  " : "FAIL"} ${width} px: ${overflow}px of horizontal overflow${ok ? "" : " - " + worst}`);
  }
  ws.close();
  process.exitCode = bad ? 1 : 0;
}

main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => { chrome.kill("SIGKILL"); });
