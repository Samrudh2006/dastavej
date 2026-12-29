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
const WIDTHS = [320, 360, 390, 414, 768, 1024, 1120];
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

    /* The page has states, and a state is where this guard missed a 654px page at 390: with the
       sample case loaded the report printed its manifest hash as one unbreakable 64-character
       token, which pushed the document 264px wide while the empty page measured clean. Measure
       the loaded state too, and require that it actually loaded. */
    await send("Page.navigate", { url: URL_BASE + (URL_BASE.includes("?") ? "&" : "?") + "case=web&run=1" });
    await sleep(4200);
    const loaded = await evaluate("document.getElementById('case-hash') ? document.getElementById('case-hash').textContent : ''");
    /* A loaded page settles: the case report and the workbench render in stages, and a width
       read mid-render once reported 334px of overflow from a table that sits in its own
       scrolling box and never widens the document. Judge the width only once two reads 400ms
       apart agree, so a transient is not a fault and a real overflow still is one. */
    let overflowLoaded = null;
    for (let i = 0; i < 12; i++) {
      const a = await evaluate("document.documentElement.scrollWidth");
      await sleep(400);
      const b = await evaluate("document.documentElement.scrollWidth");
      if (a === b) { overflowLoaded = b - width; break; }
    }
    if (overflowLoaded === null) overflowLoaded = 9999;
    const worstLoaded = await evaluate(`(() => {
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
    const okLoaded = overflowLoaded <= 0 && !!loaded && loaded !== "not checked";
    if (!okLoaded) bad++;
    console.log(`${okLoaded ? "ok  " : "FAIL"} ${width} px with the sample case loaded: ${overflowLoaded}px of horizontal overflow${okLoaded ? "" : " - " + (worstLoaded || "the case did not load")}`);

    /* A table wider than the box it sits in hides a column behind a scroll, and the document
       never widens, so the overflow checks above call that page clean. It is how a phone lost the
       tamper table's Result column and how the chain table lost 60px of its last column at 1000:
       measured here as each table against its own scroll container. */
    const hidden = JSON.parse(await evaluate(`(() => {
      const out = [];
      for (const tb of document.querySelectorAll('table')) {
        let box = tb.parentElement;
        while (box && box !== document.body) {
          const ox = getComputedStyle(box).overflowX;
          if (ox === 'auto' || ox === 'scroll' || ox === 'hidden') break;
          box = box.parentElement;
        }
        if (!box || box === document.body) box = tb.parentElement;
        const w = Math.round(tb.getBoundingClientRect().width);
        const cw = Math.round(box.clientWidth);
        const cut = Math.round(box.scrollWidth - box.clientWidth);
        if (w > cw + 1 || cut > 1) out.push({ table: tb.id || tb.className, w, cw, cut, box: box.id || box.className });
      }
      return JSON.stringify(out);
    })()`));
    /* A command block that scrolls sideways on a phone is the same fault as a table: the reader
       sees the left half of each line and copies what they can see. Below 640 it wraps. */
    const codeBoxes = JSON.parse(await evaluate(`(() => {
      const out = [];
      for (const pre of document.querySelectorAll('pre.code')) {
        const cut = Math.round(pre.scrollWidth - pre.clientWidth);
        if (cut > 1) out.push({ cut, w: Math.round(pre.scrollWidth), cw: Math.round(pre.clientWidth) });
      }
      return JSON.stringify(out);
    })()`));
    const okCode = width >= 640 || codeBoxes.length === 0;
    if (!okCode) bad++;
    console.log(`${okCode ? "ok  " : "FAIL"} ${width} px: a command block shows every character of a line${okCode ? "" : " - " + codeBoxes.map((c) => `${c.w}px in a ${c.cw}px box (${c.cut}px cut)`).join("; ")}`);

    /* A stacked table puts the column name in a ::before box beside each value. If those boxes
       are not one width, every value in the table starts somewhere else and the rows stop reading
       as blocks - which is what "what it answers" did at 92px in the competitor table. Measured,
       not read off the stylesheet, because the label's own width is what sets it. */
    const ragged = JSON.parse(await evaluate(`(() => {
      const out = [];
      for (const tb of document.querySelectorAll('table')) {
        const cells = Array.prototype.slice.call(tb.querySelectorAll('td'));
        if (!cells.length) continue;
        const before = cells[0] && getComputedStyle(cells[0], '::before');
        if (!before || before.display !== 'inline-block') continue;
        const widths = cells.map((td) => parseFloat(getComputedStyle(td, '::before').width)).filter((w) => w > 0);
        if (widths.length < 2) continue;
        const lo = Math.min.apply(null, widths), hi = Math.max.apply(null, widths);
        if (hi - lo > 1) out.push({ table: tb.id || tb.className, lo: Math.round(lo * 10) / 10, hi: Math.round(hi * 10) / 10 });
      }
      return JSON.stringify(out);
    })()`));
    const okLabels = ragged.length === 0;
    if (!okLabels) bad++;
    console.log(`${okLabels ? "ok  " : "FAIL"} ${width} px: every stacked table's labels line up${okLabels ? "" : " - " + ragged.map((r) => `#${r.table} labels run ${r.lo}px to ${r.hi}px`).join("; ")}`);

    /* A chart narrower than the column it sits in leaves a band of empty figure beside it - 412px
       at 1440 while the image was capped at 720. Below 700 the drawing of text is replaced by the
       table, so the rule applies where the picture is shown. */
    const chart = JSON.parse(await evaluate(`(() => {
      const fig = document.querySelector('figure.chart');
      if (!fig) return JSON.stringify(null);
      const img = fig.querySelector('img');
      const shown = img && getComputedStyle(fig.querySelector('.chart-fallback') || fig).display === 'none';
      return JSON.stringify({ fig: Math.round(fig.getBoundingClientRect().width),
        img: img ? Math.round(img.getBoundingClientRect().width) : 0, shown: !!shown });
    })()`));
    const okChart = width < 700 || !chart || !chart.shown || chart.fig - chart.img <= 24;
    if (!okChart) bad++;
    console.log(`${okChart ? "ok  " : "FAIL"} ${width} px: the chart fills the column it sits in${okChart ? "" : " - image " + chart.img + "px in a " + chart.fig + "px figure"}`);

    const okTables = hidden.length === 0;
    if (!okTables) bad++;
    console.log(`${okTables ? "ok  " : "FAIL"} ${width} px: no table hides a column in its own box${okTables ? "" : " - " + hidden.map((h) => `#${h.table} is ${h.w}px in a ${h.cw}px box (${h.cut}px cut)`).join("; ")}`);
  }
  ws.close();
  process.exitCode = bad ? 1 : 0;
}

main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => { chrome.kill("SIGKILL"); });
