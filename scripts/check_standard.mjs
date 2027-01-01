#!/usr/bin/env node
/* The page meets three items of the eight-item design standard, read from computed styles.
 *
 * The standard is measured on the served page in a browser after load, never from the
 * stylesheet: a page that declares a twelve-track grid is not a page that has one, which is
 * how dastavej came to be twelve tracks at 1440 and seven at 390.
 *
 *   1. Twelve-column grid. Every grid container resolves twelve tracks at 1440 and one at 390,
 *      and its children lay out in that many columns. Two readings, because either alone can
 *      lie: "none" is no explicit track rather than one, and a child spanning more columns than
 *      the template has creates implicit tracks - a template that reads one track while the
 *      reader sees seven columns, which is how a broken grid passes a check that counts only
 *      the template.
 *   2. Type scale. Every font size the page computes is a declared step, and consecutive steps
 *      are at least 1.10 apart - a scale with two sizes 3% apart is a list, not a scale.
 *   3. The hero's static frame. With WebGL refused, the drawing the canvas sits over is
 *      visible and has area, so the first frame is content rather than a blank canvas.
 *
 *   node scripts/check_standard.mjs --url http://127.0.0.1:8765/
 *   node scripts/check_standard.mjs --url https://samrudh2006.github.io/dastavej/
 *
 * Exit 0 clean, 1 a gap, 3 nothing to check.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const urlFlag = args.indexOf("--url");
const URL_BASE = urlFlag >= 0 ? args[urlFlag + 1] : "http://127.0.0.1:8765/";
const PORT = 9550 + (process.pid % 100);
const STEP = 1.10;

const chrome = spawn("google-chrome", [
  "--headless=new", "--remote-debugging-port=" + PORT, "--no-sandbox", "--disable-gpu",
  "--hide-scrollbars", "--user-data-dir=" + fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-std-")),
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
  await send("Page.enable");

  const problems = [];
  const read = `(() => {
    const grids = [];
    document.querySelectorAll('*').forEach((el) => {
      const cs = getComputedStyle(el);
      if (cs.display !== 'grid' && cs.display !== 'inline-grid') return;
      const r = el.getBoundingClientRect();
      if (!r.width) return;
      const raw = cs.gridTemplateColumns;
      // "none" is no explicit track at all, not one: a grid whose template is none and whose
      // children span columns has implicit tracks, which is the shape that reads as a grid and
      // behaves as one column.
      const tokens = raw === 'none' ? [] : raw.split(' ').filter(Boolean);
      // and the columns a reader actually sees: distinct left edges of the children
      const lefts = new Set();
      for (const child of el.children) {
        const r = child.getBoundingClientRect();
        if (r.width) lefts.add(Math.round(r.left));
      }
      grids.push({ el: el.id ? '#' + el.id : (el.className && typeof el.className === 'string'
        ? '.' + el.className.trim().split(/\\s+/)[0] : el.tagName.toLowerCase()),
        tracks: tokens.length, columns: lefts.size });
    });
    const sizes = new Set();
    document.querySelectorAll('*').forEach((el) => {
      if (!(el.textContent || '').trim()) return;
      const px = parseFloat(getComputedStyle(el).fontSize);
      if (px) sizes.add(Math.round(px * 10) / 10);
    });
    const steps = [1,2,3,4,5,6,7,8,9].map((n) => parseFloat(getComputedStyle(document.documentElement).getPropertyValue('--fs-' + n)));
    return { grids, sizes: [...sizes].sort((a, b) => a - b), steps: steps.filter(Boolean) };
  })()`;

  let at1440 = null;
  for (const [w, h, want] of [[1440, 900, 12], [390, 844, 1]]) {
    await send("Emulation.setDeviceMetricsOverride", { width: w, height: h, deviceScaleFactor: 1, mobile: w < 600 });
    await send("Page.navigate", { url: URL_BASE });
    await sleep(900);
    const page = await evaluate(read);
    if (!page || !page.grids.length) { console.error("NOTHING TO CHECK: the page has no grid to read"); process.exit(3); }
    if (w === 1440) at1440 = page;
    for (const g of page.grids) {
      if (g.tracks !== want) problems.push(`at ${w}px ${g.el} resolves ${g.tracks} track(s), and the standard wants ${want}`);
      // a child spanning more columns than the template has creates implicit tracks: the template
      // reads one and the reader sees several. The collapsed count is the one that matters.
      const columns = want === 1 ? 1 : want;
      if (g.columns > columns) problems.push(`at ${w}px ${g.el} lays its children out in ${g.columns} column(s), and the standard wants ${columns}`);
    }
  }

  if (!at1440.steps.length) { console.error("NOTHING TO CHECK: the page declares no type steps"); process.exit(3); }
  const steps = at1440.steps.slice().sort((a, b) => a - b);
  for (let i = 1; i < steps.length; i++) {
    const ratio = steps[i] / steps[i - 1];
    if (ratio < STEP) problems.push(`the type scale steps ${steps[i - 1]}px to ${steps[i]}px, a ratio of ${ratio.toFixed(3)}, and the standard wants at least ${STEP}`);
  }
  const onScale = new Set(steps.map((n) => Math.round(n * 10) / 10));
  for (const size of at1440.sizes) {
    if (!onScale.has(size)) problems.push(`${size}px is a size the page computes and the scale does not declare`);
  }

  // The hero's static frame: refuse WebGL before the page's scripts run, then read what is left.
  await send("Emulation.setDeviceMetricsOverride", { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
  await send("Page.addScriptToEvaluateOnNewDocument", {
    source: "(() => { const real = HTMLCanvasElement.prototype.getContext; HTMLCanvasElement.prototype.getContext = function (kind, ...rest) { if (String(kind).indexOf('webgl') === 0) return null; return real.call(this, kind, ...rest); }; })();",
  });
  await send("Page.navigate", { url: URL_BASE });
  await sleep(900);
  const frame = await evaluate(`(() => {
    const viz = document.querySelector('.viz-static');
    if (!viz) return { found: false };
    const svg = viz.querySelector('svg');
    const r = svg ? svg.getBoundingClientRect() : { width: 0, height: 0 };
    return { found: true, svg: !!svg, w: Math.round(r.width), h: Math.round(r.height),
             visible: svg ? getComputedStyle(svg).visibility !== 'hidden' && getComputedStyle(svg).display !== 'none' : false };
  })()`);
  if (!frame.found || !frame.svg) problems.push("with WebGL refused there is no static drawing behind the hero canvas, so the first frame is blank");
  else if (!frame.visible || frame.w < 100 || frame.h < 20) problems.push(`with WebGL refused the static drawing is ${frame.w}x${frame.h} and visible=${frame.visible}: it is not a frame a reader sees`);

  for (const problem of problems) console.error("STANDARD: " + problem);
  if (problems.length) {
    console.error(`STANDARD: ${problems.length} gap(s) against the design standard`);
    process.exit(1);
  }
  console.log(`standard: ${at1440.grids.length} grid(s) at twelve tracks and one on a phone, ` +
    `${steps.length} type steps all at least ${STEP} apart with ${at1440.sizes.length} sizes on the scale, ` +
    `and the static hero frame is ${frame.w}x${frame.h} with WebGL refused`);
  process.exit(0);
}

main().catch((e) => { console.error("STANDARD: " + (e && e.message ? e.message : e)); process.exit(1); });
