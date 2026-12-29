#!/usr/bin/env node
/* What the page costs a reader on a phone, measured rather than asserted.
 *
 * The empty-load numbers say how fast the page appears; the number a reader actually
 * feels is the one after they hand it a case - drop to printed report. This measures
 * both at 390px with a 4x CPU throttle and a 1.6 Mbps link, three times, and prints the
 * median with its range. Three runs on one machine is a measurement, not a distribution:
 * quote the range with these conditions or do not quote it.
 *
 *   node scripts/check_phone_perf.mjs                                   # local server on 8765
 *   node scripts/check_phone_perf.mjs --url https://samrudh2006.github.io/dastavej/
 *   node scripts/check_phone_perf.mjs --runs 5
 *
 * The ceilings are the guard half: a page that takes seconds to print a two-file case, or
 * that shifts its layout while it does, fails here. They are set well above what the page
 * measures today, because this runs on CI machines too - it catches a regression of the
 * kind a reader notices, not a 50 ms drift.
 */
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

const args = process.argv.slice(2);
const flag = (name, dflt) => { const i = args.indexOf("--" + name); return i >= 0 ? args[i + 1] : dflt; };
const URL_BASE = flag("url", "http://127.0.0.1:8765/");
const RUNS = Number(flag("runs", "3"));
const W = Number(flag("width", "390"));
const CEIL = { lcp: Number(flag("max-lcp", "2500")), report: Number(flag("max-report", "6000")), cls: 0.02 };
const PORT = 9960 + (process.pid % 20);

const chrome = spawn("google-chrome", [
  "--headless=new", "--remote-debugging-port=" + PORT, "--no-sandbox", "--disable-gpu",
  "--hide-scrollbars", "--user-data-dir=" + fs.mkdtempSync(path.join(os.tmpdir(), "dastavej-perf-")),
  "about:blank",
], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const median = (xs) => { const s = [...xs].sort((a, b) => a - b); return s[Math.floor(s.length / 2)]; };
const range = (xs) => `${Math.min(...xs)}-${Math.max(...xs)}`;

async function main() {
  let target = null;
  for (let i = 0; i < 100 && !target; i++) {
    try {
      const r = await fetch("http://127.0.0.1:" + PORT + "/json/new?about:blank", { method: "PUT" });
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
  const evaluate = async (expression) => (await send("Runtime.evaluate", { expression, returnByValue: true })).result?.result?.value;
  await send("Runtime.enable");
  await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width: W, height: 844, deviceScaleFactor: 2, mobile: true });
  await send("Emulation.setCPUThrottlingRate", { rate: 4 });
  await send("Network.emulateNetworkConditions", {
    offline: false, latency: 150,
    downloadThroughput: 1.6 * 1024 * 1024 / 8, uploadThroughput: 750 * 1024 / 8,
  });

  const empty = [];
  const loaded = [];
  for (let run = 0; run < RUNS; run++) {
    await send("Page.addScriptToEvaluateOnNewDocument", { source: `
      window.__lcp=0; window.__long=[]; window.__cls=0;
      try{ new PerformanceObserver(l=>{for(const e of l.getEntries()){ window.__lcp=Math.max(window.__lcp,e.startTime); }}).observe({type:"largest-contentful-paint",buffered:true}); }catch(e){}
      try{ new PerformanceObserver(l=>{for(const e of l.getEntries()){ if(e.duration>50) window.__long.push(Math.round(e.duration)); }}).observe({type:"longtask",buffered:true}); }catch(e){}
      try{ new PerformanceObserver(l=>{for(const e of l.getEntries()){ if(!e.hadRecentInput) window.__cls+=e.value; }}).observe({type:"layout-shift",buffered:true}); }catch(e){}
    ` });
    /* a cold cache each time: a reader arrives once, and a warm second load measures
       something they do not experience on their first visit */
    await send("Network.clearBrowserCache");
    /* the empty page: how long until a reader sees it */
    await send("Page.navigate", { url: URL_BASE + "?cb=" + Math.random().toString(36).slice(2) });
    await sleep(4000);
    const e = await evaluate(`(()=>{const n=performance.getEntriesByType("navigation")[0]||{};const r=performance.getEntriesByType("resource");
      return {lcp:Math.round(window.__lcp||0), cls:+(window.__cls||0).toFixed(3), long:window.__long||[], ttfb:Math.round(n.responseStart||0),
        load:Math.round(n.loadEventEnd||0), req:r.length, kb:Math.round(r.reduce((a,x)=>a+(x.transferSize||0),0)/1024)};})()`);
    empty.push(e);

    /* and the page doing the thing it exists for: the sample case, drop to printed report */
    await send("Network.clearBrowserCache");
    await send("Page.navigate", { url: URL_BASE + "?case=web&run=1&cb=" + Math.random().toString(36).slice(2) });
    const navAt = Date.now();
    let reportMs = null;
    for (let i = 0; i < 300; i++) {
      const v = await evaluate("(document.getElementById('case-hash')||{}).textContent||''");
      if (v && v !== "not checked") { reportMs = Date.now() - navAt; break; }
      await sleep(50);
    }
    await sleep(600);
    const l = await evaluate(`(()=>{const n=performance.getEntriesByType("navigation")[0]||{};const r=performance.getEntriesByType("resource");
      return {lcp:Math.round(window.__lcp||0), cls:+(window.__cls||0).toFixed(3), long:window.__long||[],
        load:Math.round(n.loadEventEnd||0), req:r.length, kb:Math.round(r.reduce((a,x)=>a+(x.transferSize||0),0)/1024)};})()`);
    loaded.push(Object.assign({ reportMs }, l));
  }

  const lcp = empty.map((r) => r.lcp);
  const rep = loaded.map((r) => r.reportMs).filter((x) => typeof x === "number");
  const cls = Math.max(...empty.map((r) => r.cls), ...loaded.map((r) => r.cls));
  const kb = Math.max(...empty.map((r) => r.kb), ...loaded.map((r) => r.kb));
  const req = Math.max(...empty.map((r) => r.req), ...loaded.map((r) => r.req));
  const long = Math.max(0, ...[].concat(...empty.map((r) => r.long), ...loaded.map((r) => r.long)));

  const problems = [];
  if (lcp.length && median(lcp) > CEIL.lcp) problems.push(`median LCP ${median(lcp)} ms over the ${CEIL.lcp} ms ceiling`);
  if (rep.length < RUNS) problems.push(`the report did not print in ${RUNS - rep.length} of ${RUNS} runs`);
  else if (median(rep) > CEIL.report) problems.push(`median drop-to-report ${median(rep)} ms over the ${CEIL.report} ms ceiling`);
  if (cls > CEIL.cls) problems.push(`layout shifted ${cls} (ceiling ${CEIL.cls})`);

  console.log(`${problems.length ? "FAIL" : "ok  "} ${URL_BASE} at ${W} px, 4x CPU, 1.6 Mbps, ${RUNS} runs:`);
  console.log(`     empty page: LCP ${median(lcp)} ms (${range(lcp)}), ${median(empty.map((r) => r.load))} ms to load, ${req} request(s), ${kb} KB, CLS ${cls}`);
  if (rep.length) console.log(`     sample case: report printed ${median(rep)} ms after navigation (${range(rep)}), LCP ${median(loaded.map((r) => r.lcp))} ms, longest task ${long} ms`);
  for (const p of problems) console.log("PROBLEM " + p);
  ws.close();
  process.exitCode = problems.length ? 1 : 0;
}

main().catch((e) => { console.error(e); process.exitCode = 1; }).finally(() => { chrome.kill("SIGKILL"); });
