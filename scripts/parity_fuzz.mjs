// Differential fuzz: mutate a sealed case, ask the CLI and the page the same question.
//
//   node scripts/parity_fuzz.mjs --url https://samrudh2006.github.io/dastavej/
//
// Every case the page and the tool disagree about has been found this way, or by
// hand in the same shape: hand the page a case the tool has already judged and
// compare report_sha256. The mutations are the ones a case actually suffers - a
// flipped byte, a deleted artefact, a rewritten seal, a truncated manifest - plus
// two that are not JSON at all, where the right answer is that both refuse.
//
// It needs Chrome and the Python tool, so it is not in check_all.py: the guards
// there must run anywhere. Run it before a release, and after touching demo.js.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";

const args = process.argv.slice(2);
const opt = (name, dflt) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : dflt; };
const URL_ = opt("--url", "https://samrudh2006.github.io/dastavej/");
const PY = opt("--python", "python3");
const WIDTH = Number(opt("--width", 1440));

const ROOT = path.dirname(path.dirname(new URL(import.meta.url).pathname));
const WORK = fs.mkdtempSync(path.join(os.tmpdir(), "parity-"));

function sh(cmd, cmdArgs, cwd) {
  return execFileSync(cmd, cmdArgs, { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
}

// a sealed case, built with the tool itself so nothing here can be wrong about the format
const base = path.join(WORK, "base");
sh(PY, [path.join(ROOT, "dastavej.py"), "init", base, "--case-id", "FUZZ", "--examiner", "Parity"], ROOT);
const src = path.join(WORK, "src");
fs.mkdirSync(src);
fs.writeFileSync(path.join(src, "a.txt"), "alpha\n");
fs.writeFileSync(path.join(src, "b.txt"), "beta\n");
sh(PY, [path.join(ROOT, "dastavej.py"), "add", base, path.join(src, "a.txt"), path.join(src, "b.txt")], ROOT);
const seed = path.join(WORK, "seed");
sh(PY, [path.join(ROOT, "dastavej.py"), "keygen", seed], ROOT);
sh(PY, [path.join(ROOT, "dastavej.py"), "seal", base, "--sign-key", seed], ROOT);

const MANIFEST = path.join(base, "manifest.jsonl");
const SEAL = path.join(base, "seal.json");
const lines = () => fs.readFileSync(MANIFEST, "utf8").split("\n").filter(Boolean);

const mutations = {
  "flip one byte": (d) => { const p = path.join(d, "artefacts", "0001_a.txt"); const b = fs.readFileSync(p); b[0] ^= 1; fs.writeFileSync(p, b); },
  "delete an artefact": (d) => fs.unlinkSync(path.join(d, "artefacts", "0002_b.txt")),
  "add an unrecorded file": (d) => fs.writeFileSync(path.join(d, "artefacts", "0003_c.txt"), "c\n"),
  "rewrite the seal root": (d) => { const s = JSON.parse(fs.readFileSync(path.join(d, "seal.json"), "utf8")); s.root = "0".repeat(64); fs.writeFileSync(path.join(d, "seal.json"), JSON.stringify(s, null, 1)); },
  "drop the seal count": (d) => { const s = JSON.parse(fs.readFileSync(path.join(d, "seal.json"), "utf8")); delete s.count; fs.writeFileSync(path.join(d, "seal.json"), JSON.stringify(s, null, 1)); },
  "truncate the manifest": (d) => fs.writeFileSync(path.join(d, "manifest.jsonl"), lines()[0] + "\n"),
  "duplicate the last line": (d) => fs.writeFileSync(path.join(d, "manifest.jsonl"), lines().concat([lines().at(-1)]).join("\n") + "\n"),
  "reverse the manifest": (d) => fs.writeFileSync(path.join(d, "manifest.jsonl"), lines().reverse().join("\n") + "\n"),
  "rename an artefact": (d) => fs.renameSync(path.join(d, "artefacts", "0001_a.txt"), path.join(d, "artefacts", "0009_z.txt")),
  "empty an artefact": (d) => fs.writeFileSync(path.join(d, "artefacts", "0002_b.txt"), ""),
  "bump a recorded size": (d) => { const L = lines().map((l) => JSON.parse(l)); L[0].size += 7; fs.writeFileSync(path.join(d, "manifest.jsonl"), L.map((x) => JSON.stringify(x)).join("\n") + "\n"); },
  "a manifest line that is not JSON": (d) => fs.appendFileSync(path.join(d, "manifest.jsonl"), "{not json}\n"),
  "a negative recorded size": (d) => { const L = lines().map((l) => JSON.parse(l)); L[0].size = -1; fs.writeFileSync(path.join(d, "manifest.jsonl"), L.map((x) => JSON.stringify(x)).join("\n") + "\n"); },
  "duplicate keys in a manifest line": (d) => { const L = lines(); const first = JSON.parse(L[0]); L[0] = '{"artefact":' + JSON.stringify(first.artefact) + ',"seq":1,"size":' + first.size + ',"sha256":' + JSON.stringify(first.sha256) + ',"sha256":' + JSON.stringify("0".repeat(64)) + ',"entry_hash":' + JSON.stringify(first.entry_hash) + '}'; fs.writeFileSync(path.join(d, "manifest.jsonl"), L.join("\n") + "\n"); },
  "two artefacts with the same content": (d) => fs.copyFileSync(path.join(d, "artefacts", "0001_a.txt"), path.join(d, "artefacts", "0002_b.txt")),
  "a case id changed in case.json": (d) => { const c = JSON.parse(fs.readFileSync(path.join(d, "case.json"), "utf8")); c.case_id = "OTHER-CASE"; fs.writeFileSync(path.join(d, "case.json"), JSON.stringify(c, null, 1)); },
  "a witness record with a broken signature": (d) => {
    const w = path.join(d, "witness.json");
    const seed = path.join(WORK, "wseed");
    try { sh(PY, [path.join(ROOT, "dastavej.py"), "keygen", seed], ROOT);
      sh(PY, [path.join(ROOT, "dastavej.py"), "witness", d, "--sign-key", seed, "--name", "Second examiner"], ROOT); } catch { /* older tool: skip the witness half */ }
    if (fs.existsSync(w)) { const j = JSON.parse(fs.readFileSync(w, "utf8")); if (j.signature) j.signature = "0".repeat(j.signature.length); fs.writeFileSync(w, JSON.stringify(j, null, 1)); }
  },
  "a seal with an unknown signature scheme": (d) => { const s = JSON.parse(fs.readFileSync(path.join(d, "seal.json"), "utf8")); if (s.signature) s.signature.scheme = "rsa-pss-sha512"; fs.writeFileSync(path.join(d, "seal.json"), JSON.stringify(s, null, 1)); },
};

const cases = Object.entries(mutations).map(([name, fn]) => {
  const dir = path.join(WORK, name.replace(/[^a-z]+/gi, "-"));
  fs.cpSync(base, dir, { recursive: true });
  fn(dir);
  let cli = null;
  try {
    const out = sh(PY, [path.join(ROOT, "dastavej.py"), "verify", dir, "--json"], ROOT);
    const parsed = JSON.parse(out);
    cli = { verdict: parsed.verdict, hash: parsed.report_sha256 };
  } catch (e) {
    cli = { refused: String((e.stderr || e.stdout || e.message)).split("\n")[0].slice(0, 80) };
  }
  const zip = path.join(WORK, path.basename(dir) + ".zip");
  sh("zip", ["-qr", zip, path.basename(dir)], WORK);
  return { name, zip, cli };
});

const PORT = 9700 + (process.pid % 200);
const chrome = spawn("google-chrome", ["--headless=new", "--remote-debugging-port=" + PORT, "--no-sandbox",
  "--disable-gpu", "--user-data-dir=" + fs.mkdtempSync(path.join(os.tmpdir(), "pf-")), "about:blank"], { stdio: "ignore" });
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
let target = null;
for (let i = 0; i < 120 && !target; i++) {
  try { const r = await fetch(`http://127.0.0.1:${PORT}/json/new?` + encodeURIComponent(URL_), { method: "PUT" }); if (r.ok) target = await r.json(); } catch { await sleep(150); }
}
const ws = new WebSocket(target.webSocketDebuggerUrl);
await new Promise((res, rej) => { ws.onopen = res; ws.onerror = rej; });
let id = 0; const pending = new Map(); const errors = [];
ws.onmessage = (m) => {
  const d = JSON.parse(m.data);
  if (d.id && pending.has(d.id)) { pending.get(d.id)(d); pending.delete(d.id); }
  else if (d.method === "Runtime.exceptionThrown") errors.push(String(d.params.exceptionDetails.text || "").slice(0, 120));
};
const send = (method, params = {}) => new Promise((res) => { const i = ++id; pending.set(i, res); ws.send(JSON.stringify({ id: i, method, params })); });
const evaluate = async (expr) => (await send("Runtime.evaluate", { expression: expr, awaitPromise: true, returnByValue: true })).result?.result?.value;
await send("Runtime.enable");
await send("Emulation.setDeviceMetricsOverride", { width: WIDTH, height: 900, deviceScaleFactor: 1, mobile: false });
await sleep(2500);

let bad = 0;
for (const c of cases) {
  await evaluate("document.getElementById('case-clear').click()");
  await sleep(150);
  const b64 = fs.readFileSync(c.zip).toString("base64");
  const said = JSON.parse(await evaluate(`(async () => {
    const bin = atob(${JSON.stringify(b64)}); const buf = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
    const dt = new DataTransfer(); dt.items.add(new File([buf], ${JSON.stringify(path.basename(c.zip))}));
    document.getElementById('case-drop').dispatchEvent(new DragEvent('drop', { dataTransfer: dt, bubbles: true, cancelable: true }));
    for (let i = 0; i < 120; i++) { await new Promise(r => setTimeout(r, 100));
      const h = document.getElementById('case-hash').textContent;
      if (h && h !== 'not checked') break; }
    return JSON.stringify({ hash: document.getElementById('case-hash').textContent,
      verdict: document.getElementById('case-verdict').innerText.slice(0, 90) });
  })()`));
  const pageRefused = said.hash === "not checked";
  let ok, detail;
  if (c.cli.refused) {
    ok = pageRefused;
    detail = ok ? "both refuse" : "the tool refused, the page gave a verdict";
  } else if (pageRefused) {
    ok = false;
    detail = "the page refused: " + said.verdict.slice(0, 60) + " (tool said " + c.cli.verdict + ")";
  } else {
    ok = said.hash === c.cli.hash;
    detail = ok ? "same report hash" : "page " + said.hash.slice(0, 16) + " vs tool " + c.cli.hash.slice(0, 16);
  }
  if (!ok) bad++;
  console.log(`${ok ? "ok  " : "FAIL"} ${c.name}: ${detail}`);
}
if (errors.length) { console.log("FAIL the page logged " + errors.length + " error(s): " + errors.slice(0, 2).join(" | ")); bad++; }
console.log(`${cases.length - bad} of ${cases.length} mutations agree with the tool`);
ws.close(); chrome.kill("SIGKILL");
process.exit(bad ? 1 : 0);
