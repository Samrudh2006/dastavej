/* dastavej in the tab: the same chain, recomputed by the reader's browser.
 *
 * Nothing here is precomputed. The three artefacts are hashed with
 * crypto.subtle, each manifest entry hashes its own body plus the entry before
 * it exactly as dastavej.py does (sha256 over JSON with sorted keys and no
 * spaces), and the root is the last entry's hash. Press verify to walk it,
 * press tamper to change one byte and watch the walk fail at that entry.
 */
(function () {
  "use strict";

  var GENESIS = "0".repeat(64);
  var ARTEFACTS = [
    { name: "notes.txt", text: "2026-014 interview note: exhibit B collected from the desk drawer.\n" },
    { name: "log.txt", text: "10:02 intake, 10:04 hash, 10:05 sealed by examiner.\n" },
    { name: "disk.img", text: "PLACEHOLDER-IMAGE-BYTES\n" }
  ];

  function canonical(obj) {
    var keys = Object.keys(obj).sort();
    var parts = [];
    for (var i = 0; i < keys.length; i++) {
      parts.push(JSON.stringify(keys[i]) + ":" + JSON.stringify(obj[keys[i]]));
    }
    return "{" + parts.join(",") + "}";
  }

  async function sha256Hex(text) {
    var buf = new TextEncoder().encode(text);
    var digest = await crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(digest)).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  async function buildManifest(artefacts) {
    var entries = [];
    var prev = GENESIS;
    for (var i = 0; i < artefacts.length; i++) {
      var a = artefacts[i];
      var entry = {
        seq: i + 1,
        name: a.name,
        bytes: new TextEncoder().encode(a.text).length,
        sha256: await sha256Hex(a.text),
        prev: prev
      };
      entry.entry_hash = await sha256Hex(canonical(entry));
      prev = entry.entry_hash;
      entries.push(entry);
    }
    return entries;
  }

  function el(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  var state = { artefacts: null, entries: null, root: null };

  async function seal() {
    state.artefacts = ARTEFACTS.map(function (a) { return { name: a.name, text: a.text }; });
    state.entries = await buildManifest(state.artefacts);
    state.root = state.entries[state.entries.length - 1].entry_hash;
    renderManifest();
    el("demo-verdict").className = "demo-verdict";
    el("demo-verdict").textContent = "sealed: root " + state.root.slice(0, 16) + "…";
  }

  function renderManifest() {
    var rows = state.entries.map(function (e) {
      return "<tr><td class='id'>" + e.seq + "</td><td>" + esc(e.name) + "</td><td class='num'>" + e.bytes +
        "</td><td class='num mono'>" + e.sha256.slice(0, 12) + "…</td><td class='num mono'>" + e.prev.slice(0, 12) +
        "…</td><td class='num mono'>" + e.entry_hash.slice(0, 12) + "…</td></tr>";
    }).join("");
    el("demo-manifest").innerHTML = "<tr><th>#</th><th>Artefact</th><th class='num'>Bytes</th><th class='num'>SHA-256</th><th class='num'>Prev</th><th class='num'>Entry hash</th></tr>" + rows;
    el("demo-root").textContent = state.root;
  }

  async function verify() {
    var findings = [];
    var prev = GENESIS;
    for (var i = 0; i < state.entries.length; i++) {
      var rec = state.entries[i];
      var live = state.artefacts[i];
      var hash = await sha256Hex(live.text);
      if (hash !== rec.sha256) {
        findings.push("DSV-002 " + rec.name + ": artefact hash differs from the manifest at entry " + rec.seq);
      }
      if (rec.prev !== prev) {
        findings.push("DSV-004 " + rec.name + ": entry " + rec.seq + " does not chain to the entry before it");
      }
      var body = { seq: rec.seq, name: rec.name, bytes: rec.bytes, sha256: rec.sha256, prev: rec.prev };
      if (await sha256Hex(canonical(body)) !== rec.entry_hash) {
        findings.push("DSV-004 " + rec.name + ": entry " + rec.seq + " was rewritten after sealing");
      }
      prev = rec.entry_hash;
    }
    if (prev !== state.root) {
      findings.push("DSV-005 seal does not match the manifest: root was " + state.root.slice(0, 12) + "…, the chain ends at " + prev.slice(0, 12) + "…");
    }
    var box = el("demo-verdict");
    if (findings.length) {
      box.className = "demo-verdict bad";
      box.innerHTML = "<b>Not intact.</b> " + findings.length + " finding" + (findings.length === 1 ? "" : "s") +
        "<ul>" + findings.map(function (f) { return "<li>" + esc(f) + "</li>"; }).join("") + "</ul>";
    } else {
      box.className = "demo-verdict good";
      box.textContent = "Intact. Every artefact re-hashes to its manifest entry, every entry chains to the one before it, and the chain ends at the seal.";
    }
  }

  function tamper() {
    var target = state.artefacts[1];
    target.text = target.text.replace("10:04", "10:09");
    el("demo-verdict").className = "demo-verdict";
    el("demo-verdict").textContent = "log.txt changed: \"10:04\" became \"10:09\". The manifest was not touched. Press verify.";
  }

  async function start() {
    if (!window.crypto || !crypto.subtle) {
      el("demo-verdict").textContent = "this browser does not expose crypto.subtle, so the demo cannot run here";
      return;
    }
    await seal();
    el("demo-verify").addEventListener("click", verify);
    el("demo-tamper").addEventListener("click", tamper);
    el("demo-reseal").addEventListener("click", seal);
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
