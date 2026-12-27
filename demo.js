/* dastavej in the tab: the reader's own files, sealed with the same scheme the
 * command-line tool uses, and verified here.
 *
 * Nothing is precomputed and nothing is shipped as a result. You add files (or
 * paste text); the browser reads their bytes, hashes them with crypto.subtle,
 * writes a manifest whose entries carry the hash of the entry before them, and
 * seals it with the last entry's hash plus the SHA-256 of the manifest bytes.
 *
 * The manifest and the seal are written in the layout dastavej.py writes, so the
 * zip this page hands back is a case folder the CLI verifies. That is checked in
 * scripts/check_web_case.py against a case this page sealed in a browser, not
 * asserted here.
 */
(function () {
  "use strict";

  var VERSION = "1.0.0";
  var GENESIS = "0".repeat(64);
  var MAX_TOTAL = 250 * 1024 * 1024;   /* the whole case, in bytes */
  var MAX_FILES = 200;

  var SEVERITY = {
    "DSV-001": "critical", "DSV-002": "critical", "DSV-003": "high",
    "DSV-004": "critical", "DSV-005": "critical", "DSV-006": "critical"
  };
  var TITLES = {
    "DSV-001": "Artefact content changed since intake",
    "DSV-002": "Artefact missing from the case",
    "DSV-003": "File in the case that the manifest does not record",
    "DSV-004": "Manifest chain broken",
    "DSV-005": "Seal does not match the manifest",
    "DSV-006": "Manifest bytes differ from the sealed bytes",
    "DSV-009": "Seal signature missing or wrong"
  };
  var RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

  var state = { files: [], entries: null, seal: null, manifest: null, lastFlip: null, busy: false };

  function el(id) { return document.getElementById(id); }
  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }
  /* a sub-millisecond walk printed as "0 ms" reads like a bug, so below ten
     milliseconds the figure keeps a decimal */
  function msText(ms) { return (ms < 10 ? ms.toFixed(1) : String(Math.round(ms))) + " ms"; }

  function bytes(n) {
    if (n < 1024) return n + " B";
    if (n < 1024 * 1024) return (n / 1024).toFixed(1) + " KB";
    return (n / (1024 * 1024)).toFixed(2) + " MB";
  }

  /* ---- canonical JSON, byte for byte what Python's json.dumps(sort_keys=True,
   * separators=(",", ":")) writes: keys sorted, no spaces, non-ASCII escaped. ---- */
  function pyStr(s) {
    return JSON.stringify(String(s)).replace(/[\u0080-\uffff]/g, function (c) {
      return "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
    });
  }
  function pyValue(v) {
    if (v === null || v === undefined) return "null";
    if (typeof v === "string") return pyStr(v);
    if (typeof v === "number") return Number.isFinite(v) ? String(v) : "null";
    if (typeof v === "boolean") return v ? "true" : "false";
    if (Array.isArray(v)) return "[" + v.map(pyValue).join(",") + "]";
    var keys = Object.keys(v).sort();
    return "{" + keys.map(function (k) { return pyStr(k) + ":" + pyValue(v[k]); }).join(",") + "}";
  }

  async function sha256Hex(input) {
    var buf = typeof input === "string" ? new TextEncoder().encode(input) : input;
    var digest = await crypto.subtle.digest("SHA-256", buf);
    return Array.from(new Uint8Array(digest)).map(function (b) {
      return b.toString(16).padStart(2, "0");
    }).join("");
  }

  /* hmac-sha256 over the seal body, keyed with the reader's own passphrase: the
     same construction dastavej.sign_seal uses, so `verify --key` recomputes it */
  async function hmacHex(keyBytes, message) {
    var key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    var mac = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(message));
    return Array.from(new Uint8Array(mac)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
  }

  function sealBody(seal) {
    var body = {};
    Object.keys(seal).forEach(function (k) { if (k !== "signature") body[k] = seal[k]; });
    return pyValue(body);
  }

  function nowStamp() {
    return new Date().toISOString().replace(/\.\d+Z$/, "Z");
  }

  async function entryHash(entry) {
    var body = {};
    Object.keys(entry).forEach(function (k) { if (k !== "entry_hash") body[k] = entry[k]; });
    return sha256Hex(pyValue(body));
  }

  /* ---- intake ---- */

  /* the bytes are held in this tab for the whole case, so a big one is worth a
     word before it is sealed rather than after */
  function memoryNote() {
    var total = totalBytes();
    if (total < 100 * 1024 * 1024) return "";
    return " This case is " + bytes(total) + ": its bytes stay in this tab's memory until you start over, " +
      "and verify re-hashes them from there.";
  }

  function totalBytes() {
    return state.files.reduce(function (n, f) { return n + f.bytes.length; }, 0);
  }

  async function addFiles(list) {
    var added = 0, skipped = [];
    for (var i = 0; i < list.length; i++) {
      var file = list[i];
      if (state.files.length >= MAX_FILES) { skipped.push(file.name + " (more than " + MAX_FILES + " files)"); continue; }
      if (totalBytes() + file.size > MAX_TOTAL) { skipped.push(file.name + " (case would pass " + bytes(MAX_TOTAL) + ")"); continue; }
      var buf = await file.arrayBuffer();
      state.files.push({ name: file.name || "file", bytes: new Uint8Array(buf) });
      added++;
    }
    if (added) state.lastFlip = null;
    render();
    if (skipped.length) {
      say("bad", "<b>Not added:</b><ul>" + skipped.map(function (s) { return "<li>" + esc(s) + "</li>"; }).join("") + "</ul>");
    } else if (added) {
      say("", added + " file" + (added === 1 ? "" : "s") + " added." + memoryNote() + " " + (state.seal
        ? "The case is still sealed on the " + state.seal.count + " artefact" + (state.seal.count === 1 ? "" : "s") + " it was sealed with, so verify will report the new file as unrecorded. Seal again to include it."
        : "Seal the case to hash them into a manifest."));
    }
    return added;
  }

  function addText(name, text) {
    if (!name) name = "notes.txt";
    var data = new TextEncoder().encode(text);
    if (totalBytes() + data.length > MAX_TOTAL) { say("bad", "that would pass " + bytes(MAX_TOTAL)); return; }
    state.files.push({ name: name, bytes: data });
    state.lastFlip = null;
    render();
    say("", "added " + esc(name) + " (" + bytes(data.length) + "). " + (state.seal
      ? "The case stays sealed on the " + state.seal.count + " artefact" + (state.seal.count === 1 ? "" : "s") + " it was sealed with: verify will report this one as unrecorded, or seal again to include it."
      : "Seal the case to hash it into a manifest."));
  }

  function removeAt(index) {
    var gone = state.files[index];
    state.files.splice(index, 1);
    state.lastFlip = null;
    render();
    if (state.seal) {
      say("", "removed " + esc(gone.name) + ". The case is still sealed on it, so verify will report it as missing. Seal again to drop it from the manifest.");
    }
  }

  /* the manifest is keyed by the artefact's name, the same way the CLI looks a
     file up: a case whose files were reordered or removed still reports the right
     finding against the right artefact */
  function matchEntries() {
    var used = state.files.map(function () { return false; });
    var map = state.entries.map(function (entry) {
      for (var i = 0; i < state.files.length; i++) {
        if (!used[i] && state.files[i].name === entry.source) { used[i] = true; return i; }
      }
      return -1;
    });
    return { map: map, used: used };
  }

  /* ---- seal and verify ---- */

  async function sealCase() {
    if (!state.files.length) { say("bad", "add at least one file first"); return; }
    state.busy = true;
    var started = performance.now();
    var entries = [], prev = GENESIS;
    for (var i = 0; i < state.files.length; i++) {
      var f = state.files[i];
      var seq = i + 1;
      var entry = {
        seq: seq,
        artefact: String(seq).padStart(4, "0") + "_" + f.name,
        source: f.name,
        sha256: await sha256Hex(f.bytes),
        size: f.bytes.length,
        added_at: nowStamp(),
        prev: prev
      };
      entry.entry_hash = await entryHash(entry);
      prev = entry.entry_hash;
      entries.push(entry);
    }
    var manifest = entries.map(function (e) { return pyValue(e); }).join("\n") + "\n";
    state.entries = entries;
    state.manifest = manifest;
    state.seal = {
      root: entries[entries.length - 1].entry_hash,
      count: entries.length,
      manifest_sha256: await sha256Hex(new TextEncoder().encode(manifest)),
      sealed_at: nowStamp(),
      tool: "dastavej " + VERSION + " (browser tab)"
    };
    var keyField = el("demo-key");
    var passphrase = keyField ? keyField.value : "";
    if (passphrase) {
      var keyBytes = new TextEncoder().encode(passphrase);
      state.seal.signature = {
        scheme: "hmac-sha256",
        mac: await hmacHex(keyBytes, sealBody(state.seal)),
        key_id: (await sha256Hex(keyBytes)).slice(0, 16)
      };
    }
    state.busy = false;
    state.lastFlip = null;
    var ms = performance.now() - started;
    render();
    say("", "sealed " + entries.length + " artefact" + (entries.length === 1 ? "" : "s") + ", " +
      bytes(totalBytes()) + ", in " + msText(ms) + (state.seal.signature
        ? ", signed with HMAC-SHA256 (key id " + state.seal.signature.key_id + ")"
        : ", unsigned") + ". Root " + state.seal.root.slice(0, 16) + "…");
  }

  async function verifyCase() {
    if (!state.seal) { say("bad", "nothing is sealed yet: add files and press seal"); return; }
    var started = performance.now();
    var findings = [];
    function add(check, artefact, detail) {
      findings.push({ check: check, severity: SEVERITY[check], title: TITLES[check], artefact: artefact, detail: detail });
    }
    var entries = state.entries;
    var match = matchEntries();
    var prev = GENESIS;

    for (var i = 0; i < entries.length; i++) {
      var rec = entries[i];
      var file = match.map[i] >= 0 ? state.files[match.map[i]] : null;
      if (!file) {
        add("DSV-002", rec.artefact, "recorded at intake and no longer in the case");
      } else {
        var hash = await sha256Hex(file.bytes);
        if (hash !== rec.sha256) add("DSV-001", rec.artefact, "artefact hash differs: it now hashes to " + hash.slice(0, 16) + ", recorded " + rec.sha256.slice(0, 16));
        if (file.bytes.length !== rec.size) add("DSV-001", rec.artefact, "is " + file.bytes.length + " bytes, recorded " + rec.size);
      }
      if (rec.prev !== prev) add("DSV-004", rec.artefact, "entry " + rec.seq + " points at " + String(rec.prev).slice(0, 12) + ", not " + prev.slice(0, 12));
      if (await entryHash(rec) !== rec.entry_hash) add("DSV-004", rec.artefact, "entry " + rec.seq + " was rewritten after sealing");
      prev = rec.entry_hash;
    }
    for (var j = 0; j < state.files.length; j++) {
      if (!match.used[j]) add("DSV-003", state.files[j].name, "is in the case and not in the manifest");
    }
    var manifest = entries.map(function (e) { return pyValue(e); }).join("\n") + "\n";
    if (await sha256Hex(new TextEncoder().encode(manifest)) !== state.seal.manifest_sha256) {
      add("DSV-006", "", "manifest bytes are not the bytes that were sealed");
    }
    if (state.seal.count !== entries.length) add("DSV-005", "", "seal records " + state.seal.count + " artefacts, the manifest holds " + entries.length);
    if (entries.length && state.seal.root !== entries[entries.length - 1].entry_hash) {
      add("DSV-005", "", "seal root does not match the last manifest entry");
    }
    var keyField = el("demo-key");
    var passphrase = keyField ? keyField.value : "";
    var signature = state.seal.signature;
    var signatureState = "not signed";
    if (passphrase) {
      if (!signature) {
        add("DSV-009", "", "the seal carries no signature and a key was given");
        signatureState = "missing";
      } else if (await hmacHex(new TextEncoder().encode(passphrase), sealBody(state.seal)) !== signature.mac) {
        add("DSV-009", "", "the seal signature does not verify with this key");
        signatureState = "wrong key";
      } else {
        signatureState = "verified";
      }
    } else if (signature) {
      signatureState = "unverified: the seal is signed, and no key was given to check it";
    }

    findings.sort(function (a, b) {
      return (RANK[b.severity] - RANK[a.severity]) || (a.check < b.check ? -1 : a.check > b.check ? 1 : 0) ||
        (a.artefact < b.artefact ? -1 : a.artefact > b.artefact ? 1 : 0);
    });
    var ms = performance.now() - started;
    if (findings.length) {
      say("bad", "<b>Not intact.</b> " + findings.length + " finding" + (findings.length === 1 ? "" : "s") +
        " on " + entries.length + " artefact" + (entries.length === 1 ? "" : "s") + ", " + bytes(totalBytes()) + " re-hashed in " + msText(ms) +
        "<ul>" + findings.map(function (f) {
          return "<li><b>" + esc(f.check) + "</b> " + esc(f.artefact || "seal") + ": " + esc(f.detail) + "</li>";
        }).join("") + "</ul>");
    } else {
      say("good", "Intact. All " + entries.length + " artefact" + (entries.length === 1 ? "" : "s") +
        " re-hash to their manifest entry, every entry chains to the one before it, the manifest bytes are the sealed bytes, and the chain ends at the seal. " +
        bytes(totalBytes()) + " in " + msText(ms) + ". Seal signature: " + esc(signatureState) + ".");
    }
    return findings;
  }

  /* ---- the two things a reader does to their own case ---- */

  function tamper() {
    if (!state.seal) { say("bad", "seal your case first, then change a byte in it"); return; }
    if (state.lastFlip) { say("", "one byte is already changed. Press verify, or put it back."); return; }
    var target = state.files[0];
    var before = target.bytes[0];
    target.bytes[0] = before ^ 0xff;
    state.lastFlip = { index: 0, byte: before };
    say("", "byte 1 of " + esc(target.name) + " changed: 0x" + before.toString(16).padStart(2, "0") + " became 0x" +
      target.bytes[0].toString(16).padStart(2, "0") + ". The manifest was not touched. Press verify.");
  }

  function restore() {
    if (!state.lastFlip) { say("", "nothing is changed in this case"); return; }
    var target = state.files[state.lastFlip.index];
    target.bytes[0] = state.lastFlip.byte;
    state.lastFlip = null;
    say("", "byte 1 of " + esc(target.name) + " put back. Press verify: the same case verifies intact again.");
  }

  function reset() {
    state.files = []; state.entries = null; state.seal = null; state.manifest = null; state.lastFlip = null;
    render();
    say("", "empty. Add your own files, or paste text, then seal.");
  }

  function sample() {
    var stamp = nowStamp();
    addText("notes.txt", "Interview note, exhibit B collected from the desk drawer.\nRecorded at " + stamp + "\n");
    addText("hash-log.txt", "10:02 intake\n10:04 hash\n10:05 sealed by the examiner\n");
    addText("disk.img", "PLACEHOLDER-IMAGE-BYTES\n");
  }

  /* ---- the case leaves as a folder ---- */

  function crc32(buf) {
    var table = crc32.table;
    if (!table) {
      table = crc32.table = new Int32Array(256);
      for (var n = 0; n < 256; n++) {
        var c = n;
        for (var k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        table[n] = c;
      }
    }
    var crc = -1;
    for (var i = 0; i < buf.length; i++) crc = (crc >>> 8) ^ table[(crc ^ buf[i]) & 0xff];
    return (crc ^ -1) >>> 0;
  }

  function zip(files) {
    /* stored, no compression: a case is already hashed bytes, and a deflate
       implementation here would be one more thing to trust */
    var enc = new TextEncoder();
    var parts = [], central = [], offset = 0;
    files.forEach(function (f) {
      var name = enc.encode(f.name);
      var data = f.data;
      var crc = crc32(data);
      var local = new Uint8Array(30 + name.length);
      var dv = new DataView(local.buffer);
      dv.setUint32(0, 0x04034b50, true);
      dv.setUint16(4, 20, true);
      dv.setUint16(6, 0x0800, true);        /* UTF-8 names */
      dv.setUint16(8, 0, true);             /* stored */
      dv.setUint16(10, 0, true); dv.setUint16(12, 0, true);
      dv.setUint32(14, crc, true);
      dv.setUint32(18, data.length, true);
      dv.setUint32(22, data.length, true);
      dv.setUint16(26, name.length, true);
      dv.setUint16(28, 0, true);
      local.set(name, 30);
      parts.push(local, data);

      var cd = new Uint8Array(46 + name.length);
      var cv = new DataView(cd.buffer);
      cv.setUint32(0, 0x02014b50, true);
      cv.setUint16(4, 20, true); cv.setUint16(6, 20, true);
      cv.setUint16(8, 0x0800, true);
      cv.setUint16(10, 0, true);
      cv.setUint16(12, 0, true); cv.setUint16(14, 0, true);
      cv.setUint32(16, crc, true);
      cv.setUint32(20, data.length, true);
      cv.setUint32(24, data.length, true);
      cv.setUint16(28, name.length, true);
      cv.setUint16(30, 0, true); cv.setUint16(32, 0, true);
      cv.setUint16(34, 0, true); cv.setUint16(36, 0, true);
      cv.setUint32(38, 0, true);
      cv.setUint32(42, offset, true);
      cd.set(name, 46);
      central.push(cd);
      offset += local.length + data.length;
    });
    var cdSize = central.reduce(function (n, c) { return n + c.length; }, 0);
    var end = new Uint8Array(22);
    var ev = new DataView(end.buffer);
    ev.setUint32(0, 0x06054b50, true);
    ev.setUint16(8, files.length, true);
    ev.setUint16(10, files.length, true);
    ev.setUint32(12, cdSize, true);
    ev.setUint32(16, offset, true);
    return new Blob(parts.concat(central, [end]), { type: "application/zip" });
  }

  async function downloadCase() {
    if (!state.seal) { say("bad", "seal the case first"); return; }
    var enc = new TextEncoder();
    var entries = state.entries;
    var caseDoc = {
      case_id: "browser-" + state.seal.root.slice(0, 12),
      examiner: "",
      description: "sealed in a browser tab on the dastavej page, from the reader's own files",
      created_at: state.seal.sealed_at,
      tool: state.seal.tool
    };
    var files = [
      { name: "case.json", data: enc.encode(JSON.stringify(caseDoc, null, 2) + "\n") },
      { name: "manifest.jsonl", data: enc.encode(state.manifest) },
      { name: "seal.json", data: enc.encode(JSON.stringify(state.seal, null, 2) + "\n") }
    ];
    for (var i = 0; i < entries.length; i++) {
      files.push({ name: "artefacts/" + entries[i].artefact, data: state.files[i].bytes });
    }
    var blob = zip(files);
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "dastavej-case-" + state.seal.root.slice(0, 8) + ".zip";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 10000);
    say("good", "case downloaded: case.json, manifest.jsonl, seal.json and " + entries.length +
      " artefact" + (entries.length === 1 ? "" : "s") + ". Unzip it and run <code>python3 dastavej.py verify &lt;folder&gt;" +
      (state.seal.signature ? " --key &lt;the passphrase, saved as a file&gt;" : "") + "</code>" +
      (state.seal.signature ? ", which reports the seal signature as verified." : "."));
  }

  /* ---- rendering ---- */

  function say(kind, html) {
    var box = el("demo-verdict");
    if (!box) return;
    box.className = "demo-verdict" + (kind ? " " + kind : "");
    box.innerHTML = html;
  }

  function render() {
    var match = state.entries ? matchEntries() : null;
    var rows = state.files.map(function (f, i) {
      var at = match ? match.map.indexOf(i) : -1;
      var sealed = at >= 0 ? state.entries[at] : null;
      var note = !state.entries ? "not sealed" : sealed ? sealed.sha256.slice(0, 12) + "…" : "not in the manifest";
      return "<tr><td class='num'>" + (i + 1) + "</td><td>" + esc(f.name) + "</td><td class='num'>" + bytes(f.bytes.length) +
        "</td><td class='num mono'>" + note +
        "</td><td class='num'><button class='link' data-remove='" + i + "' aria-label='remove " + esc(f.name) + "'>remove</button></td></tr>";
    }).join("");
    var table = el("demo-files");
    if (table) {
      table.innerHTML = state.files.length
        ? "<tr><th class='num'>#</th><th>Your file</th><th class='num'>Bytes</th><th class='num'>SHA-256</th><th class='num'></th></tr>" + rows
        : "<tr><td class='empty'>nothing added yet: your files appear here, and nothing is hashed until you seal</td></tr>";
    }
    var mtable = el("demo-manifest");
    if (mtable) {
      if (state.entries) {
        mtable.innerHTML = "<tr><th class='num'>#</th><th>Artefact</th><th class='num'>Bytes</th><th class='num'>SHA-256</th><th class='num'>Prev</th><th class='num'>Entry hash</th></tr>" +
          state.entries.map(function (e) {
            return "<tr><td class='id'>" + e.seq + "</td><td>" + esc(e.artefact) + "</td><td class='num'>" + e.size +
              "</td><td class='num mono'>" + e.sha256.slice(0, 12) + "…</td><td class='num mono'>" + e.prev.slice(0, 12) +
              "…</td><td class='num mono'>" + e.entry_hash.slice(0, 12) + "…</td></tr>";
          }).join("");
      } else {
        mtable.innerHTML = "<tr><td class='empty'>the manifest is written when you seal</td></tr>";
      }
    }
    var root = el("demo-root");
    if (root) root.textContent = state.seal ? state.seal.root : "not sealed";
    var count = el("demo-count");
    if (count) {
      count.textContent = state.files.length
        ? state.files.length + " artefact" + (state.files.length === 1 ? "" : "s") + " · " + bytes(totalBytes()) + (state.seal ? " · sealed" : " · not sealed")
        : "empty case";
    }
    ["demo-seal", "demo-verify", "demo-tamper", "demo-restore", "demo-download"].forEach(function (id) {
      var b = el(id);
      if (!b) return;
      var needsSeal = id !== "demo-seal";
      b.disabled = state.busy || (needsSeal ? !state.seal : !state.files.length);
    });
    var add = el("demo-add");
    if (add) add.disabled = state.busy;
    var paste = el("demo-paste-add");
    if (paste) paste.disabled = state.busy;
  }

  /* A cached page can outlive a deploy: Pages serves index.html with
     max-age=600, so a returning browser may run this script against yesterday's
     markup for a few minutes. Every lookup here is therefore optional - a
     missing control is skipped, never thrown on. */
  function on(id, event, fn) {
    var node = el(id);
    if (node) node.addEventListener(event, fn);
  }

  function start() {
    if (!window.crypto || !crypto.subtle) {
      say("bad", "this browser does not expose crypto.subtle, so nothing can be hashed here. The command-line tool has no such dependency.");
      return;
    }
    var input = el("demo-file-input");
    var zone = el("demo-drop");
    function take(list) {
      if (list && list.length) addFiles(Array.prototype.slice.call(list));
    }
    if (input) input.addEventListener("change", function () { take(input.files); input.value = ""; });
    if (zone) {
      ["dragenter", "dragover"].forEach(function (ev) {
        zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.add("over"); });
      });
      ["dragleave", "drop"].forEach(function (ev) {
        zone.addEventListener(ev, function (e) { e.preventDefault(); zone.classList.remove("over"); });
      });
      zone.addEventListener("drop", function (e) {
        if (e.dataTransfer && e.dataTransfer.files) take(e.dataTransfer.files);
      });
      zone.addEventListener("click", function () { if (input) input.click(); });
      zone.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); if (input) input.click(); }
      });
    }
    var pasteAdd = el("demo-paste-add");
    if (pasteAdd) pasteAdd.addEventListener("click", function () {
      var name = (el("demo-paste-name").value || "").trim();
      var text = el("demo-paste-text").value;
      if (!text) { say("bad", "paste some text first, or add files above"); return; }
      addText(name, text);
      el("demo-paste-text").value = "";
    });
    on("demo-seal", "click", sealCase);
    on("demo-verify", "click", verifyCase);
    on("demo-tamper", "click", tamper);
    on("demo-restore", "click", restore);
    on("demo-download", "click", downloadCase);
    on("demo-reset", "click", reset);
    on("demo-sample", "click", sample);
    document.addEventListener("click", function (e) {
      var b = e.target.closest && e.target.closest("button[data-remove]");
      if (b) removeAt(Number(b.getAttribute("data-remove")));
    });
    if (!el("demo-files") && !el("demo-manifest")) return;   /* not this page's markup */
    if (!el("demo-drop")) {
      /* the markup here predates this script: the controls it wired are gone, so
         say what happened instead of leaving three buttons that do nothing */
      say("", "This page is an older copy of the demo, cached by your browser before the last deploy. " +
        "Reload to get the current one.");
      return;
    }
    render();
    say("", "Add your own files, or paste text, then seal. Nothing here is precomputed: your browser reads the bytes and does the hashing.");
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
