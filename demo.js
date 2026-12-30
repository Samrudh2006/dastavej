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

  var VERSION = "1.2.0";
  var GENESIS = "0".repeat(64);
  var MAX_TOTAL = 250 * 1024 * 1024;   /* the whole case, in bytes */
  var MAX_FILES = 200;
  /* 255 bytes is what most filesystems allow for one name, and the case prefixes five of them
     ("0001_"). A file at the limit sealed here produced a zip that could not be unzipped on disk,
     so the reader got a case the tool could never verify; it is refused at the door instead. */
  var MAX_NAME = 250;

  var SEVERITY = {
    "DSV-001": "critical", "DSV-002": "critical", "DSV-003": "high",
    "DSV-004": "critical", "DSV-005": "critical", "DSV-006": "critical",
    "DSV-007": "high", "DSV-008": "low", "DSV-009": "critical",
    "DSV-010": "critical", "DSV-011": "low"
  };
  var TITLES = {
    "DSV-001": "Artefact content changed since intake",
    "DSV-002": "Artefact missing from the case",
    "DSV-003": "File in the case folder that the manifest does not record",
    "DSV-004": "Manifest chain broken",
    "DSV-005": "Seal does not match the manifest",
    "DSV-006": "Manifest bytes differ from the sealed bytes",
    "DSV-007": "Artefact sequence out of order",
    "DSV-008": "Case is unsealed",
    "DSV-009": "Seal signature missing or wrong",
    "DSV-010": "Witness record does not verify",
    "DSV-011": "Timestamp token cannot be checked by this build"
  };
  var RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };

  var state = { files: [], entries: null, seal: null, manifest: null, lastFlip: null, busy: false, signingKey: null };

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
  /* JSON the way json.dump writes it: ensure_ascii, so every non-ASCII character
     is a \u escape. JSON.stringify emits raw UTF-8, which every parser reads the
     same way but which makes the file's bytes differ from the tool's for a case
     with a non-ASCII name - and the export claim is byte-for-byte. */
  function pyJson(value, indent) {
    return JSON.stringify(value, null, indent).replace(/[\u0080-\uffff]/g, function (c) {
      return "\\u" + c.charCodeAt(0).toString(16).padStart(4, "0");
    });
  }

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

  /* Ed25519 over bytes with the key the reader supplied: the same WebCrypto path the witness
     record uses, so a reader can check an Ed25519 seal without the tool and without the seed. */
  async function ed25519Verify(publicHex, signatureHex, message) {
    var publicKey = hexToBytes(String(publicHex || ""));
    var signature = hexToBytes(String(signatureHex || ""));
    if (!publicKey || publicKey.length !== 32 || !signature) return false;
    try {
      var key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "Ed25519" }, key, signature, new TextEncoder().encode(message));
    } catch (e) { return false; }
  }

  function sealBody(seal) {
    var body = {};
    Object.keys(seal).forEach(function (k) { if (k !== "signature") body[k] = seal[k]; });
    return pyValue(body);
  }

  /* ---- a witness record: a second key over the same root ----
   * The record names its own public key, so a reader checks a signature they
   * neither made nor could forge, with nothing but the record and WebCrypto.
   */
  var WITNESS_FIELDS = ["case_id", "root", "seen_at", "witness", "public_key", "signature"];

  function hexToBytes(hex) {
    if (typeof hex !== "string" || hex.length % 2) return null;
    var out = new Uint8Array(hex.length / 2);
    for (var i = 0; i < out.length; i++) {
      var b = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
      if (isNaN(b)) return null;
      out[i] = b;
    }
    return out;
  }

  /* the bytes the witness signed: dastavej.witness_body(), same four fields */
  function witnessBody(record) {
    return pyValue({
      case_id: record.case_id, root: record.root, seen_at: record.seen_at, witness: record.witness
    });
  }

  /* the JSON type of a value, named as the tool names it: a record whose fields
     are not strings is not one dastavej wrote, and the two reports have to say
     the same sentence about it or they stop matching on a broken case */
  function typeName(value) {
    if (value === null) return "null";
    if (Array.isArray(value)) return "array";
    return typeof value === "object" ? "object" : typeof value;
  }

  async function checkWitness(record, seal, caseId, add) {
    var missing = WITNESS_FIELDS.filter(function (f) { return !(f in record); });
    if (missing.length) {
      add("DSV-010", "", "witness.json has no " + missing.join(", ") + ": this is not a record dastavej wrote");
      return;
    }
    for (var i = 0; i < WITNESS_FIELDS.length; i++) {
      var field = WITNESS_FIELDS[i];
      if (typeof record[field] !== "string") {
        add("DSV-010", "", "witness.json " + field + " is " + typeName(record[field]) +
          ", not a string: this is not a record dastavej wrote");
        return;
      }
    }
    var root = (seal || {}).root || "";
    if (record.root !== root) {
      add("DSV-010", "", "the witness saw root " + String(record.root).slice(0, 16) +
        ", the seal root is " + String(root).slice(0, 16));
    }
    if (caseId && record.case_id !== caseId) {
      add("DSV-010", "", "the witness record is for case " + record.case_id + ", this case is " + caseId);
    }
    var good = false;
    var publicKey = hexToBytes(String(record.public_key));
    var signature = hexToBytes(String(record.signature));
    if (publicKey && publicKey.length === 32 && signature) {
      try {
        var key = await crypto.subtle.importKey("raw", publicKey, { name: "Ed25519" }, false, ["verify"]);
        good = await crypto.subtle.verify({ name: "Ed25519" }, key, signature,
          new TextEncoder().encode(witnessBody(record)));
      } catch (e) { good = false; }
    }
    if (!good) add("DSV-010", "", "the witness signature does not verify with the public key it carries");
  }

  /* The token's own fields, in the order the tool lists them, and the same sentence when one
     is missing: this is a record dastavej writes, so a record without them is not one. */
  var TOKEN_FIELDS = ["root", "tsa", "stored_at", "token_sha256"];

  async function checkTimestamp(stamp, tokenBytes, seal, add) {
    caseState.tokenSha = "";
    var bad = TOKEN_FIELDS.filter(function (f) { return typeof stamp[f] !== "string"; });
    if (bad.length) {
      add("DSV-011", "", "timestamp.json has no " + bad.join(", ") +
        ": this is not a record dastavej wrote");
      return "invalid";
    }
    var status = "unverified";
    if (!tokenBytes) {
      add("DSV-011", "", "timestamp.json names a token and timestamp.token is not in the case");
      status = "invalid";
    } else {
      /* the hash of the token the reader handed over: shown on the row, so the token they hold
         can be compared with the token that was stored rather than taken on trust */
      caseState.tokenSha = await sha256Hex(tokenBytes);
      if (caseState.tokenSha !== stamp.token_sha256) {
        add("DSV-011", "", "timestamp.token is not the token that was stored");
        status = "invalid";
      }
    }
    var root = (seal || {}).root || "";
    if (stamp.root !== root) {
      add("DSV-011", "", "the timestamp covers root " + String(stamp.root).slice(0, 16) +
        ", the seal root is " + String(root).slice(0, 16));
      status = "invalid";
    }
    if (status === "unverified") {
      /* the one sentence that matters: what was checked, and that the token was not */
      add("DSV-011", "", "the case carries an RFC 3161 token from " + stamp.tsa + " stored at " +
        stamp.stored_at + "; this build cannot verify it (X.509 and CMS are not in the standard " +
        "library), so it is reported unverified: check it with openssl ts -verify -in " +
        "timestamp.token -data <a file holding the root> -CAfile <the TSA's certificate>");
    }
    return status;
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

  /* ---- archives -------------------------------------------------------------------------------
     `dastavej add --unpack` takes a zip or a tar and records the archive and each member as its own
     artefact, refusing a member whose path leaves the folder, a symlink, and two members with one
     name. The tab could not do it at all, so an examiner had to reach for the CLI for the one step
     that most often comes first. This reads a zip here, with the same three refusals and the same
     wording, and stores each member's bytes exactly as the archive holds them.

     Only what the format needs: the end-of-central-directory record, then each entry's central
     header, then its local header for the data offset. Stored and deflated members are supported
     (methods 0 and 8); anything else is refused by name rather than guessed at. A tar is refused
     with the reason, because a tar parser is a second format's worth of risk and the tab says so
     instead of pretending. */
  function zipEnd(dv, u8) {
    for (var i = u8.length - 22; i >= Math.max(0, u8.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) return i;
    }
    return -1;
  }

  async function readZip(u8) {
    var dv = new DataView(u8.buffer, u8.byteOffset, u8.byteLength);
    var eocd = zipEnd(dv, u8);
    if (eocd < 0) return { problem: "this is not a zip: it has no end-of-central-directory record" };
    var count = dv.getUint16(eocd + 10, true);
    var cdOff = dv.getUint32(eocd + 16, true);
    var members = [], seen = {}, total = 0;
    var budget = Math.max(u8.length * 200, 64 * 1024 * 1024);
    var p = cdOff;
    for (var n = 0; n < count; n++) {
      if (dv.getUint32(p, true) !== 0x02014b50) return { problem: "the zip's central directory is malformed" };
      var madeBy = dv.getUint16(p + 4, true);
      var method = dv.getUint16(p + 10, true);
      var compSize = dv.getUint32(p + 20, true);
      var rawSize = dv.getUint32(p + 24, true);
      var nameLen = dv.getUint16(p + 28, true);
      var extraLen = dv.getUint16(p + 30, true);
      var commentLen = dv.getUint16(p + 32, true);
      var extAttr = dv.getUint32(p + 38, true);
      var localOff = dv.getUint32(p + 42, true);
      var name = new TextDecoder("utf-8").decode(u8.subarray(p + 46, p + 46 + nameLen));
      p += 46 + nameLen + extraLen + commentLen;
      if (name.slice(-1) === "/") continue;
      /* the same three refusals the tool makes, in its own words */
      var safe = name && name.charAt(0) !== "/" && name.charAt(0) !== "\\" && !/^[A-Za-z]:/.test(name) &&
        name.replace(/\\/g, "/").split("/").every(function (part) { return part !== "" && part !== ".."; });
      if (!safe) {
        return { problem: "this zip holds a member named \u201c" + name + "\u201d: that path leaves the folder it is " +
          "unpacked into, so this archive is refused, not unpacked" };
      }
      if (((extAttr >>> 16) & 0o170000) === 0o120000) {
        return { problem: "this zip holds a symlink (" + name + "): a symlink in evidence can point anywhere, " +
          "so this archive is refused" };
      }
      var base = name.split("/").pop();
      if (seen[base]) {
        return { problem: "this zip holds two members named \u201c" + base + "\u201d: each artefact is intaked under " +
          "its own name, so two files with one name cannot both be added" };
      }
      seen[base] = true;
      total += rawSize;
      if (total > budget) {
        return { problem: "this zip unpacks to more than " + bytes(budget) + " from " + bytes(u8.length) +
          ": refusing a compression ratio over 200:1" };
      }
      if (dv.getUint32(localOff, true) !== 0x04034b50) return { problem: "the zip's entry for " + base + " is malformed" };
      var lName = dv.getUint16(localOff + 26, true);
      var lExtra = dv.getUint16(localOff + 28, true);
      var start = localOff + 30 + lName + lExtra;
      var packed = u8.subarray(start, start + compSize);
      var data;
      if (method === 0) {
        data = packed;
      } else if (method === 8) {
        if (typeof DecompressionStream === "undefined") {
          return { problem: "this browser cannot inflate a deflated member, so " + base + " cannot be read here" };
        }
        var stream = new Blob([packed]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
        data = new Uint8Array(await new Response(stream).arrayBuffer());
      } else {
        return { problem: "this zip stores " + base + " with compression method " + method +
          ", which this tab does not read: it reads stored (0) and deflated (8)" };
      }
      members.push({ name: base, bytes: data });
    }
    return { members: members };
  }

  async function addFiles(list) {
    var added = 0, skipped = [], unpacked = [];
    for (var i = 0; i < list.length; i++) {
      var file = list[i];
      if (state.files.length >= MAX_FILES) { skipped.push(file.name + " (more than " + MAX_FILES + " files)"); continue; }
      if (totalBytes() + file.size > MAX_TOTAL) { skipped.push(file.name + " (the case would go past " + bytes(MAX_TOTAL) + ")"); continue; }
      if (new TextEncoder().encode(String(file.name || "")).length > MAX_NAME) {
        skipped.push(file.name + " (its name is over " + MAX_NAME + " bytes, and the case prefixes a sequence number, so the folder could not be unzipped)");
        continue;
      }
      var buf = await file.arrayBuffer();
      var data = new Uint8Array(buf);
      var lower = String(file.name || "").toLowerCase();
      if (/\.(tar|tgz|tar\.gz)$/.test(lower)) {
        skipped.push(file.name + " (a tar is not read in this tab: `dastavej add --unpack` takes one, and this page says so rather than unpacking it wrong)");
        continue;
      }
      if (lower.slice(-4) === ".zip") {
        var un = await readZip(data);
        if (un.problem) { skipped.push(file.name + " (" + un.problem + ")"); continue; }
        state.files.push({ name: file.name || "file", bytes: data });
        added++;
        var got = 0;
        for (var m = 0; m < un.members.length; m++) {
          var member = un.members[m];
          if (state.files.length >= MAX_FILES) {
            skipped.push(member.name + " (more than " + MAX_FILES + " files)");
            break;
          }
          if (totalBytes() + member.bytes.length > MAX_TOTAL) {
            skipped.push(member.name + " (the case would go past " + bytes(MAX_TOTAL) + ")");
            break;
          }
          state.files.push({ name: member.name, bytes: member.bytes });
          got++;
        }
        unpacked.push(file.name + " and its " + got + " member" + (got === 1 ? "" : "s"));
        continue;
      }
      state.files.push({ name: file.name || "file", bytes: data });
      added++;
    }
    if (added) state.lastFlip = null;
    render();
    if (skipped.length) {
      say("bad", "<b>Not added:</b><ul>" + skipped.map(function (s) { return "<li>" + esc(s) + "</li>"; }).join("") + "</ul>");
    } else if (added) {
      say("", added + " file" + (added === 1 ? "" : "s") + " added." +
        (unpacked.length ? " Unpacked " + unpacked.join("; ") + ", each as its own artefact, as `add --unpack` does." : "") +
        memoryNote() + " " + (state.seal
        ? "The case is still sealed on the " + state.seal.count + " artefact" + (state.seal.count === 1 ? "" : "s") + " it was sealed with, so verify will report the new file as unrecorded. Seal again to include it."
        : "Seal the case to hash them into a manifest."));
    }
    return added;
  }

  function addText(name, text) {
    /* a case folder holds file names, not paths: a name with a separator in it would be
       written into the manifest with that separator and then land in the zip under a path,
       which no extractor agrees on and which comes back as DSV-002 after download */
    var typed = name;
    name = baseName(String(name || "").replace(/\\/g, "/"));
    if (!name || name === "." || name === "..") name = "notes.txt";
    var data = new TextEncoder().encode(text);
    if (totalBytes() + data.length > MAX_TOTAL) { say("bad", "that would go past " + bytes(MAX_TOTAL)); return; }
    if (new TextEncoder().encode(name).length > MAX_NAME) {
      say("bad", "that name is " + new TextEncoder().encode(name).length + " bytes, over the " + MAX_NAME +
        " a case can hold: it prefixes each artefact with a sequence number, so the folder could not be unzipped. Shorten it and add it again.");
      return;
    }
    state.files.push({ name: name, bytes: data });
    state.lastFlip = null;
    render();
    var renamed = typed && typed !== name ? " A case folder holds file names, not paths, so that is saved as <code>" + esc(name) + "</code>." : "";
    say("", "added " + esc(name) + " (" + bytes(data.length) + ")." + renamed + " " + (state.seal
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
    if (state.busy) return;
    if (!state.files.length) { say("bad", "add at least one file first"); return; }
    state.busy = true;
    render();
    var started = performance.now();
    var entries = [], prev = GENESIS;
    for (var i = 0; i < state.files.length; i++) {
      var f = state.files[i];
      var seq = i + 1;
      say("", "hashing " + (i + 1) + " of " + state.files.length + ": " + esc(f.name) +
        " (" + bytes(f.bytes.length) + ")…");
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
    if (state.signingKey) {
      /* the key made in this tab: ed25519 over the seal's own body, so the case can be checked
         by anyone holding the public key and re-made by nobody without the seed */
      var sig = await crypto.subtle.sign({ name: "Ed25519" }, state.signingKey.privateKey,
        new TextEncoder().encode(sealBody(state.seal)));
      state.seal.signature = {
        scheme: "ed25519",
        public_key: state.signingKey.publicHex,
        signature: Array.from(new Uint8Array(sig)).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("")
      };
    } else if (passphrase) {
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

  /* ---- the tool's verify(), in the tab -------------------------------------
   * dastavej.verify() is the reference. This reproduces it field for field: the
   * same findings, the same wording, the same sort, and the same report body, so
   * report_sha256 here is the hash `verify --json` prints for the same case. The
   * only difference is that the case folder is what the reader handed over.
   */
  async function cliVerify(opts) {
    var entries = opts.entries || [];
    var seal = opts.seal || null;
    var keyBytes = opts.keyBytes || null;
    var files = opts.files || [];
    var findings = [];

    function add(check, artefact, detail) {
      findings.push({ check: check, title: TITLES[check], severity: SEVERITY[check],
        artefact: artefact || "", detail: detail });
    }

    var prev = GENESIS;
    for (var i = 0; i < entries.length; i++) {
      var entry = entries[i];
      var n = i + 1;
      if (entry.seq !== n) add("DSV-007", entry.artefact, "entry " + n + " carries seq " + entry.seq);
      if (entry.prev !== prev) add("DSV-004", entry.artefact,
        "entry " + n + " points at " + String(entry.prev).slice(0, 12) + " not " + prev.slice(0, 12));
      if (await entryHash(entry) !== entry.entry_hash) add("DSV-004", entry.artefact,
        "entry " + n + " hash does not match its own content");
      prev = entry.entry_hash;
    }

    var used = files.map(function () { return false; });
    for (var j = 0; j < entries.length; j++) {
      var rec = entries[j];
      var file = null, at = -1;
      /* the path the manifest records first: an artefact named sub/a.txt has to reach
         artefacts/sub/a.txt, not the first file in the drop that happens to be called a.txt */
      for (var k0 = 0; k0 < files.length; k0++) {
        if (!used[k0] && files[k0].rel && files[k0].rel === rec.artefact) { at = k0; file = files[k0]; break; }
      }
      for (var k = 0; !file && k < files.length; k++) {
        if (used[k]) continue;
        if (files[k].name === rec.artefact || files[k].name === rec.source) { at = k; file = files[k]; break; }
      }
      /* A manifest that names one file twice leaves the second entry with no unused file.
         The file is still there, so calling it missing would be a finding about the folder
         that the folder does not support; the tool resolves each entry by name on disk and
         finds it both times. Take the name again, and keep the first match marked used so an
         unrecorded file is still reported once. */
      if (!file) {
        for (var k2 = 0; k2 < files.length; k2++) {
          if (files[k2].name === rec.artefact || files[k2].name === rec.source) { at = k2; file = files[k2]; break; }
        }
      }
      if (!file) { add("DSV-002", rec.artefact, rec.artefact + " is not in the case folder"); continue; }
      used[at] = true;
      if (opts.progress) opts.progress(j + 1, entries.length, rec.artefact, file.bytes.length);
      var digest = await sha256Hex(file.bytes);
      if (digest !== rec.sha256) {
        var detail = rec.artefact + " now hashes to " + digest.slice(0, 16) + ", recorded " + rec.sha256.slice(0, 16);
        if (file.bytes.length !== rec.size) {
          detail += "; it is also " + file.bytes.length + " bytes, recorded " + rec.size;
        }
        add("DSV-001", rec.artefact, detail);
      } else if (file.bytes.length !== rec.size) {
        add("DSV-001", rec.artefact, rec.artefact + " is " + file.bytes.length + " bytes, the manifest records " + rec.size);
      }
    }

    for (var m = 0; m < files.length; m++) {
      if (!used[m]) {
        /* the path the tool would name: a file inside artefacts/0001_sub/ is
           "0001_sub/extra.txt" to verify, and the two reports are compared by hash */
        var unrecorded = files[m].rel || files[m].name;
        add("DSV-003", unrecorded, unrecorded + " is in the case folder and not in the manifest");
      }
    }

    if (!seal) {
      add("DSV-008", "", "no seal.json in the case");
    } else {
      if (seal.count === undefined || seal.count === null) {
        /* "undefined artefacts" was the page's own leak: the tool said None, and neither is
           a sentence. Both now say what happened - the seal carries no count at all. */
        add("DSV-005", "", "seal records no artefact count, manifest holds " + entries.length);
      } else if (seal.count !== entries.length) {
        add("DSV-005", "", "seal records " + seal.count + " artefacts, manifest holds " + entries.length);
      }
      if (entries.length && seal.root !== entries[entries.length - 1].entry_hash) {
        add("DSV-005", "", "seal root does not match the last manifest entry");
      }
      if (opts.manifestBytes && seal.manifest_sha256) {
        if (await sha256Hex(opts.manifestBytes) !== seal.manifest_sha256) {
          add("DSV-006", "", "manifest bytes are not the bytes that were sealed");
        }
      }
      var pubHex = opts.publicKeyHex || null;
      if (keyBytes || pubHex) {
        var signature = seal.signature || null;
        if (!signature) {
          add("DSV-009", "", "the seal carries no signature and a key was supplied");
        } else if (pubHex) {
          /* the public-key path, in the tool's own three sentences: a different scheme, a
             different key, and a signature that does not hold. Same words, or the two reports
             stop matching on the same case. */
          if (signature.scheme !== "ed25519") {
            add("DSV-009", "", "the seal is signed with " + signature.scheme + ", not ed25519");
          } else if (String(signature.public_key || "").toLowerCase() !== pubHex) {
            add("DSV-009", "", "the seal was signed by a different key");
          } else if (!(await ed25519Verify(pubHex, signature.signature, sealBody(seal)))) {
            add("DSV-009", "", "the seal signature does not verify with this public key");
          }
        } else if (signature.scheme !== "hmac-sha256") {
          /* an Ed25519 seal cannot be checked with a passphrase, and the tool says
             which scheme it is rather than reporting a mismatch: same words here,
             or the two reports stop matching on the same case */
          add("DSV-009", "", "the seal is signed with " + signature.scheme + ", not an HMAC this key can check");
        } else if (await hmacHex(keyBytes, sealBody(seal)) !== signature.mac) {
          add("DSV-009", "", "the seal signature does not verify with this key");
        }
      }
    }

    if (opts.witness) await checkWitness(opts.witness, seal, opts.caseId, add);
    var stampStatus = null;
    if (opts.timestamp) stampStatus = await checkTimestamp(opts.timestamp, opts.tokenBytes || null, seal, add);

    findings.sort(function (a, b) {
      return (RANK[b.severity] - RANK[a.severity]) ||
        (a.check < b.check ? -1 : a.check > b.check ? 1 : 0) ||
        (a.artefact < b.artefact ? -1 : a.artefact > b.artefact ? 1 : 0);
    });

    var body = {
      tool: "dastavej " + VERSION,
      case: opts.caseId === undefined ? null : opts.caseId,
      artefacts: entries.length,
      seal_root: (seal || {}).root || "",
      verdict: findings.length ? "altered" : "intact",
      counts: { findings: findings.length },
      findings: findings
    };
    var signed = (seal || {}).signature || null;
    var dsv009 = findings.some(function (f) { return f.check === "DSV-009"; });
    var checked = !!keyBytes || !!opts.publicKeyHex;
    if (signed) body.seal_signature = (checked && !dsv009) ? "verified" : "unverified";
    else if (checked) body.seal_signature = "missing";
    if (opts.witness) {
      /* who signed and when, not just whether it holds: the tool reports the same
         three fields, and a report that says "verified" alone sends the reader
         back to the file to find out whose word it is */
      body.witness = {
        status: findings.some(function (f) { return f.check === "DSV-010"; }) ? "invalid" : "verified",
        witness: typeof opts.witness.witness === "string" ? opts.witness.witness : null,
        seen_at: typeof opts.witness.seen_at === "string" ? opts.witness.seen_at : null
      };
    }
    if (opts.timestamp) {
      /* the tool's own three fields, absent values as null rather than dropped: a key the
         page leaves out is a report hash the tool never printed */
      body.timestamp = {
        status: stampStatus,
        tsa: opts.timestamp.tsa === undefined ? null : opts.timestamp.tsa,
        stored_at: opts.timestamp.stored_at === undefined ? null : opts.timestamp.stored_at
      };
    }
    body.report_sha256 = await sha256Hex(pyValue(body));
    return body;
  }

  async function verifyCase() {
    if (state.busy) return;
    if (!state.seal) { say("bad", "nothing is sealed yet: add files and press seal"); return; }
    state.busy = true;
    render();
    var started = performance.now();
    var keyField = el("demo-key");
    var passphrase = keyField ? keyField.value : "";
    var manifest = state.entries.map(function (e) { return pyValue(e); }).join("\n") + "\n";
    var body = await cliVerify({
      entries: state.entries,
      files: state.files,
      seal: state.seal,
      manifestBytes: new TextEncoder().encode(manifest),
      keyBytes: passphrase && !/^[0-9a-f]{64}$/i.test(passphrase.trim()) ? new TextEncoder().encode(passphrase) : null,
      /* a 64-hex value is a public key, not a passphrase: that is what the seal prints and
         what verify --public-key takes, so the field accepts either without a second input */
      publicKeyHex: /^[0-9a-f]{64}$/i.test(passphrase.trim()) ? passphrase.trim().toLowerCase() : null,
      caseId: null,
      progress: function (i, n, name, size) {
        say("", "re-hashing " + i + " of " + n + ": " + esc(name) + " (" + bytes(size) + ")…");
      }
    });
    state.busy = false;
    state.body = body;
    render();
    var ms = performance.now() - started;
    var signed = state.seal.signature ? (body.seal_signature || "unverified") : "not signed";
    if (body.findings.length) {
      say("bad", "<b>Not intact.</b> " + body.counts.findings + " finding" + (body.counts.findings === 1 ? "" : "s") +
        " on " + body.artefacts + " artefact" + (body.artefacts === 1 ? "" : "s") + ", " + bytes(totalBytes()) +
        " re-hashed in " + msText(ms) + "<ul>" + body.findings.map(function (f) {
          return "<li><b>" + esc(f.check) + "</b> " + esc(f.artefact || "seal") + ": " + esc(f.detail) + "</li>";
        }).join("") + "</ul>");
    } else {
      say("good", "Intact. All " + body.artefacts + " artefact" + (body.artefacts === 1 ? "" : "s") +
        " re-hash to their manifest entry, every entry chains to the one before it, the manifest bytes are the sealed bytes, and the chain ends at the seal. " +
        bytes(totalBytes()) + " in " + msText(ms) + (state.seal.signature
          ? ". Seal signature: " + esc(signed) + "."
          : ". The seal is unsigned: add a passphrase before sealing to sign it."));
    }
    return body;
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
    /* the signing key outlives a reset of the case: it is the reader's key, not this case's */
    var said = el("demo-key-said");
    if (said && state.signingKey) {
      said.className = "sub mono good";
      said.textContent = "signing key kept across the reset: public key " + state.signingKey.publicHex;
    }
    render();
    say("", "empty. Add your own files, or paste text, then seal.");
  }

  function sample() {
    var stamp = nowStamp();
    addText("notes.txt", "Interview note, exhibit B collected from the desk drawer.\nRecorded at " + stamp + "\n");
    addText("hash-log.txt", "10:02 intake\n10:04 hash\n10:05 sealed by the examiner\n");
    addText("disk.img", "PLACEHOLDER-IMAGE-BYTES\n");
  }

  /* ---- a case the reader already has ---------------------------------------
   * The files a case folder holds, handed to the same verify(): the tool's
   * findings, the tool's wording, the tool's report hash.
   */
  var caseState = { files: [], body: null, entries: null, seal: null, caseId: "", notes: [] };

  function baseName(path) { return String(path).split("/").pop(); }

  function readEntry(entry, path, out) {
    return new Promise(function (resolve) {
      if (entry.isFile) {
        entry.file(function (file) {
          file.arrayBuffer().then(function (buf) {
            out.push({ name: baseName(path + entry.name), path: path + entry.name, bytes: new Uint8Array(buf) });
            resolve();
          }, resolve);
        }, resolve);
      } else if (entry.isDirectory) {
        var reader = entry.createReader();
        var all = [];
        (function readMore() {
          reader.readEntries(function (batch) {
            if (!batch.length) {
              Promise.all(all.map(function (child) {
                return readEntry(child, path + entry.name + "/", out);
              })).then(resolve, resolve);
              return;
            }
            all = all.concat(Array.prototype.slice.call(batch));
            readMore();
          }, resolve);
        })();
      } else resolve();
    });
  }

  function collectFiles(dataTransfer) {
    var items = dataTransfer.items ? Array.prototype.slice.call(dataTransfer.items) : [];
    var entries = items.map(function (item) {
      return item.webkitGetAsEntry ? item.webkitGetAsEntry() : null;
    }).filter(Boolean);
    if (entries.length) {
      var out = [];
      return Promise.all(entries.map(function (e) { return readEntry(e, "", out); })).then(function () { return out; });
    }
    return Promise.all(Array.prototype.slice.call(dataTransfer.files || []).map(function (file) {
      return file.arrayBuffer().then(function (buf) {
        return { name: file.name, path: file.name, bytes: new Uint8Array(buf) };
      });
    }));
  }

  /* The tool reads a case folder as: four files at the top, and every artefact under
     artefacts/. Anything else in the folder it does not read - and a reader's folder
     usually carries something else (their own notes, a report they exported, the
     .DS_Store Finder leaves behind, the ._ copies a Mac zip adds). The page used to count
     every file it was handed as an artefact, so dropping that folder produced a DSV-003
     finding against the reader's own notes on a case the tool calls intact: a false
     accusation, and a report_sha256 no run of the tool prints.

     So the split follows the paths the browser gives us. A file under artefacts/ is an
     artefact, named by the part after artefacts/, which is the name the manifest records.
     A file anywhere else is a case file or, if it is neither of the four, ignored. When
     nothing in the drop is under artefacts/ - loose files picked out of the folder by
     hand - there is no path to go by, and every file is a candidate as before. */
  function artefactPath(p) {
    var parts = String(p).split("/");
    for (var i = 0; i < parts.length - 1; i++) {
      if (parts[i] === "artefacts") return parts.slice(i + 1).join("/");
    }
    return null;
  }

  function classifyCase(files) {
    var manifest = null, seal = null, caseDoc = null, witness = null, timestamp = null, token = null,
      wrongManifest = null, artefacts = [], outside = [];
    var anyUnder = files.some(function (f) { return artefactPath(f.path || f.name) !== null; });
    files.forEach(function (f) {
      var p = f.path || f.name;
      var n = baseName(p).toLowerCase();
      var rel = artefactPath(p);
      if (rel === null) {
        if (n === "manifest.jsonl") { manifest = f; return; }
        /* manifest.json is not the file the tool writes, and accepting it here printed
           "Intact" for a folder the tool reports as altered: the false reassurance is
           worse than the refusal, so the page refuses it in the tool's own words */
        if (n === "manifest.json") { wrongManifest = f; return; }
        if (n === "seal.json") { seal = f; return; }
        if (n === "case.json") { caseDoc = f; return; }
        if (n === "witness.json") { witness = f; return; }
        /* a case can carry an RFC 3161 token. Both files belong to the case, not to
           artefacts/, and the tool reports DSV-011 for every case that has one: a page
           that ignored them said "Intact" about a case the tool calls altered. */
        if (n === "timestamp.json") { timestamp = f; return; }
        if (n === "timestamp.token") { token = f; return; }
        if (anyUnder) { outside.push(f); return; }
        artefacts.push({ name: baseName(p), rel: p, bytes: f.bytes, under: false });
        return;
      }
      artefacts.push({ name: baseName(rel), rel: rel, bytes: f.bytes, under: true });
    });
    return { manifest: manifest, seal: seal, caseDoc: caseDoc, witness: witness,
      timestamp: timestamp, token: token, wrongManifest: wrongManifest, artefacts: artefacts,
      outside: outside };
  }

  /* the same refusal the tool makes, in the same words: a manifest missing a
     field it needs is not one dastavej wrote, and a page that prints "undefined"
     where an artefact name should be is worse than one that says so */
  var ENTRY_FIELDS = ["seq", "artefact", "sha256", "size", "prev", "entry_hash"];

  function checkManifest(entries) {
    for (var i = 0; i < entries.length; i++) {
      var entry = entries[i];
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) {
        throw new Error("manifest.jsonl entry " + (i + 1) + " is not a JSON object");
      }
      var missing = ENTRY_FIELDS.filter(function (f) { return !(f in entry); });
      if (missing.length) {
        throw new Error("manifest.jsonl entry " + (i + 1) + " has no " + missing.join(", ") +
          ": this is not a manifest dastavej wrote");
      }
    }
  }

  function parseManifest(bytes) {
    var text = new TextDecoder().decode(bytes);
    var lines = text.split("\n").filter(function (line) { return line.trim(); });
    return lines.map(function (line, i) {
      try {
        return JSON.parse(line);
      } catch (e) {
        /* the engine's own message ("Unexpected token 'o'") is not the tool's and
           says nothing a reader can act on; name the line instead */
        throw new Error("manifest.jsonl line " + (i + 1) + " is not JSON");
      }
    });
  }

  /* the eleven checks as a list in the input column: a reader who has just pressed the button
     wants to know what was looked at, and the list is a rubric before a case is loaded as well
     as a result after one. Codes and titles come from the tool's registry. */
  function renderRubric(fired, checked) {
    var list = el("case-checks");
    if (!list) return;
    var codes = Object.keys(TITLES).sort();
    list.innerHTML = codes.map(function (c) {
      return "<li class='chk" + (fired && fired[c] ? " bad" : "") + "'><span class='code'>" + esc(c) +
        "</span> <span class='what'>" + esc(TITLES[c]) + "</span></li>";
    }).join("");
    var said = el("case-checks-said");
    if (said) {
      var firedList = codes.filter(function (c) { return fired && fired[c]; });
      said.textContent = checked
        ? codes.length + " checks against this case: " +
          (firedList.length ? firedList.length + " fired (" + firedList.join(", ") + ")" : "none fired")
        : "nothing checked yet: press Check it and the checks that fire are marked here.";
    }
  }

  /* the chain table, and the rest of it on request. The first twenty entries show, because a
     150-artefact case would bury the report under its own manifest; a reader who needs entry 21
     presses once and gets every entry, instead of a sentence that counts what it did not show.
     Redrawn from caseState rather than revealed with CSS, so it reads the same at 390 where the
     table stacks and a row's display is already spoken for.
     Every field the manifest records is here: when each artefact was taken in, how big it was,
     its hash, the hash of the entry above it and the entry's own hash. The intake time is the
     one the page used to drop, and it is what tells a case assembled over days from one sealed
     in a single sitting - the chain is a timeline, not only a link list. */
  function renderChain() {
    var chain = el("case-chain");
    if (!chain) return;
    var ents = caseState.entries || [];
    var CAP = 20;
    var all = caseState.chainAll === true;
    var shown = all ? ents : ents.slice(0, CAP);
    var hex12 = function (v) { var s = String(v || ""); return s.length > 12 ? s.slice(0, 12) + "\u2026" : s; };
    chain.innerHTML = ents.length
      ? "<tr><th class='num'>#</th><th>Artefact</th><th>Added</th><th class='num'>Bytes</th><th>SHA-256</th><th>Prev</th><th>Entry hash</th></tr>" +
        shown.map(function (e) {
          return "<tr><td class='id' data-label='entry'>" + esc(e.seq) +
            "</td><td data-label='artefact'><span class='name'>" + esc(e.artefact) + "</span>" +
              /* the manifest records where each artefact came from, and it is the last field the page
                 dropped. The path can be long, so it wraps inside this cell rather than widening the
                 table, and it is never truncated: two files can share a name, and the path is what
                 tells them apart */
              (e.source ? "<div class='src'>from " + esc(e.source) + "</div>" : "") +
            "</td><td class='mono' data-label='added'>" + esc(e.added_at || "not recorded") +
            "</td><td class='num' data-label='bytes'>" + esc(Number(e.size).toLocaleString("en-US")) +
            "</td><td class='mono' data-label='sha256'>" + esc(hex12(e.sha256)) +
            "</td><td class='mono' data-label='prev'>" + esc(hex12(e.prev)) +
            "</td><td class='mono' data-label='entry hash'>" + esc(hex12(e.entry_hash)) + "</td></tr>";
        }).join("") +
        (ents.length > CAP
          ? "<tr><td class='empty' colspan='7'><button type='button' id='case-chain-more'>" +
            (all ? "hide the other " + (ents.length - CAP) + " entries"
                 : "show the other " + (ents.length - CAP) + " entries, each chained to the one above it") +
            "</button></td></tr>"
          : "")
      : "";
  }

  /* what `verify --fail-on` would exit with, for the threshold the reader picks. The tool grades
     every finding and exits 1 when anything is at or above the floor, 0 otherwise (exit 2 is a
     usage error, which no case can produce); the page printed one hardcoded sentence about
     --fail-on high, so a reader who cared about medium had to guess. This is the tool's own rule
     - SEV_RANK in dastavej.py - and the harness runs the CLI at every threshold to check it. */
  function renderSeverity() {
    var sev = el("case-sev");
    var label = el("case-failon-label");
    var sel = el("case-fail-on");
    if (!sev) return;
    var body = caseState.body;
    if (!body) {
      sev.textContent = ""; sev.hidden = true;
      if (label) label.hidden = true;
      return;
    }
    var RANK = { informational: 0, low: 1, medium: 2, high: 3, critical: 4 };
    var order = ["critical", "high", "medium", "low", "informational"];
    var counts = {};
    body.findings.forEach(function (f) { counts[f.severity] = (counts[f.severity] || 0) + 1; });
    var line = body.findings.length
      ? "severity: " + order.filter(function (k) { return counts[k]; })
        .map(function (k) { return counts[k] + " " + k; }).join(" · ")
      : "no findings";
    var pick = sel ? String(sel.value || "none") : "none";
    if (pick === "none" || !(pick in RANK)) {
      line += " · with no --fail-on the tool exits 0 whatever it finds";
    } else {
      var floor = RANK[pick];
      var hits = body.findings.filter(function (f) { return (RANK[f.severity] || 0) >= floor; }).length;
      line += " · at --fail-on " + pick + " this case exits " + (hits ? 1 : 0) +
        (hits ? ": " + hits + " finding" + (hits === 1 ? "" : "s") + " at " + pick + " or worse"
              : ": nothing here is " + pick + " or worse");
    }
    sev.textContent = line;
    sev.hidden = false;
    if (label) label.hidden = false;
  }

  /* A witness record is a second key signing the root it saw - the one claim the seal cannot make
     for itself, and until now the page could check one and not make one, which left the CLI as the
     only way to produce the record the page exists to verify. The key is made in the tab and never
     leaves it; the record carries the public key, so the tool checks it without trusting this page. */
  async function signAsWitness() {
    var said = el("case-witness-said");
    function say(cls, text) {
      if (!said) return;
      said.className = "sub mono " + cls;
      said.textContent = text;
      said.hidden = false;
    }
    if (!caseState.body) { say("bad", "check a case first: a witness record signs the root this tab checked"); return; }
    var root = caseState.body.seal_root || "";
    var caseId = caseState.caseId || "";
    if (!root) { say("bad", "this case has no seal root to sign: seal it before it is witnessed"); return; }
    if (!caseId) { say("bad", "this case has no case_id, and a witness record signs one - make the case with --case-id"); return; }
    var nameEl = el("case-witness-name");
    var name = nameEl ? String(nameEl.value || "").trim() : "";
    if (!name) { say("bad", "give the witness a name: it is what the signature is from"); return; }
    try {
      if (!caseState.witnessPair) {
        caseState.witnessPair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      }
      var pair = caseState.witnessPair;
      var raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
      var publicHex = Array.from(raw).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      var seenAt = new Date().toISOString().replace(/\.\d{3}Z$/, "Z");
      var record = { case_id: caseId, root: root, seen_at: seenAt, witness: name, public_key: publicHex };
      var sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, pair.privateKey,
        new TextEncoder().encode(witnessBody(record))));
      record.signature = Array.from(sig).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("");
      var blob = new Blob([pyJson(record, 2) + "\n"], { type: "application/json" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "witness.json";
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 10000);
      say("good", "witness record made: " + name + " signed root " + root.slice(0, 12) + "\u2026 with public key " +
        publicHex.slice(0, 12) + "\u2026 at " + seenAt + ". Save it as witness.json in the case folder and " +
        "`dastavej.py verify` reports it verified.");
    } catch (e) {
      say("bad", "this browser will not sign with Ed25519 (" + String(e.message || e) + "): `dastavej.py witness` " +
        "makes the same record from a seed on the command line.");
    }
  }

  function renderCaseReport(body, ms) {
    var box = el("case-verdict");
    var count = el("case-count");
    if (count) {
      /* the seal's own count and time: a reader comparing "150 artefacts" with a seal that
         covers a different number is looking at the one mismatch the counts alone hide, and
         the time the seal claims is the other half of what a printed seal asserts. */
      var sealInfo = caseState.seal
        ? (caseState.seal.count !== undefined && caseState.seal.count !== null
            ? " · the seal covers " + caseState.seal.count + " entr" + (caseState.seal.count === 1 ? "y" : "ies")
            : "") +
          (caseState.seal.sealed_at ? ", sealed " + caseState.seal.sealed_at : "")
        : "";
      count.textContent = body.artefacts + " artefact" + (body.artefacts === 1 ? "" : "s") +
        " · " + (body.counts.findings ? body.counts.findings + " finding" + (body.counts.findings === 1 ? "" : "s") : "no findings") +
        " · re-hashed in " + msText(ms) + sealInfo +
        (caseState.notes.length ? " · " + caseState.notes.join(" · ") : "");
    }
    if (box) {
      box.className = "demo-verdict " + (body.findings.length ? "bad" : "good");
      box.innerHTML = (body.findings.length
        ? "<b>Not intact.</b> " + body.counts.findings + " finding" + (body.counts.findings === 1 ? "" : "s") + "."
        : "<b>Intact.</b> Every artefact re-hashes to its manifest entry, every entry chains to the one before it, the manifest bytes are the sealed bytes, and the chain ends at the seal.") +
        " Verdict <code>" + esc(body.verdict) + "</code>" +
        (body.seal_signature ? ", seal signature <code>" + esc(body.seal_signature) + "</code>" : "") +
        (body.witness ? ", witness record <code>" + esc(body.witness.status) + "</code> (" +
          (body.witness.status === "verified" ? "" : "claims ") +
          esc(body.witness.witness || "unnamed") + ", " + esc(body.witness.seen_at || "no time") + ")" : "") +
        /* a case with nothing under artefacts/ still gets a verdict and a report hash, and
           "Not intact" alone reads as a claim about content nobody read. Say what was
           examined, so the finding is about the case's own files. */
        (body.artefacts === 0
          ? " Nothing was examined: no file under <code>artefacts/</code> was in this drop, so what follows is about the case's own files, not about content"
          : "") + ".";
    }
    var table = el("case-findings");
    if (table) {
      table.innerHTML = body.findings.length
        ? "<tr><th>Check</th><th>Artefact</th><th>What it found</th><th class='num'>Severity</th></tr>" +
          body.findings.map(function (f) {
            /* data-label so the row can stack on a phone instead of scrolling sideways:
               a severity column cut off the right edge is the one column a reader must see */
            return "<tr><td class='id' data-label='check'>" + esc(f.check) +
              "</td><td data-label='artefact'>" + esc(f.artefact || "-") +
              "</td><td data-label='what it found'>" + esc(f.detail) +
              "</td><td class='num' data-label='severity'>" + esc(f.severity) + "</td></tr>";
          }).join("")
        : "<tr><td class='empty'>no findings: this case verifies intact</td></tr>";
    }
    /* the chain, entry by entry. The page asserted the chain in words ("each entry carries the
       hash of the one before it") and printed only counts, so a reader had to trust the sentence.
       These are the manifest's own fields, the same six columns the workbench shows for a case
       you build here. The first twenty are shown so a 150-artefact case cannot bury the rest of
       the report, and the rest are one press away: "and N more" is a number, not evidence. */
    renderChain();
    /* the tool's report names the case; the page printed the verdict, the root and the
       report hash but never the id, the examiner or the date, so a reader holding a printed
       report could not tell which folder it came from. */
    var ident = el("case-ident");
    if (ident) {
      var doc = caseState.doc || null;
      var sealTool = caseState.seal && caseState.seal.tool ? String(caseState.seal.tool) : "";
      if (doc && (doc.case_id || doc.examiner || doc.created_at)) {
        ident.textContent = "case " + (doc.case_id || "not named") +
          " · examiner " + (doc.examiner ? doc.examiner : "not named") +
          " · created " + (doc.created_at || "not recorded") +
          /* who wrote the case and who checked it are two different claims, and the line used to
             carry only the first, unlabelled: a reader matching a report to a folder read the
             case's own authoring tool where the verifier's version belongs */
          (doc.tool ? " · case written by " + doc.tool : "") +
          (sealTool ? " · sealed by " + sealTool : "") +
          (body.tool ? " · checked by " + body.tool + " in this tab" : "");
        /* a case can be written by one version and sealed by another, and the page showed the
           first and the verifier's but never the seal's. What it must not do is leave two version
           numbers standing next to each other and let the reader guess whether the difference is
           a fault: verify compares no versions at all (no DSV check reads seal.tool), the seal's
           signature does cover that string, so the difference is a record, not an error - and the
           page says exactly that rather than implying a verdict it cannot support. */
        var note = el("case-toolnote");
        if (note) {
          var differ = doc.tool && sealTool && doc.tool !== sealTool;
          note.hidden = !differ;
          note.textContent = differ
            ? "written by " + doc.tool + " and sealed by " + sealTool + ": a difference, not an error. " +
              "The version is a record of what wrote each file, a signature covers the seal's own bytes " +
              "including that string, and verify compares no versions - so this page shows both and " +
              "claims nothing about which is right."
            : "";
        }
      } else {
        ident.textContent = "case not named: this folder carries no case.json, so the report cannot say which case " +
          "it is - the tool reports the same gap rather than inventing an id" +
          (body.tool ? " · checked by " + body.tool + " in this tab" : "");
      }
    }
    /* every check the tool defines, against this case: a reader who is told "eleven checks" has
       no way to see which of them looked at their case and which stayed quiet. The codes and
       titles are the tool's own registry, so a check added there shows up here by name. */
    var fired = {};
    body.findings.forEach(function (f) { fired[f.check] = true; });
    renderRubric(fired, true);
    /* what the export will contain, before downloading it: the count line says how many
       attributes, not what they are, and a reader handing this to a MISP instance should know
       it is one sha256 per artefact plus one text attribute carrying the case id, root, count
       and verdict. Built from the same mispDoc() the download uses, so the two cannot drift. */
    var preview = el("case-misp-preview");
    if (preview) {
      if (caseState.entries && caseState.entries.length && body.verdict) {
        var doc = mispDoc(caseState.entries, caseState.caseId || "", caseState.seal, body.verdict);
        var counts = {};
        doc.Event.Attribute.forEach(function (a) { counts[a.type] = (counts[a.type] || 0) + 1; });
        /* the counts said how many attributes and nothing about the event itself. Its title, its
           threat level, its analysis state and its tag are what an analyst sees first in MISP, and
           they are already in the document the button writes - so they are read from that document
           rather than restated here. The numbers are MISP's own fields, shown as the export writes
           them; the page does not translate a code it would then have to keep in step with MISP. */
        var evLine = el("case-misp-event");
        if (evLine) {
          var E = doc.Event || {};
          var tags = (E.Tag || []).map(function (t) { return t.name; }).join(", ");
          evLine.textContent = "event \"" + (E.info || "") + "\" · threat level " + E.threat_level_id +
            " · analysis " + E.analysis + " · distribution " + E.distribution +
            " · published " + String(E.published) + (tags ? " · tag " + tags : "");
        }
        el("case-misp-attrs").innerHTML = Object.keys(counts).sort().map(function (t) {
          return "<li><code>" + esc(t) + "</code> ×" + counts[t] + "</li>";
        }).join("") + "<li class='total'>" + doc.Event.Attribute.length + " attributes in one event</li>";
        preview.hidden = false;
      } else {
        preview.hidden = true;
      }
    }
    /* the seal covers the manifest's bytes, not only the artefacts, and that hash is the one
       value a reader can check against a printed seal without re-hashing anything. */
    var mline = el("case-manifest-line");
    if (mline) {
      var msha = caseState.manifestSha || "";
      var sealedM = caseState.seal && caseState.seal.manifest_sha256 ? String(caseState.seal.manifest_sha256) : "";
      mline.hidden = !msha;
      if (msha) {
        el("case-manifest").textContent = msha;
        el("case-manifest-note").textContent = !sealedM
          ? "the seal carries no manifest hash to compare with"
          : sealedM === msha
            ? "the manifest the seal covers"
            : "not the manifest the seal covers, which covers " + sealedM.slice(0, 12) + "\u2026";
      }
    }
    /* case.json can describe itself, and the tool writes that field into the case. A reader
       looking at a report should see what the examiner wrote about the case, not have to open
       the folder to find out. */
    /* how bad, not only how many: the tool grades every finding and can fail a build at a
       severity, and a reader triaging a case needs "1 critical, 2 high" before the table. */
    /* what the MISP button will hand you, counted for this case: one sha256 per artefact plus
       one text attribute carrying the case id, root, count and verdict. The tool's export is
       the same shape, so the number is the case's, not a constant. */
    /* case-misp-line, not case-misp: the button above carries that id, and writing the sentence
       into it replaced the button's own label with a paragraph */
    var mispLine = el("case-misp-line");
    if (mispLine) {
      if (typeof body.artefacts === "number") {
        var n = body.artefacts + 1;
        mispLine.textContent = "MISP export: " + n + " attribute" + (n === 1 ? "" : "s") + " for this case - one " +
          "sha256 per artefact plus one text attribute carrying the case id, root, count and verdict";
        mispLine.hidden = false;
      } else { mispLine.textContent = ""; mispLine.hidden = true; }
    }
    renderSeverity();
    var wm = el("case-witness-make");
    if (wm) wm.hidden = !(body.seal_root && caseState.caseId);
    var desc = el("case-desc");
    if (desc) {
      var d2 = caseState.doc && typeof caseState.doc.description === "string" ? caseState.doc.description.trim() : "";
      if (d2) { desc.textContent = d2; desc.hidden = false; }
      else { desc.textContent = ""; desc.hidden = true; }
    }
    var wit = el("carry-witness");
    if (wit) {
      if (body.witness) {
        wit.className = body.witness.status === "verified" ? "good" : "bad";
        var wkey = caseState.witnessKey || "";
        wit.textContent = body.witness.status === "verified"
          ? "verified: signed by " + (body.witness.witness || "an unnamed witness") + " at " +
            (body.witness.seen_at || "a time the record does not name") + ", over this case's root" +
            (wkey.length >= 16 ? ", with the key " + wkey.slice(0, 16) + "\u2026 (the full key is in witness.json)" : "") + "."
          : "the record is in this case and does not verify (DSV-010): the root it names, the case it names or its " +
            "signature does not hold, so it is not the second word it claims to be.";
      } else {
        wit.className = "";
        wit.textContent = "not in this case: nothing here carries a second examiner's signature over the root, so the " +
          "only word on this case is the sealer's.";
      }
    }
    /* which signature, not only whether it verified: "unverified" alone leaves a reader
       unable to tell an HMAC they could check with a passphrase from an Ed25519 seal that
       needs a public key, and the tool names the scheme for exactly that reason. */
    var sealRow = el("carry-seal");
    if (sealRow) {
      var sig = caseState.seal && caseState.seal.signature ? caseState.seal.signature : null;
      if (!sig) {
        sealRow.className = "";
        sealRow.textContent = "unsigned: the seal is an unkeyed hash, so it shows that the case changed, not who " +
          "sealed it. seal --sign-key makes it a signature.";
      } else if (body.seal_signature === "verified") {
        sealRow.className = "good";
        sealRow.textContent = sig.scheme === "ed25519"
          ? "verified: ed25519 over the seal's own body, with the public key you supplied. Anyone holding that " +
            "key can check it and only the seed can make it, so this one survives being handed on."
          : "verified: hmac-sha256 over the seal's own body, with the passphrase you supplied.";
      } else if (sig.scheme && sig.scheme !== "hmac-sha256") {
        var supplied = el("case-key") ? el("case-key").value.trim() : "";
        var gaveKey = /^[0-9a-f]{64}$/i.test(supplied);
        sealRow.className = gaveKey ? "bad" : "";
        sealRow.textContent = gaveKey
          ? sig.scheme + ", and the public key you supplied does not check it (DSV-009): the seal carries key " +
            (sig.public_key ? sig.public_key.slice(0, 16) + "…" : "<none>") + ", so this is not the signature that key made."
          : sig.scheme + ", unverified: paste the public key the seal carries into the key field to check it here - " +
            "this tab verifies ed25519 with WebCrypto - or run dastavej.py verify --public-key " +
            (sig.public_key ? sig.public_key.slice(0, 16) + "…" : "<key>") + " with the tool.";
      } else if (body.seal_signature === "unverified") {
        sealRow.className = "bad";
        sealRow.textContent = "hmac-sha256, and the passphrase you supplied does not reproduce it, so the seal is " +
          "not the seal that passphrase signed (DSV-009).";
      } else {
        sealRow.className = "";
        sealRow.textContent = "hmac-sha256, no passphrase supplied: nothing here can check it, and the tool reports " +
          "the same gap rather than calling an unchecked signature good.";
      }
    }
    var stamp = el("carry-stamp");
    if (stamp) {
      if (body.timestamp) {
        /* red is for a token that is wrong (another root, another file, a field missing). A token
           this build simply cannot check is not the case's fault, and painting it red says the
           case failed something it never took. */
        stamp.className = body.timestamp.status === "invalid" ? "bad" : "good";
        var tsha = caseState.tokenSha || "";
        stamp.textContent = "carried, unverified (" + (body.timestamp.status === "unverified" ? "DSV-011" : body.timestamp.status) +
          "): " + (body.timestamp.tsa ? "the token names " + body.timestamp.tsa + ", " : "") +
          (body.timestamp.stored_at ? "stored " + body.timestamp.stored_at + ", " : "") +
          (tsha.length >= 12 ? "the token you handed over hashes to " + tsha.slice(0, 12) + "\u2026 (the hash timestamp.json names), " : "") +
          "this tab does not check X.509 or CMS, so it reports the token as present rather than pretending to verify it.";
      } else {
        stamp.className = "";
        stamp.textContent = "not in this case: no RFC 3161 token is carried, so nothing here claims a time the case " +
          "did not choose for itself.";
      }
    }
    var root = el("case-root");
    if (root) root.textContent = body.seal_root || "no seal";
    var hash = el("case-hash");
    if (hash) hash.textContent = body.report_sha256;
  }

  async function runCaseCheck() {
    if (!caseState.files.length) { caseSay("bad", "load a case first: drop its folder or its files above"); return; }
    caseReset();
    var parts = classifyCase(caseState.files);
    /* say what was left out rather than dropping it silently: a reader whose folder holds a
       file they meant as evidence should hear that the tool does not read it, and where */
    caseState.notes = caseState.notes.filter(function (n) { return !/^ignored /.test(n); });
    if (parts.outside.length) {
      var named = parts.outside.slice(0, 3).map(function (f) { return baseName(String(f.path || f.name)); });
      caseState.notes = caseState.notes.concat(["ignored " + parts.outside.length + " file" +
        (parts.outside.length === 1 ? "" : "s") + " outside artefacts/ (" + named.join(", ") +
        (parts.outside.length > 3 ? " and " + (parts.outside.length - 3) + " more" : "") +
        "), which the tool does not read either"]);
    }
    if (!parts.manifest && parts.wrongManifest) {
      caseSay("bad", "manifest.json is not a manifest dastavej reads: dastavej writes manifest.jsonl");
      return;
    }
    /* A case whose manifest is gone is not an unreadable case, it is an altered one: the
       tool reads an empty manifest, finds the seal claiming more artefacts than that, and
       reports DSV-005 plus one DSV-003 per file on disk. Refusing here made the page say
       "nothing to verify against" about a folder the CLI calls altered, which is the one
       reading a person who deleted the manifest would want. Same case, same findings. */
    var manifestMissing = !parts.manifest;
    var entries = [];
    if (manifestMissing) {
      /* with no manifest there is nothing to resolve a loose file against, and the tool
         only ever reads artefacts/. A file sitting beside seal.json is not evidence the
         tool would report, so it is not a finding here either. */
      /* and name what that filter drops. A folder holding only a file of the reader's own -
         their notes, a .zip that is not a case - is a drop where nothing was examined, and
         the reader has to hear which file went unread rather than find "Not intact" over a
         folder the page never looked inside. */
      var loose = parts.artefacts.filter(function (a) { return !a.under; });
      parts.artefacts = parts.artefacts.filter(function (a) { return a.under; });
      caseState.notes = caseState.notes.concat([
        "no manifest.jsonl in what you dropped: read as an empty manifest, which is what the tool does"
      ]);
      if (loose.length) {
        var looseNamed = loose.slice(0, 3).map(function (a) { return a.name; });
        caseState.notes = caseState.notes.concat(["ignored " + loose.length + " file" +
          (loose.length === 1 ? "" : "s") + " outside artefacts/ (" + looseNamed.join(", ") +
          (loose.length > 3 ? " and " + (loose.length - 3) + " more" : "") +
          "), which the tool does not read either"]);
      }
    } else {
      try {
        entries = parseManifest(parts.manifest.bytes);
        checkManifest(entries);
      } catch (e) {
        caseSay("bad", esc(String(e.message || e)));
        return;
      }
    }
    var seal = null;
    if (parts.seal) {
      try { seal = JSON.parse(new TextDecoder().decode(parts.seal.bytes)); }
      catch (e) { caseSay("bad", "seal.json is not JSON"); return; }
      if (!seal || typeof seal !== "object" || Array.isArray(seal)) {
        caseSay("bad", "seal.json is not a JSON object");
        return;
      }
    }
    var caseId = null;
    if (parts.caseDoc) {
      var doc;
      try { doc = JSON.parse(new TextDecoder().decode(parts.caseDoc.bytes)); }
      catch (e) { caseSay("bad", "case.json is not JSON"); return; }
      /* the tool refuses a case folder whose case.json it cannot read, so this
         does too: carrying on with no case id would report on a case it has not
         identified */
      if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
        caseSay("bad", "case.json is not a JSON object");
        return;
      }
      caseId = doc.case_id || null;
      caseState.doc = doc;
    }
    var witness = null;
    caseState.witnessKey = "";
    if (parts.witness) {
      try { witness = JSON.parse(new TextDecoder().decode(parts.witness.bytes)); }
      catch (e) { caseSay("bad", "witness.json is not JSON"); return; }
      if (!witness || typeof witness !== "object" || Array.isArray(witness)) {
        caseSay("bad", "witness.json is not a JSON object");
        return;
      }
      /* the record's own public key, kept for the witness row: a name and a time identify
         nobody unless the reader can match the key that signed to the key they were given */
      if (typeof witness.public_key === "string") caseState.witnessKey = witness.public_key;
      /* the whole record, not only its key: `report --format json` writes the witness into
         the bundle a second examiner re-verifies with, so the export needs it intact */
      caseState.witness = witness;
    }
    var stamp = null;
    if (parts.timestamp) {
      try { stamp = JSON.parse(new TextDecoder().decode(parts.timestamp.bytes)); }
      catch (e) { caseSay("bad", "timestamp.json is not JSON"); return; }
      /* the tool refuses a case whose timestamp.json it cannot read, rather than
         reporting on a token it has not looked at */
      if (!stamp || typeof stamp !== "object" || Array.isArray(stamp)) {
        caseSay("bad", "timestamp.json is not a JSON object");
        return;
      }
    }
    var keyField = el("case-key");
    var passphrase = keyField ? keyField.value : "";
    var started = performance.now();
    var body = await cliVerify({
      entries: entries,
      files: parts.artefacts,
      seal: seal,
      manifestBytes: parts.manifest ? parts.manifest.bytes : null,
      keyBytes: passphrase && !/^[0-9a-f]{64}$/i.test(passphrase.trim()) ? new TextEncoder().encode(passphrase) : null,
      /* a 64-hex value is a public key, not a passphrase: that is what the seal prints and
         what verify --public-key takes, so the field accepts either without a second input */
      publicKeyHex: /^[0-9a-f]{64}$/i.test(passphrase.trim()) ? passphrase.trim().toLowerCase() : null,
      witness: witness,
      timestamp: stamp,
      tokenBytes: parts.token ? parts.token.bytes : null,
      caseId: caseId,
      progress: function (i, n, name, size) {
        caseSay("", "re-hashing " + i + " of " + n + ": " + esc(name) + " (" + bytes(size) + ")…");
      }
    });
    caseState.body = body;
    /* the hash of the manifest bytes this tab actually read, so the reader can compare it with
       the hash the seal covers instead of taking the verdict sentence's word for it */
    caseState.manifestSha = parts.manifest ? await sha256Hex(parts.manifest.bytes) : "";
    caseState.entries = entries;
    caseState.seal = seal;
    caseState.caseId = caseId || "";
    renderCaseReport(body, performance.now() - started);
  }

  function caseSay(kind, html) {
    var box = el("case-verdict");
    if (!box) return;
    box.className = "demo-verdict" + (kind ? " " + kind : "");
    box.innerHTML = html;
  }

  /* A case that cannot be read must not leave the last one's report standing. The verdict box
     gets the reason, and every field below it goes back to "not checked": a report hash, a root
     and a chain that belong to a different case are a plausible answer to the wrong question,
     and the reader has no way to tell from the page that they are stale. */
  function caseReset() {
    caseState.body = null; caseState.entries = null; caseState.seal = null;
    caseState.caseId = ""; caseState.doc = null; caseState.manifestSha = "";
    caseState.witnessKey = ""; caseState.tokenSha = ""; caseState.witness = null; caseState.chainAll = false;
    function set(id, text) { var e = el(id); if (e) e.textContent = text; }
    set("case-ident", "case not named yet: a checked case prints its id, its examiner, the date " +
      "case.json says it was created and the tool that wrote it, then the tool that sealed it and the one " +
      "that checked it - the fields a reader needs to match this report to a folder");
    var desc = el("case-desc"); if (desc) { desc.textContent = ""; desc.hidden = true; }
    var toolNote = el("case-toolnote"); if (toolNote) { toolNote.textContent = ""; toolNote.hidden = true; }
    var sev = el("case-sev"); if (sev) { sev.textContent = ""; sev.hidden = true; }
    var failLabel = el("case-failon-label"); if (failLabel) failLabel.hidden = true;
    var wm = el("case-witness-make"); if (wm) wm.hidden = true;
    var ws = el("case-witness-said"); if (ws) { ws.textContent = ""; ws.hidden = true; }
    caseState.witnessPair = null;
    var failSel = el("case-fail-on"); if (failSel) failSel.value = "none";
    var misp = el("case-misp-line"); if (misp) { misp.textContent = ""; misp.hidden = true; }
    var preview = el("case-misp-preview"); if (preview) preview.hidden = true;
    var attrs = el("case-misp-attrs"); if (attrs) attrs.innerHTML = "";
    var evl = el("case-misp-event"); if (evl) evl.textContent = "";
    ["carry-witness", "carry-seal", "carry-stamp"].forEach(function (id) {
      var e = el(id);
      if (e) { e.className = ""; e.textContent = "not checked: this case could not be read, so this row says nothing about it."; }
    });
    var findings = el("case-findings"); if (findings) findings.innerHTML = "";
    var chain = el("case-chain"); if (chain) chain.innerHTML = "";
    set("case-root", "not checked");
    set("case-manifest", "not checked");
    var mline = el("case-manifest-line"); if (mline) mline.hidden = true;
    var mnote = el("case-manifest-note"); if (mnote) mnote.textContent = "";
    set("case-hash", "not checked");
    var checks = el("case-checks");
    if (checks) Array.prototype.forEach.call(checks.children, function (li) { li.classList.remove("bad"); });
    set("case-checks-said", "nothing checked yet: press Check it and the checks that fire are marked here.");
  }

  /* A case downloaded from this page arrives as a zip, and dropping that zip into the box
     below used to say "no manifest.jsonl": the page's own download was the one input the
     page could not read. This reads it here - the central directory, then each entry,
     stored or deflated - and refuses anything else by name rather than handing half-decoded
     bytes to the verifier. Nothing is uploaded and no library is loaded: the browser's own
     DecompressionStream does the inflate. */
  function unzip(bytes) {
    var view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    function u16(at) { return view.getUint16(at, true); }
    function u32(at) { return view.getUint32(at, true); }
    var eocd = -1;
    for (var i = bytes.length - 22; i >= 0 && i >= bytes.length - 65558; i--) {
      if (u32(i) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error("it has no end-of-directory record, so it is truncated or not a zip");
    var count = u16(eocd + 10), cdSize = u32(eocd + 12), cdOffset = u32(eocd + 16);
    if (count === 0xffff || cdOffset === 0xffffffff || cdSize === 0xffffffff) {
      throw new Error("it needs zip64, which this tab does not read; unzip it and drop the folder instead");
    }
    if (cdOffset + cdSize > bytes.length) throw new Error("its directory points past the end of the file, so it is truncated");
    var jobs = [], at = cdOffset;
    for (var n = 0; n < count; n++) {
      if (at + 46 > bytes.length || u32(at) !== 0x02014b50) {
        throw new Error("directory entry " + (n + 1) + " is not where the zip says it is");
      }
      var flags = u16(at + 8), method = u16(at + 10), compSize = u32(at + 20);
      var nameLen = u16(at + 28), extraLen = u16(at + 30), commentLen = u16(at + 32), localAt = u32(at + 42);
      var name = new TextDecoder().decode(bytes.subarray(at + 46, at + 46 + nameLen));
      at += 46 + nameLen + extraLen + commentLen;
      if (name.charAt(name.length - 1) === "/") continue;                 /* a directory entry */
      if (flags & 1) throw new Error(name + " is encrypted inside the zip, which this tab does not read");
      if (localAt + 30 > bytes.length || u32(localAt) !== 0x04034b50) {
        throw new Error(name + " has no local header where the zip says it does");
      }
      var start = localAt + 30 + u16(localAt + 26) + u16(localAt + 28);
      if (start + compSize > bytes.length) throw new Error(name + " runs past the end of the file");
      var raw = bytes.subarray(start, start + compSize);
      if (method === 0) jobs.push({ name: name, bytes: raw });
      else if (method === 8) jobs.push({ name: name, deflated: raw });
      else throw new Error(name + " uses compression method " + method + ", which this tab does not read; unzip it and drop the folder instead");
    }
    if (typeof DecompressionStream !== "function") {
      throw new Error("this browser cannot decompress a zip; unzip it and drop the folder instead");
    }
    var out = [];
    return jobs.reduce(function (chain, job) {
      return chain.then(function () {
        if (!job.deflated) { out.push({ name: job.name, bytes: job.bytes }); return null; }
        var stream = new Blob([job.deflated]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
        return new Response(stream).arrayBuffer().then(function (buf) {
          out.push({ name: job.name, bytes: new Uint8Array(buf) });
        });
      });
    }, Promise.resolve()).then(function () { return out; });
  }

  /* a zip made by "Compress" on a Mac carries the folder it was made in, one made by
     `zip -r web-case` does not: strip a shared top folder so both reach the same case */
  function stripZipFolder(entries) {
    if (!entries.length) return entries;
    var parts = entries.map(function (e) { return e.name.split("/"); });
    if (parts.some(function (p) { return p.length < 2 || !p[0]; })) return entries;
    var first = parts[0][0];
    if (!parts.every(function (p) { return p[0] === first; })) return entries;
    return entries.map(function (e, i) { return { name: parts[i].slice(1).join("/"), bytes: e.bytes }; });
  }

  /* a case folder or a zip of one, read into the same shape: name, path, bytes */
  async function expandZips(files) {
    var out = [], notes = [];
    for (var i = 0; i < files.length; i++) {
      var f = files[i];
      var looksZip = /\.zip$/i.test(f.name) && f.bytes.length > 4 && f.bytes[0] === 0x50 && f.bytes[1] === 0x4b;
      if (!looksZip) { out.push(f); continue; }
      var entries;
      try { entries = stripZipFolder(await unzip(f.bytes)); }
      catch (e) { throw new Error(f.name + ": " + (e.message || String(e))); }
      if (!entries.length) throw new Error(f.name + " holds no files");
      /* two cases in one zip used to be read as one: the tab took the first manifest it found
         and the other case's artefacts came in as unrecorded files, so a reader who zipped two
         intact cases was told their evidence was altered. Naming both is the honest answer. */
      var roots = [];
      entries.forEach(function (e) {
        var parts = e.name.split("/");
        if (parts[parts.length - 1] === "manifest.jsonl") {
          var root = parts.slice(0, -1).join("/");
          /* a manifest.jsonl sitting in artefacts/ is an artefact that happens to carry that
             name, not a second case: the tool reports it as an unrecorded file (DSV-003) and
             refuses nothing. Counting it as a case made the page refuse a zip the CLI reads. */
          if (/(^|\/)artefacts$/.test(root)) return;
          if (roots.indexOf(root) < 0) roots.push(root);
        }
      });
      if (roots.length > 1) {
        throw new Error(f.name + " holds " + roots.length + " cases (" + roots.map(function (r) {
          return r ? r + "/manifest.jsonl" : "manifest.jsonl";
        }).join(", ") + "); open one at a time");
      }
      entries.forEach(function (e) { out.push({ name: baseName(e.name), path: e.name, bytes: e.bytes }); });
      notes.push(f.name + " unpacked into " + entries.length + " files");
    }
    return { files: out, notes: notes };
  }

  /* the page ships two cases; these buttons load one straight into the box below, so the
     thirty-second test is a click rather than a download, an unzip and a drag. The file is
     fetched from this page's own folder, same origin, and opened by the zip reader above:
     nothing of the reader's is sent anywhere. */
  /* the download the page offers, as the page links it: the link carries the zip's version, so a
     rebuilt case is a new URL and no cache serves yesterday's bytes to the tab */
  function sampleUrl(linkId, fallback) {
    var a = el(linkId);
    var href = a && a.getAttribute("href");
    return href || fallback;
  }

  async function loadSample(url, name) {
    var had = caseState.files.length;
    caseState.files = [];
    caseState.notes = [];
    setCaseCount([]);
    caseSay("", "fetching " + esc(name) + " from this page…");
    try {
      var res = await fetch(url, { cache: "no-store" });
      if (!res.ok) throw new Error(name + ": this page could not fetch it (" + res.status + " " + res.statusText + ")");
      var bytes = new Uint8Array(await res.arrayBuffer());
      var expanded = await expandZips([{ name: name, path: name, bytes: bytes }]);
      if (had) expanded.notes.push("replaced the " + had + " file" + (had === 1 ? "" : "s") + " that were loaded");
      caseState.notes = expanded.notes;
      caseState.files = expanded.files;
      caseState.body = null;
      setCaseCount(expanded.notes);
      await runCaseCheck();
    } catch (e) {
      caseSay("bad", esc(String(e.message || e)));
    }
  }

  /* One click with nothing of the reader's own: check the case this repository ships, in the
     section below. A visitor who owns no case still gets a real report about a real one. */
  function useNow() {
    var target = el("check");
    loadSample(sampleUrl("case-link-web", "docs/downloads/web-case.zip"), "web-case.zip").then(function () {
      if (target && target.scrollIntoView) target.scrollIntoView({ behavior: "smooth", block: "start" });
    });
  }

  /* The same case with one byte changed by this page, and the page says so in the count line.
     A report that caught something is a better advert than a clean pass, because it shows the
     tool can fail; it also shows what a failure looks like on a case the reader did not build. */
  async function useNowTampered() {
    await loadSample(sampleUrl("case-link-web", "docs/downloads/web-case.zip"), "web-case.zip");
    var target = null, targetRel = "";
    for (var i = 0; i < caseState.files.length; i++) {
      var f = caseState.files[i];
      var rel = artefactPath(f.path || f.name);
      if (!rel || !f.bytes.length) continue;
      if (!target || rel < targetRel) { target = f; targetRel = rel; }
    }
    if (!target) return;
    var before = target.bytes[0];
    target.bytes[0] = before ^ 0xff;
    caseState.notes = caseState.notes.concat(["this page changed byte 1 of " + targetRel + " (0x" +
      before.toString(16).padStart(2, "0") + " to " + "0x" + target.bytes[0].toString(16).padStart(2, "0") +
      ") after loading it"]);
    await runCaseCheck();
    var check = el("check");
    if (check && check.scrollIntoView) check.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  /* ---- a loaded case the reader can work on ----
     The section is a place to work, not a screenshot: a case stays loaded, the reader changes a
     byte of it, checks it again, puts it back, and keeps the report in front of them throughout.
     The page says when it was the one that changed the byte. */
  var caseFlip = null;

  function caseArtefact(rel) {
    for (var i = 0; i < caseState.files.length; i++) {
      if (artefactPath(caseState.files[i].path || caseState.files[i].name) === rel) return caseState.files[i];
    }
    return null;
  }

  function caseNote(text, drop) {
    caseState.notes = caseState.notes.filter(function (n) {
      return !/^this page changed byte 1 of /.test(n) && !(drop && n === drop);
    });
    if (text) caseState.notes = caseState.notes.concat([text]);
  }

  async function caseTamper() {
    if (!caseState.files.length) { caseSay("bad", "load a case first, then change a byte of it"); return; }
    if (caseFlip) { caseSay("", "one byte is already changed. Check it, or put it back."); return; }
    var target = null, rel = "";
    for (var i = 0; i < caseState.files.length; i++) {
      var f = caseState.files[i];
      var r = artefactPath(f.path || f.name);
      if (!r || !f.bytes.length) continue;
      if (!target || r < rel) { target = f; rel = r; }
    }
    if (!target) { caseSay("bad", "this case has no artefact with bytes to change"); return; }
    var before = target.bytes[0];
    target.bytes[0] = before ^ 0xff;
    caseFlip = { rel: rel, before: before };
    caseNote("this page changed byte 1 of " + rel + " (0x" + before.toString(16).padStart(2, "0") +
      " to 0x" + target.bytes[0].toString(16).padStart(2, "0") + ") after loading it");
    await runCaseCheck();
  }

  async function caseRestore() {
    if (!caseFlip) { caseSay("", "nothing is changed in this case"); return; }
    var target = caseArtefact(caseFlip.rel);
    if (!target) { caseFlip = null; caseSay("bad", "the case was replaced, so there is nothing to put back"); return; }
    target.bytes[0] = caseFlip.before;
    caseFlip = null;
    caseNote(null);
    await runCaseCheck();
  }

  /* copy the two values a reader takes away from a report. If the browser will not give the
     clipboard, say so and point at the value rather than pretending it copied. */
  function copyCaseValue(which) {
    var node = el(which === "root" ? "case-root" : "case-hash");
    var said = el("case-copy-said");
    var value = node ? String(node.textContent || "") : "";
    if (!value || value === "not checked") {
      if (said) said.textContent = "nothing to copy yet: check a case first";
      return;
    }
    var label = which === "root" ? "seal root" : "report sha256";
    function done(ok) {
      if (!said) return;
      said.textContent = ok ? "copied the " + label + " (" + value.slice(0, 16) + "…)"
        : "this browser did not allow the clipboard; the " + label + " is above, select it by hand";
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(value).then(function () { done(true); }, function () { done(false); });
      return;
    }
    done(false);
  }

  function setCaseCount(notes) {
    var count = el("case-count");
    if (!count) return;
    var text = caseState.files.length + " file" + (caseState.files.length === 1 ? "" : "s") + " loaded";
    if (notes && notes.length) text += " (" + notes.join(", ") + ")";
    count.textContent = text;
  }

  async function addCaseFiles(list) {
    var incoming = Array.prototype.slice.call(list || []);
    var read = await Promise.all(incoming.map(function (file) {
      return file.arrayBuffer().then(function (buf) {
        return { name: baseName(file.webkitRelativePath || file.name), path: file.webkitRelativePath || file.name, bytes: new Uint8Array(buf) };
      });
    }));
    var expanded;
    try { expanded = await expandZips(read); }
    catch (e) { caseSay("bad", esc(String(e.message || e))); return; }
    /* one case at a time: dropping a second case replaced the first, because appending it
       doubled every artefact and the reader was told their intact case was altered. The sample
       buttons already replaced; the drop path did not. */
    var had = caseState.files.length;
    caseState.notes = expanded.notes.concat(had
      ? ["replaced the " + had + " file" + (had === 1 ? "" : "s") + " that were loaded before"]
      : []);
    caseState.files = expanded.files;
    caseState.body = null;
    setCaseCount(expanded.notes);
    await runCaseCheck();
  }

  /* A signing key made in the tab. WebCrypto will not export an Ed25519 seed as raw bytes, but
     its PKCS#8 form is a 16-byte header and the 32-byte seed, which is the file `keygen` writes
     and what `seal --sign-key` reads - so the seed the reader downloads is the seed the tool
     uses, checked end to end by the harness (seal here, verify --public-key on the CLI). */
  async function makeSigningKey() {
    var said = el("demo-key-said");
    try {
      var pair = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
      var raw = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
      var pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey));
      var seed = pkcs8.slice(pkcs8.length - 32);
      state.signingKey = {
        privateKey: pair.privateKey,
        publicHex: Array.from(raw).map(function (b) { return b.toString(16).padStart(2, "0"); }).join("")
      };
      var blob = new Blob([seed], { type: "application/octet-stream" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = "dastavej-key.seed";
      document.body.appendChild(a);
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 0);
      if (said) {
        said.className = "sub mono good";
        said.textContent = "signing key made: public key " + state.signingKey.publicHex +
          " - the seed downloaded as dastavej-key.seed and never left this tab. Seal now and the case " +
          "carries an Ed25519 signature anyone can check with that public key.";
      }
    } catch (e) {
      state.signingKey = null;
      if (said) {
        said.className = "sub mono bad";
        said.textContent = "this browser will not make an Ed25519 key (" + String(e.message || e) +
          "): a passphrase seal still works, and keygen on the command line makes the same key.";
      }
    }
    render();
  }

  function downloadReport() {
    if (!caseState.body) { caseSay("bad", "nothing to download yet: check a case first"); return; }
    function sorted(value) {
      if (Array.isArray(value)) return value.map(sorted);
      if (value && typeof value === "object") {
        var out = {};
        Object.keys(value).sort().forEach(function (k) { out[k] = sorted(value[k]); });
        return out;
      }
      return value;
    }
    var blob = new Blob([pyJson(sorted(caseState.body), 2) + "\n"], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "report-" + caseState.body.report_sha256.slice(0, 8) + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 10000);
  }

  function clearCase() {
    caseState = { files: [], body: null, entries: null, seal: null, caseId: "", notes: [] };
    caseFlip = null;
    var count = el("case-count");
    if (count) count.textContent = "nothing loaded";
    var table = el("case-findings");
    if (table) table.innerHTML = "";
    var chain = el("case-chain");
    if (chain) chain.innerHTML = "";
    var mline = el("case-manifest-line");
    if (mline) mline.hidden = true;
    renderRubric({}, false);
    var root = el("case-root");
    if (root) root.textContent = "not checked";
    var hash = el("case-hash");
    if (hash) hash.textContent = "not checked";
    caseSay("", "drop a case's files above");
  }

  /* ---- the case leaves as a MISP event -------------------------------------
   * The CLI's `report --format misp` writes one sha256 attribute per artefact
   * plus one text attribute carrying the case id, root, count and verdict. This
   * writes the same document in the same key order, so the file is byte for byte
   * the one the tool writes for the same case - which is checked, not assumed:
   * node scripts/check_tab_report.mjs diffs the two.
   */
  /* a case-derived value as text in the export, the way dastavej.scalar renders it:
     a doctored case.json can carry a list where a case id belongs, and the two
     exports have to write the same characters for it */
  function scalar(value) {
    if (typeof value === "string") return value;
    if (typeof value === "number") return String(value);
    if (typeof value === "boolean") return value ? "true" : "false";
    return "<" + typeName(value) + ">";
  }

  function mispDoc(entries, caseId, seal, verdict) {
    var attributes = entries.map(function (e) {
      return {
        type: "sha256",
        category: "Payload delivery",
        to_ids: false,
        distribution: "0",
        comment: scalar(caseId) + " artefact " + e.seq + " " + baseName(e.source || e.artefact || ""),
        value: e.sha256
      };
    });
    attributes.push({
      type: "text",
      category: "External analysis",
      to_ids: false,
      distribution: "0",
      comment: "dastavej seal root",
      value: scalar(caseId) + " seal " + scalar((seal || {}).root === undefined ? "" : seal.root) +
        " count " + (seal && "count" in seal ? scalar(seal.count) : "0") + " verdict " + verdict
    });
    return {
      Event: {
        info: "dastavej case " + scalar(caseId) + ": " + entries.length + " artefacts, verdict " + verdict,
        distribution: "0",
        threat_level_id: "2",
        analysis: "2",
        published: false,
        Attribute: attributes,
        Tag: [{ name: "dastavej:evidence" }],
        Object: []
      }
    };
  }

  function saveJson(name, doc) {
    var blob = new Blob([pyJson(doc, 2) + "\n"], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = name;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 10000);
  }

  function downloadMispForTab() {
    if (!state.seal || !state.body) { say("bad", "seal the case and verify it before exporting"); return; }
    var caseId = "browser-" + state.seal.root.slice(0, 12);
    saveJson("misp-event-" + state.seal.root.slice(0, 8) + ".json", mispDoc(state.entries, caseId, state.seal, state.body.verdict));
    say("good", "MISP event downloaded: " + (state.entries.length + 1) + " attributes, case id <code>" + esc(caseId) + "</code>.");
  }

  function downloadMispForCase() {
    if (!caseState.body) { caseSay("bad", "check a case first"); return; }
    var caseId = caseState.caseId || "";
    saveJson("misp-event" + (caseId ? "-" + caseId : "") + ".json", mispDoc(caseState.entries, caseId, caseState.seal, caseState.body.verdict));
    caseSay("good", "MISP event downloaded: " + (caseState.entries.length + 1) + " attributes.");
  }

  /* Python's json.dumps(sort_keys=True) orders keys at every level; JSON.stringify keeps the
     order the object was built in, so the bundle is rebuilt with sorted keys before it is
     written. Without this the page's file and the tool's file hold the same values in a
     different order, which is a diff on every line and a re-verification that looks wrong. */
  function sortedKeys(value) {
    if (Array.isArray(value)) return value.map(sortedKeys);
    if (value && typeof value === "object") {
      var out = {};
      Object.keys(value).sort().forEach(function (k) { out[k] = sortedKeys(value[k]); });
      return out;
    }
    return value;
  }

  /* the file `dastavej.py report --format json` writes: the case, its seal, its witness record,
     the verify body and every manifest entry. This is what a second examiner needs to re-verify
     a case without the folder, and the page computed all of it already - it just had no way to
     hand it over. Same pyJson the MISP export uses, so the bytes are the tool's bytes. */
  function caseBundleDoc() {
    return {
      case: caseState.doc || {},
      seal: caseState.seal || {},
      witness: caseState.witness || null,
      verify: caseState.body,
      manifest: caseState.entries || []
    };
  }

  function downloadBundleForCase() {
    if (!caseState.body) { caseSay("bad", "check a case first"); return; }
    var caseId = caseState.caseId || "";
    var doc = caseBundleDoc();
    var blob = new Blob([pyJson(sortedKeys(doc), 2) + "\n"], { type: "application/json" });
    var a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "case" + (caseId ? "-" + caseId : "") + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 10000);
    caseSay("good", "case JSON downloaded: " + (doc.manifest.length) + " manifest entries, the seal, " +
      (doc.witness ? "the witness record, " : "") + "the verify body - what `dastavej.py report --format json` writes.");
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

  /* the case the reader just sealed, as the files dastavej writes */
  function caseFiles() {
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
      { name: "case.json", data: enc.encode(pyJson(caseDoc, 2) + "\n") },
      { name: "manifest.jsonl", data: enc.encode(state.manifest) },
      { name: "seal.json", data: enc.encode(pyJson(state.seal, 2) + "\n") }
    ];
    for (var i = 0; i < entries.length; i++) {
      files.push({ name: "artefacts/" + entries[i].artefact, data: state.files[i].bytes });
    }
    return files;
  }

  async function downloadCase() {
    if (!state.seal) { say("bad", "seal the case first"); return; }
    var entries = state.entries;
    var blob = zip(caseFiles());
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

  /* the loop the tool exists for, in one click: seal here, then check the same bytes in the
     section below. The zip is built in memory rather than downloaded and dropped again, and the
     passphrase goes with it so the signature check runs too. */
  async function checkCase() {
    if (!state.seal) { say("bad", "seal the case first, then check it"); return; }
    var blob = zip(caseFiles());
    var bytes = new Uint8Array(await blob.arrayBuffer());
    var expanded;
    try {
      expanded = await expandZips([{ name: "the-case-you-sealed.zip", path: "the-case-you-sealed.zip", bytes: bytes }]);
    } catch (e) {
      say("bad", esc(String(e.message || e)));
      return;
    }
    caseState.files = expanded.files;
    caseState.notes = ["the case you just sealed"];
    caseState.body = null;
    var demoKey = el("demo-key"), caseKey = el("case-key");
    if (caseKey) caseKey.value = demoKey && state.seal.signature ? demoKey.value : "";
    setCaseCount(caseState.notes);
    var target = el("check");
    if (target && target.scrollIntoView) target.scrollIntoView({ behavior: "smooth", block: "start" });
    await runCaseCheck();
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
            return "<tr><td class='id'>" + esc(e.seq) + "</td><td>" + esc(e.artefact) + "</td><td class='num'>" + esc(e.size) +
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
    on("demo-check", "click", checkCase);
    on("demo-reset", "click", reset);
    on("demo-sample", "click", sample);
    on("use-now-check", "click", useNow);
    on("hero-use-now-check", "click", useNow);
    on("hero-use-now-tamper", "click", useNowTampered);
    on("use-now-tamper", "click", useNowTampered);
    on("case-tamper", "click", caseTamper);
    on("case-restore", "click", caseRestore);
    on("case-copy-root", "click", function () { copyCaseValue("root"); });
    on("case-copy-hash", "click", function () { copyCaseValue("hash"); });

    var caseInput = el("case-file-input");
    var caseZone = el("case-drop");
    if (caseInput) caseInput.addEventListener("change", function () {
      addCaseFiles(caseInput.files);
      caseInput.value = "";
    });
    if (caseZone) {
      ["dragenter", "dragover"].forEach(function (ev) {
        caseZone.addEventListener(ev, function (e) { e.preventDefault(); caseZone.classList.add("over"); });
      });
      ["dragleave", "drop"].forEach(function (ev) {
        caseZone.addEventListener(ev, function (e) { e.preventDefault(); caseZone.classList.remove("over"); });
      });
      caseZone.addEventListener("drop", function (e) {
        e.preventDefault();
        collectFiles(e.dataTransfer).then(function (files) {
          if (!files.length) { caseSay("bad", "that drop held no files"); return null; }
          return expandZips(files).then(function (expanded) {
            /* a second drop replaces the case that was loaded: appending it doubled every
               artefact, so an intact case came back with two findings and an "altered" verdict */
            var had = caseState.files.length;
            caseState.notes = expanded.notes.concat(had
              ? ["replaced the case that was loaded before"]
              : []);
            caseState.files = expanded.files;
            caseState.body = null;
            setCaseCount(caseState.notes);
            return runCaseCheck();
          });
        }).catch(function (e) { caseSay("bad", esc(String(e.message || e))); });
      });
      caseZone.addEventListener("click", function () { if (caseInput) caseInput.click(); });
      caseZone.addEventListener("keydown", function (e) {
        if (e.key === "Enter" || e.key === " ") { e.preventDefault(); if (caseInput) caseInput.click(); }
      });
    }
    on("case-run", "click", runCaseCheck);
    on("case-sample-web", "click", function () {
      loadSample(sampleUrl("case-link-web", "docs/downloads/web-case.zip"), "web-case.zip");
    });
    on("case-sample-phish", "click", function () {
      loadSample(sampleUrl("case-link-phish", "docs/downloads/phish-case.zip"), "phish-case.zip");
    });
    on("case-report", "click", downloadReport);
    on("case-clear", "click", clearCase);
    on("demo-keygen", "click", makeSigningKey);
    renderRubric({}, false);
    on("case-misp", "click", downloadMispForCase);
    on("case-json", "click", downloadBundleForCase);
    on("case-fail-on", "change", renderSeverity);
    on("case-witness-sign", "click", signAsWitness);
    on("demo-misp", "click", downloadMispForTab);
    document.addEventListener("click", function (e) {
      var more = e.target.closest && e.target.closest("#case-chain-more");
      if (more) { caseState.chainAll = !caseState.chainAll; renderChain(); return; }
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
    /* the sentence says how many things the page does with a case; read it from the tagged
       buttons rather than typing it, so a button added tomorrow cannot leave the sentence behind */
    var ops = document.querySelectorAll("[data-case-op]").length;
    var wordEl = el("case-op-count");
    if (wordEl && ops) {
      var WORDS = ["zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten"];
      wordEl.textContent = WORDS[ops] || String(ops);
    }
    render();
    say("", "Add your own files, or paste text, then seal. Nothing here is precomputed: your browser reads the bytes and does the hashing.");

    /* a link can carry a case: ?case=web or ?case=phish opens that one in the check section,
       so a reader can be sent straight to a worked example instead of instructions */
    var wanted = "", run = false;
    try {
      var params = new URLSearchParams(window.location.search);
      wanted = params.get("case") || "";
      /* ?run=1 lands on a page that is already computing and printing a verdict: a stranger
         who pressed "Use now" somewhere else should not have to find the second button. The
         scroll stays for someone who wants to read first - this only adds the run. */
      run = /^(1|true|yes)$/i.test(params.get("run") || "");
    } catch (e) { wanted = ""; }
    var loading = null;
    if (wanted === "phish") loading = loadSample(sampleUrl("case-link-phish", "docs/downloads/phish-case.zip"), "phish-case.zip");
    else if (wanted === "web" || run) loading = loadSample(sampleUrl("case-link-web", "docs/downloads/web-case.zip"), "web-case.zip");
    if (run && loading) {
      loading.then(function () {
        var target = el("check");
        if (target && target.scrollIntoView) target.scrollIntoView({ block: "start" });
      });
    }
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", start);
  } else {
    start();
  }
})();
