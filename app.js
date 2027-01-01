/* dastavej site: renders the checks, the measurement, the tamper table and a
 * sample verify report. Every number comes from a file in results/. */
(function () {
  "use strict";

  function esc(s) {
    return String(s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  var MONTHS = ["January", "February", "March", "April", "May", "June", "July",
    "August", "September", "October", "November", "December"];

  // A reader should not have to parse 2026-12-28T20:39:35Z. The value is the measurement's own
  // timestamp, printed in UTC with the zone named, so it stays the same number for every reader -
  // and never silently becomes a different day in somebody else's timezone.
  function utcStamp(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) return esc(iso);
    var hh = String(d.getUTCHours()).padStart(2, "0");
    var mm = String(d.getUTCMinutes()).padStart(2, "0");
    return d.getUTCDate() + " " + MONTHS[d.getUTCMonth()] + " " + d.getUTCFullYear() +
      ", " + hh + ":" + mm + " UTC";
  }

  function stat(n, label) {
    return '<div class="stat"><div class="n">' + n + '</div><div class="l">' + esc(label) + "</div></div>";
  }

  function renderStats(m) {
    document.getElementById("stats").innerHTML = [
      stat(m.intake.artefacts, "real artefacts intaked and sealed (" + m.intake.bytes.toLocaleString("en-US") + " bytes)"),
      stat(m.clean.findings, "findings on the untouched case, same report hash on a second run"),
      stat(m.tampering.detected + "/" + m.tampering.scenarios, "tamper scenarios detected, each in its own copy"),
      stat(Math.round(m.clean.seconds * 1000) + " ms", "to verify the sealed case"),
    ].join("");

    var chip = document.getElementById("mech-verify-ms");
    if (chip) chip.textContent = Math.round(m.clean.seconds * 1000) + " ms";

    document.getElementById("method").innerHTML =
      "Run " + utcStamp(m.generated) + ". " + m.checks + " checks. The case holds " + m.intake.artefacts +
      " real files (" + m.intake.files.map(esc).join(", ") + "), " + m.intake.bytes.toLocaleString("en-US") +
      " bytes. Verification re-hashes every artefact, re-walks the manifest chain and compares both to the seal. " +
      "The export carries " + m.interop.misp_attributes + " MISP attributes and parses back. " +
      "Report hash: <code>" + esc(m.clean.report_sha256.slice(0, 32)) + "…</code>";
  }

  function renderTamper(results) {
    var rows = results.map(function (t) {
      return "<tr><td class='id' data-label='Scenario'>" + esc(t.scenario) + "</td><td data-label='What was done'>" +
        esc(t.what) + "</td><td class='num' data-label='Expected'>" + esc(t.expected) + "</td><td class='num' data-label='Found'>" +
        esc(t.found.join(", ")) + "</td><td class='num' data-label='Result'>" +
        (t.detected ? "caught" : "missed") + "</td></tr>";
    }).join("");
    document.getElementById("tamper-table").innerHTML =
      "<tr><th>Scenario</th><th>What was done</th><th class='num'>Expected</th><th class='num'>Found</th><th class='num'>Result</th></tr>" + rows;
  }

  function renderChecks(checks) {
    var rows = checks.map(function (c) {
      return "<tr><td class='id'>" + esc(c.id) + "</td><td>" + esc(c.title) + "</td><td class='num sev-" +
        esc(String(c.severity).toLowerCase()) + "'>" +
        esc(c.severity) + "</td></tr>";
    }).join("");
    document.getElementById("checks-table").innerHTML =
      "<tr><th>Check</th><th>What it catches</th><th class='num'>Severity</th></tr>" + rows;
  }

  function renderSample(report) {
    var host = document.getElementById("sample");
    if (!report) {
      host.innerHTML = '<p class="sub">Sample report unavailable.</p>';
      return;
    }
    host.innerHTML = report.findings.map(function (f) {
      return '<div class="finding ' + esc(f.severity) + '" style="margin:10px 0">' +
        '<div class="head"><span class="id">' + esc(f.check) + '</span><span class="title">' + esc(f.title) + "</span>" +
        '<span class="sev">' + esc(f.severity) + "</span></div>" +
        '<div class="detail">' + esc(f.artefact || "-") + ": " + esc(f.detail) + "</div>" +
        "</div>";
    }).join("") + '<p class="sub">verdict: <strong>' + esc(report.verdict) + "</strong> · " +
      report.counts.findings + (report.counts.findings === 1 ? " finding · report sha256 <code>"
        : " findings · report sha256 <code>") +
      esc(report.report_sha256.slice(0, 32)) + "…</code></p>";
  }

  // the three small files are carried in the page itself (scripts/render_inline_data.py): three
  // round trips before the panel could render, for 4,385 bytes. The fetch stays as the fallback so
  // the page still works if a block is missing.
  function inline(id) {
    var node = document.getElementById(id);
    if (!node) return null;
    try {
      return JSON.parse(node.textContent);
    } catch (e) {
      return null;
    }
  }

  function load(id, url) {
    var carried = inline(id);
    if (carried) return Promise.resolve(carried);
    return fetch(url).then(function (r) {
      if (!r.ok) throw new Error(url);
      return r.json();
    });
  }

  Promise.all([
    load("inline-measurement", "results/measurement.json").catch(function () { return null; }),
    load("inline-checks-index", "results/checks-index.json").catch(function () { return null; }),
    load("inline-sample-verify", "results/sample-verify.json").catch(function () { return null; }),
  ]).then(function (data) {
    if (data[0]) {
      renderStats(data[0]);
      renderTamper(data[0].tampering.results);
    }
    if (data[1]) renderChecks(data[1]);
    renderSample(data[2]);
  });

  // The build record: one unauthenticated request says which commit the served files match, when
  // the record was written and how many files it covers. The reader asks "which build is this" and
  // gets an answer from the page itself. A record that is missing, or that names no commit, prints
  // nothing rather than a line with a hole in it: a stamp that says "undefined" is worse than no
  // stamp, because it looks like a stamp.
  fetch("build.json", { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("build.json");
    return r.json();
  }).then(function (b) {
    var host = document.getElementById("build-line");
    if (!host || !b) return;
    var sha = String(b.commit || "");
    var files = b.files && typeof b.files === "object" ? Object.keys(b.files).length : 0;
    if (!/^[0-9a-f]{40}$/.test(sha) || !files) return;
    // A count says how many files the record covers, not whether the app.js in this tab is the
    // one the record describes. That hash does, and it comes from the record the page already
    // fetches - never computed here, so there is one writer of it. A record without the entry
    // prints commit, time and count, rather than a line with a hole in it.
    var tool = (b.files && b.files["app.js"]) ? String(b.files["app.js"]) : "";
    host.textContent = "build " + sha.slice(0, 7) + ", generated " + String(b.generated || "") +
      ", " + files + " files hashed" + (tool ? " \u00b7 app.js " + tool.slice(0, 7) : "");
  }).catch(function () {
    /* no record, no line */
  });
})();
