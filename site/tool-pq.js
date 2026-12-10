// CyberView Post-quantum check app (tool-pq.html, owner 2026-12-05). The rules are in pq-lib.js (window.CVPQ).
// - Your connection: /cdn-cgi/trace on cyberview.tools (Cloudflare's own page, same origin); only kex= and tls= are read.
// - Check a domain: /api/pq/check?host=&port=[&fresh=1] (workers/pq) for each name and port, three at a time, a failed test
//   tried once more; names from public certificate logs (/api/pq/names); the grade; other security checks (/api/pq/posture).
// - CyberView's own handshake test: /api/pq/probe (workers/pq/src/probe.mjs) on the main name for the note under the grade,
//   as a second opinion for names Radar's test gave no answer for (at most PROBE_FALLBACKS), and on port 22 for SSH when
//   "Other ports" is on.
// - Bulk check: up to 25 domains, main name and www on 443; a CSV made in the browser.
// - Tracker: data/pq-tracker.json (scripts/pq-tracker.mjs, weekly).
// Nothing is stored in the browser; a share link holds the domain in the address hash only. Built with textContent only.
(function () {
  "use strict";
  var P = window.CVPQ;
  var $ = function (id) { return document.getElementById(id); };
  function safe(fn) { try { fn(); } catch (e) { if (window.console) console.warn("tool-pq: " + (e && e.message)); } }
  if (!P) return;
  var CONCURRENCY = 3;
  var PROBE_FALLBACKS = 6;
  var ISSUE = {
    hrrFailure: "breaks off when asked to retry the handshake",
    splitClientHello: "rejects a post-quantum greeting split over two packets",
    unknownKeyshare: "cannot handle an unknown key exchange"
  };
  var ERR = {
    "bad-host": "Enter a public domain, like example.com (no IP addresses or internal names).",
    "not-configured": "The check is not reachable right now. Try again later.",
    busy: "Too many checks right now. Try again in a minute.",
    unreachable: "no TLS 1.3 answer"
  };
  /** A share-link hash from pq-lib (#d=...&s=..&p=..), else "#". */
  function safeUrl(u) { u = String(u || ""); return /^#d=[a-z0-9.%-]{1,300}&s=[01]&p=[01]$/.test(u) ? u : "#"; }
  /** A blob: URL made in this page, else "". */
  function blobUrl(u) { u = String(u || ""); return /^blob:/.test(u) ? u : ""; }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function clear(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }
  function msg(n, text, kind) { if (!n) return; n.textContent = text || ""; n.className = "appmsg" + (kind ? " " + kind : ""); }

  /** One check, tried a second time after a pause when it was busy or got no answer that said why. */
  function check(host, port, fresh) {
    return check1(host, port, fresh).then(function (row) {
      if (!P.retryable(row)) return row;
      return new Promise(function (ok) { setTimeout(ok, 1500); }).then(function () { return check1(host, port, fresh); });
    });
  }
  /** One request: resolves to { host, port, pq?, kex?, issues?, exists?, error?, reason? } and never rejects. */
  function check1(host, port, fresh) {
    var u = "/api/pq/check?host=" + encodeURIComponent(host) + (port !== 443 ? "&port=" + port : "") + (fresh ? "&fresh=1" : "");
    return fetch(u, { cache: "no-store", credentials: "omit" }).then(function (r) {
      return r.json().catch(function () { return { error: "not-configured" }; });
    }).then(function (d) {
      d = d && typeof d === "object" ? d : { error: "not-configured" };
      return { host: host, port: port, pq: typeof d.pq === "boolean" ? d.pq : undefined, kex: String(d.kex || "").slice(0, 60), draft: d.draft === true,
        issues: Array.isArray(d.issues) ? d.issues.filter(function (k) { return ISSUE[k]; }) : [], exists: d.exists === false ? false : undefined,
        error: typeof d.pq === "boolean" || d.exists === false ? "" : String(d.error || "unreachable").slice(0, 30),
        reason: /^(refused|timeout|tls|dns)$/.test(String(d.reason || "")) ? d.reason : "" };
    }).catch(function () { return { host: host, port: port, error: "not-configured", issues: [] }; });
  }
  /** Run jobs [{host,port}] CONCURRENCY at a time; onEach(row) after each. */
  function runAll(jobs, fresh, onEach) {
    var i = 0, out = [];
    function next() {
      if (i >= jobs.length) return Promise.resolve();
      var j = jobs[i++];
      return check(j.host, j.port, fresh).then(function (row) { out.push(row); if (onEach) onEach(row); return next(); });
    }
    var lanes = []; for (var k = 0; k < CONCURRENCY; k++) lanes.push(next());
    return Promise.all(lanes).then(function () { return out; });
  }
  function service(row) { return P.label(row); }

  // ---- tabs ----
  var tabs = [];
  function select(id, focus) {
    tabs.forEach(function (t) {
      var on = t.id === id, panel = $(t.getAttribute("aria-controls"));
      t.setAttribute("aria-selected", on ? "true" : "false"); t.tabIndex = on ? 0 : -1;
      if (panel) panel.hidden = !on;
      if (on && focus) t.focus();
    });
    if (id === "tab-tracker") safe(loadTracker);
  }
  safe(function () {
    var bar = $("pqTabs");
    if (!bar) return;
    tabs = Array.prototype.slice.call(bar.querySelectorAll("[role=tab]"));
    bar.hidden = false;
    tabs.forEach(function (t, i) {
      t.addEventListener("click", function () { select(t.id); });
      t.addEventListener("keydown", function (ev) {
        var k = ev.key, n = tabs.length, j = k === "ArrowRight" ? (i + 1) % n : k === "ArrowLeft" ? (i + n - 1) % n : k === "Home" ? 0 : k === "End" ? n - 1 : -1;
        if (j >= 0) { ev.preventDefault(); select(tabs[j].id, true); }
      });
    });
  });

  // ---- your connection ----
  safe(function () {
    var chip = $("pqMine");
    if (!chip) return;
    chip.textContent = "Your connection: checking…"; chip.className = "pqchip";
    fetch("/cdn-cgi/trace", { cache: "no-store", credentials: "omit" }).then(function (r) { if (!r.ok) throw new Error("" + r.status); return r.text(); }).then(function (t) {
      var kex = "", tls = "";
      t.split("\n").forEach(function (line) { var m = /^(kex|tls)=([A-Za-z0-9._-]{1,60})$/.exec(line.trim()); if (m) { if (m[1] === "kex") kex = m[2]; else tls = m[2]; } });
      if (!kex) throw new Error("no kex");
      if (/MLKEM|KYBER/i.test(kex)) { chip.textContent = "Your connection to CyberView: post-quantum (" + kex + ", " + (tls || "TLS") + ")"; chip.className = "pqchip yes"; }
      else { chip.textContent = "Your connection to CyberView: classical (" + kex + "). A current Chrome, Edge, Firefox or Safari uses post-quantum automatically."; chip.className = "pqchip no"; }
    }).catch(function () { chip.textContent = "Your connection: this part works on cyberview.tools only."; chip.className = "pqchip"; });
  });

  // ---- check a domain ----
  var current = null;     // { domain, subs, ports }
  function renderRow(tbody, row) {
    var tr = el("tr"), s = service(row);
    tr.appendChild(el("td", "mono", row.host));
    tr.appendChild(el("td", "", String(row.port)));
    var td = el("td"); td.appendChild(el("span", "pill " + s.cls, s.text)); tr.appendChild(td);
    tr.appendChild(el("td", "mono", row.kex || ""));
    tr.appendChild(el("td", "", [s.note, row.note || ""].concat((row.issues || []).map(function (k) { return ISSUE[k]; })).filter(Boolean).join(" ")));
    tbody.appendChild(tr);
  }
  function runCheck(domain, subs, ports, fresh) {
    var out = $("pqOut"), box = $("pqResult"), tbody = $("pqTable") && $("pqTable").tBodies[0], go = $("pqGo"), re = $("pqRetest");
    var b = P.base(domain);
    if (!b) { msg(out, ERR["bad-host"], "bad"); return; }
    current = { domain: b, subs: subs, ports: ports };
    try { history.replaceState(null, "", P.toHash(b, subs, ports)); } catch (e) {}
    clear(tbody); box.hidden = false; $("pqGrade").textContent = "…"; $("pqGrade").className = "pqgrade";
    $("pqHeadline").textContent = b; $("pqSummary").textContent = ""; msg($("pqFound"), ""); msg($("pqProbe"), "");
    $("pqMissing").hidden = true; $("pqPosture").hidden = true; $("pqOverall").hidden = true;
    lastPq = null; lastItems = null;
    go.disabled = true; re.disabled = true;
    var names = P.names(b, subs), rows = [], total = names.length, done = 0;
    function progress(row) { rows.push(row); done++; msg(out, "Testing " + b + ": " + done + " of " + total + "…"); }
    // names found in public certificate logs (workers/pq/src/discover.mjs), tested after the common names
    var found = subs ? getJson("/api/pq/names?domain=" + encodeURIComponent(b)) : Promise.resolve(null);
    var facts = getJson("/api/pq/posture?domain=" + encodeURIComponent(b));
    var heads = getJson("/api/pq/headers?domain=" + encodeURIComponent(b));    // Mozilla's scan: slow, so drawn in when it lands
    // a real browser's look through Cloudflare's URL Scanner: takes up to a minute, asked once more if still scanning
    var brow = getJson("/api/pq/browser?domain=" + encodeURIComponent(b)).then(function (r) {
      if (!r || r.error !== "still-scanning") return r;
      return new Promise(function (ok) { setTimeout(ok, 15000); }).then(function () { return getJson("/api/pq/browser?domain=" + encodeURIComponent(b)); });
    });
    var st = { facts: null, names: null, heads: null, brow: null };
    function draw() {
      if (current.domain !== b || !st.facts) return;
      safe(function () { renderPosture(P.withBrowser(P.withHeaders(st.facts, st.heads), st.brow), st.names); });
    }
    Promise.all([facts, found]).then(function (x) {
      st.facts = x[0]; st.names = x[1]; draw();
      heads.then(function (h) { if (h && h.observatory) { st.heads = h; draw(); } });
      brow.then(function (r) { if (r && r.browser) { st.brow = r; draw(); } });
    });
    runAll(names.map(function (h) { return { host: h, port: 443 }; }), fresh, progress).then(function () {
      return found.then(function (f) {
        var more = f && Array.isArray(f.names) ? f.names.map(P.clean).filter(function (h) { return h && h.slice(-(b.length + 1)) === "." + b && names.indexOf(h) < 0; }).slice(0, 15) : [];
        if (f && Array.isArray(f.names)) msg($("pqFound"), more.length ? "Also testing " + more.length + " name" + (more.length === 1 ? "" : "s") + " found in public certificate logs" + (f.source ? " (" + String(f.source).slice(0, 40) + ")" : "") + "." : "No other names found in public certificate logs.");
        total += more.length;
        return runAll(more.map(function (h) { return { host: h, port: 443 }; }), fresh, progress);
      });
    }).then(function () {
      var extra = ports ? P.extraPorts(b, rows) : [];
      total += extra.length;
      return runAll(extra, fresh, progress);
    }).then(function () {
      // CyberView's own handshake test: a second opinion where Radar's test got no answer that said why, and SSH on port 22
      var q = fresh ? "&fresh=1" : "";
      var failed = rows.filter(function (r) { return typeof r.pq !== "boolean" && r.exists !== false && r.error === "unreachable" && (!r.reason || r.reason === "timeout"); }).slice(0, PROBE_FALLBACKS);
      var jobs = failed.map(function (r) {
        return getJson("/api/pq/probe?host=" + encodeURIComponent(r.host) + (r.port !== 443 ? "&port=" + r.port : "") + q).then(function (x) {
          var t = x && x.tls;
          if (!t || typeof t !== "object") return;
          if (t.tls === "1.2") { r.reason = "tls"; r.by = "probe"; return; }
          if (t.chosen) { r.pq = t.chosen_pq === true; r.kex = String(t.chosen).replace(/[^\w.-]/g, "").slice(0, 60); r.by = "probe"; r.error = "";
            if (!r.pq) r.note = "From CyberView's own handshake test (Radar's test gave no answer)" + (t.supports_pq ? "; it supports " + String(t.supports).replace(/[^\w.-]/g, "") + " but picked a classical group." : ".");
          }
        });
      });
      if (ports && rows.some(function (r) { return r.host === b && r.exists !== false; })) {
        total += 1;
        jobs.push(getJson("/api/pq/probe?host=" + encodeURIComponent(b) + "&port=22" + q).then(function (x) {
          var row = P.sshRow(b, x);
          if (row) progress(row); else { done++; }
        }));
      }
      return Promise.all(jobs);
    }).then(function () {
      if (rows.every(function (r) { return r.error === "not-configured"; })) { msg(out, ERR["not-configured"], "bad"); box.hidden = true; return; }
      if (rows.some(function (r) { return r.error === "busy"; })) msg(out, ERR.busy, "bad"); else msg(out, "");
      var rank = function (r) { return r.host === b ? 0 : r.host === "www." + b ? 1 : 2; };
      var shown = rows.filter(function (r) { return r.exists !== false; }), missing = rows.filter(function (r) { return r.exists === false; });
      shown.sort(function (x, y) { return rank(x) - rank(y) || (x.host < y.host ? -1 : x.host > y.host ? 1 : x.port - y.port); });
      shown.forEach(function (r) { renderRow(tbody, r); });
      var det = $("pqMissing");
      if (missing.length) {
        det.hidden = false;
        $("pqMissingSum").textContent = missing.length + " name" + (missing.length === 1 ? " is" : "s are") + " not in DNS, so there is nothing to test";
        $("pqMissingList").textContent = missing.map(function (r) { return r.host; }).sort().join(", ");
      }
      var g = P.grade(b, rows);
      $("pqGrade").textContent = g.letter || "?"; $("pqGrade").className = "pqgrade g-" + (g.letter || "none").toLowerCase();
      $("pqSummary").textContent = P.summary(b, g);
      lastPq = g.letter || ""; drawOverall();
      // the note under the grade: CyberView's own handshake test on the main name
      var main = g.main ? g.main.host : rows.some(function (r) { return r.host === b && r.exists !== false; }) ? b : "www." + b;
      getJson("/api/pq/probe?host=" + encodeURIComponent(main) + (fresh ? "&fresh=1" : "")).then(function (x) {
        if (current.domain === b) msg($("pqProbe"), P.probeNote(x));
      });
    }).then(function () { go.disabled = false; re.disabled = false; }, function () { go.disabled = false; re.disabled = false; });
  }
  function getJson(u) {
    return fetch(u, { cache: "no-store", credentials: "omit" }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
  }
  // the overall score (pq-lib overall): drawn when the post-quantum grade and the checklist are both in, redrawn as more lands
  var lastPq = null, lastItems = null;
  function drawOverall() {
    var box = $("pqOverall");
    if (!box) return;
    var o = lastPq !== null && lastItems ? P.overall(lastPq, lastItems) : null;
    if (!o) { box.hidden = true; return; }
    $("pqOverallGrade").textContent = o.letter; $("pqOverallGrade").className = "pqgrade g-" + o.letter.toLowerCase();
    $("pqOverallScore").textContent = o.score + " out of 100";
    var ol = $("pqFixes"); clear(ol);
    o.fixes.forEach(function (f) { var li = el("li"); li.appendChild(el("strong", "", f.title)); li.appendChild(el("span", "", " " + f.text)); ol.appendChild(li); });
    $("pqFixesH").hidden = !o.fixes.length;
    box.hidden = false;
  }
  function renderPosture(p, names) {
    var list = $("pqPostureList"), sec = $("pqPosture"), items = P.posture(p), ex = P.exposure(names);
    if (ex) items.unshift(ex);
    var tk = P.takeover(names);
    if (tk) items.unshift(tk);
    clear(list);
    if (!items.length) { sec.hidden = true; return; }
    var good = items.filter(function (x) { return x.state === "good"; }).length, scored = items.filter(function (x) { return x.state !== "info"; }).length;
    $("pqPostureSum").textContent = good + " of " + scored + " in place";
    lastItems = items; drawOverall();
    items.forEach(function (x) {
      var li = el("li", "pcheck " + x.state);
      li.appendChild(el("span", "pmark", x.state === "good" ? "✓" : x.state === "bad" ? "✕" : x.state === "warn" ? "!" : "i"));
      var t = el("div"); t.appendChild(el("strong", "", x.title)); t.appendChild(el("span", "", x.text));
      if (x.key === "observatory") {
        var a = el("a", "plink", "Mozilla's full report");
        a.href = "https://developer.mozilla.org/en-US/observatory/analyze?host=" + encodeURIComponent(current.domain);
        a.target = "_blank"; a.rel = "noopener noreferrer"; t.appendChild(a);
      }
      if (x.names && x.names.length) {
        var dd = el("details", "pnames"); dd.appendChild(el("summary", "", "Show " + (x.names.length === 1 ? "the name" : x.names.length + " of them")));
        dd.appendChild(el("p", "mono", x.names.join(", "))); t.appendChild(dd);
      }
      li.appendChild(t);
      list.appendChild(li);
    });
    sec.hidden = false;
  }
  safe(function () {
    var form = $("pqForm"), input = $("pqHost");
    if (!form || !input) return;
    form.hidden = false;
    form.addEventListener("submit", function (ev) { ev.preventDefault(); runCheck(input.value, $("pqSubs").checked, $("pqPorts").checked, false); });
    $("pqRetest").addEventListener("click", function () { if (current) runCheck(current.domain, current.subs, current.ports, true); });
    $("pqShare").addEventListener("click", function () {
      if (!current) return;
      var link = location.origin + location.pathname + P.toHash(current.domain, current.subs, current.ports), out = $("pqOut");
      var done = function () { msg(out, "Link copied. It reruns this check for whoever opens it; nothing is stored."); };
      var manual = function () { msg(out, "Copy this link: " + link); };
      try { if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(link).then(done, manual); else manual(); } catch (e) { manual(); }
    });
    var q = P.fromHash(location.hash);
    if (q) { input.value = q.domain; $("pqSubs").checked = q.subs; $("pqPorts").checked = q.ports; runCheck(q.domain, q.subs, q.ports, false); }
  });

  // ---- bulk ----
  var bulkRows = [];
  safe(function () {
    var form = $("pqBulkForm"), table = $("pqBulkTable"), out = $("pqBulkMsg"), go = $("pqBulkGo"), csv = $("pqCsv");
    if (!form) return;
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var parsed = P.parseList($("pqList").value);
      if (!parsed.domains.length) { msg(out, "Enter at least one public domain, one per line.", "bad"); return; }
      var note = (parsed.dropped ? " " + parsed.dropped + " more left out (25 at most)." : "") + (parsed.bad.length ? " Not public domains, skipped: " + parsed.bad.join(", ") + "." : "");
      var tbody = table.tBodies[0]; clear(tbody); table.hidden = true; csv.hidden = true; bulkRows = []; go.disabled = true;
      var jobs = [];
      parsed.domains.forEach(function (d) { jobs.push({ host: d, port: 443 }); jobs.push({ host: "www." + d, port: 443 }); });
      var done = 0;
      runAll(jobs, false, function () { done++; msg(out, "Testing " + done + " of " + jobs.length + " names…"); }).then(function (rows) {
        if (rows.every(function (r) { return r.error === "not-configured"; })) { msg(out, ERR["not-configured"], "bad"); return; }
        var now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
        parsed.domains.forEach(function (d) {
          var mine = rows.filter(function (r) { return r.host === d || r.host === "www." + d; });
          var g = P.grade(d, mine), m = mine.filter(function (r) { return r.host === d; })[0] || {}, w = mine.filter(function (r) { return r.host === "www." + d; })[0] || {};
          var r = { domain: d, grade: g.letter || "?", mainPq: service(m).text, mainKex: m.kex || "", wwwPq: service(w).text, wwwKex: w.kex || "", checkedAt: now };
          bulkRows.push(r);
          var tr = el("tr");
          tr.appendChild(el("td", "mono", d));
          var tg = el("td"); tg.appendChild(el("span", "minigrade g-" + (g.letter || "none").toLowerCase(), g.letter || "?")); tr.appendChild(tg);
          [m, w].forEach(function (x) { var s = service(x), td = el("td"); td.appendChild(el("span", "pill " + s.cls, s.text + (x.kex ? " · " + x.kex : ""))); tr.appendChild(td); });
          var ta = el("td"), a = el("a", "", "Full check"); a.href = safeUrl(P.toHash(d, true, false)); ta.appendChild(a); tr.appendChild(ta);
          a.addEventListener("click", function (e2) { e2.preventDefault(); $("pqHost").value = d; $("pqSubs").checked = true; $("pqPorts").checked = false; select("tab-check"); runCheck(d, true, false, false); });
          tbody.appendChild(tr);
        });
        table.hidden = false; csv.hidden = false;
        msg(out, "Checked " + parsed.domains.length + " domain" + (parsed.domains.length === 1 ? "" : "s") + "." + note);
      }).then(function () { go.disabled = false; }, function () { go.disabled = false; });
    });
    csv.addEventListener("click", function () {
      if (!bulkRows.length) return;
      var url = URL.createObjectURL(new Blob([P.csv(bulkRows)], { type: "text/csv;charset=utf-8" })), a = el("a");
      a.href = blobUrl(url); a.download = "cyberview-post-quantum-" + new Date().toISOString().slice(0, 10) + ".csv";
      document.body.appendChild(a); a.click(); document.body.removeChild(a);
      setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
    });
  });

  // ---- tracker ----
  var trackerLoaded = false;
  function loadTracker() {
    if (trackerLoaded) return;
    trackerLoaded = true;
    var box = $("pqTrack");
    fetch("data/pq-tracker.json", { cache: "no-cache" }).then(function (r) { if (!r.ok) throw new Error("" + r.status); return r.json(); }).then(function (d) {
      clear(box);
      var groups = Array.isArray(d.groups) ? d.groups.slice(0, 30) : [], res = d.results && typeof d.results === "object" ? d.results : {};
      var hist = Array.isArray(d.history) ? d.history.slice(-12) : [], last = hist[hist.length - 1];
      var head = el("div", "trackhead");
      if (last && last.tested) {
        var pct = Math.round(100 * last.pq / last.tested);
        head.appendChild(el("strong", "trackbig", pct + "%"));
        head.appendChild(el("span", "", last.pq + " of " + last.tested + " main websites are post-quantum (week of " + String(last.day).slice(0, 10) + ")."));
      } else head.appendChild(el("span", "", "No results yet."));
      box.appendChild(head);
      if (hist.length > 1) {
        var spark = el("div", "spark"); spark.setAttribute("role", "img");
        spark.setAttribute("aria-label", "Share post-quantum by week: " + hist.map(function (h) { return String(h.day).slice(0, 10) + " " + (h.tested ? Math.round(100 * h.pq / h.tested) : 0) + "%"; }).join(", "));
        hist.forEach(function (h) { var b = el("span"); b.style.height = Math.max(4, h.tested ? Math.round(100 * h.pq / h.tested) : 0) + "%"; b.title = String(h.day).slice(0, 10); spark.appendChild(b); });
        box.appendChild(spark);
      }
      groups.forEach(function (g) {
        var hosts = Array.isArray(g.hosts) ? g.hosts.slice(0, 60) : [];
        var ok = hosts.filter(function (h) { var r = res[h.host]; return r && r.pq === true; }).length, tested = hosts.filter(function (h) { var r = res[h.host]; return r && typeof r.pq === "boolean"; }).length;
        var sec = el("section", "trackgroup");
        var h3 = el("h3", "", String(g.name || "").slice(0, 80)); h3.appendChild(el("span", "trackcount", ok + " of " + tested)); sec.appendChild(h3);
        var ul = el("ul", "tracklist");
        hosts.forEach(function (h) {
          var r = res[h.host] || {}, s = service({ pq: typeof r.pq === "boolean" ? r.pq : undefined, error: r.error || "unreachable" });
          var li = el("li"), btn = el("button", "trackrow"); btn.type = "button";
          btn.appendChild(el("span", "trackname", String(h.name || "").slice(0, 80)));
          btn.appendChild(el("span", "mono trackhost", h.host));
          btn.appendChild(el("span", "pill " + s.cls, s.text + (r.kex ? " · " + String(r.kex).slice(0, 40) : "") + (r.stale ? " (last week)" : "")));
          btn.setAttribute("aria-label", h.name + ", " + h.host + ": " + s.text + ". Open the full check.");
          btn.addEventListener("click", function () { var d = P.base(h.host); $("pqHost").value = d; $("pqSubs").checked = true; select("tab-check"); runCheck(d, true, false, false); });
          li.appendChild(btn); ul.appendChild(li);
        });
        sec.appendChild(ul); box.appendChild(sec);
      });
      box.appendChild(el("p", "note", "Last tested " + String(d.updated_at || "").slice(0, 16).replace("T", " ") + " UTC. " + String(d.source || "").slice(0, 120) + "."));
    }).catch(function () { clear(box); box.appendChild(el("p", "appmsg", "No tracker results yet: the first weekly run has not been published.")); });
  }
})();
