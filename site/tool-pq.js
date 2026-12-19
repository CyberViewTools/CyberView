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
// The rules (window.CVPQ) are Rust compiled to WebAssembly, loaded by pq-lib.js: everything below starts once it is ready.
(window.CVPQReady || Promise.reject(new Error("post-quantum engine not loaded"))).then(function () {
  "use strict";
  var P = window.CVPQ;
  var $ = function (id) { return document.getElementById(id); };
  function safe(fn) { try { fn(); } catch (e) { if (window.console) console.warn("tool-pq: " + (e && e.message)); } }
  if (!P) return;
  var CONCURRENCY = 3;
  var PROBE_FALLBACKS = 6;
  var SECOND_OPINIONS = 30;      // names and ports Radar answered that CyberView's own test also reads (both engines)
  /** Run fn over items, n at a time. */
  function pool(items, n, fn) {
    var i = 0;
    function next() { if (i >= items.length) return Promise.resolve(); var x = items[i++]; return Promise.resolve(fn(x)).then(next, next); }
    var lanes = []; for (var k = 0; k < Math.min(n, items.length); k++) lanes.push(next());
    return Promise.all(lanes);
  }
  var ISSUE = {
    hrrFailure: "breaks off when asked to retry the handshake",
    splitClientHello: "rejects a post-quantum greeting split over two packets (Apple warns that iOS 26 and macOS 26 devices can fail to connect to such servers)",
    unknownKeyshare: "cannot handle an unknown key exchange"
  };
  var ERR = {
    "bad-host": "Enter a public domain, like example.com (no IP addresses or internal names).",
    "not-configured": "The check is not reachable right now. Try again later.",
    busy: "Too many checks right now. Try again in a minute.",
    unreachable: "no TLS 1.3 answer"
  };
  /** Official sources the readiness plan links to (pq-lib REGIONS, fixFor, CRQC_SOURCE): https on these hosts only. */
  var LINK_HOSTS = ["www.cyber.gc.ca", "csrc.nist.gov", "media.defense.gov", "digital-strategy.ec.europa.eu", "www.ncsc.gov.uk", "www.cyber.gov.au",
    "globalriskinstitute.org", "www.akamai.com", "www.fastly.com", "techcommunity.microsoft.com", "openjdk.org", "www.openssh.com", "cabforum.org"];
  /** A share-link hash from pq-lib (#d=...&s=..&p=..), or an https link to one of LINK_HOSTS, else "#". */
  function safeUrl(u) {
    u = String(u || "");
    if (/^#d=[a-z0-9.%-]{1,300}&s=[01]&p=[01]$/.test(u)) return u;
    var m = /^https:\/\/([a-z0-9.-]+)(\/[\w\-.~%\/?=&#+:]*)?$/i.exec(u);
    return m && LINK_HOSTS.indexOf(m[1].toLowerCase()) >= 0 ? u : "#";
  }
  /** A blob: URL made in this page, else "". */
  function blobUrl(u) { u = String(u || ""); return /^blob:/.test(u) ? u : ""; }
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function clear(n) { while (n && n.firstChild) n.removeChild(n.firstChild); }
  function note(n, text) { if (n) n.textContent = text || ""; }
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
  /** Run jobs [{host,port}] CONCURRENCY at a time; onStart(job) as each begins, onEach(row) after each. */
  function runAll(jobs, fresh, onEach, onStart) {
    var i = 0, out = [];
    function next() {
      if (i >= jobs.length) return Promise.resolve();
      var j = jobs[i++];
      if (onStart) safe(function () { onStart(j); });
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
  // ---- the names and ports table (owner, 2026-12-19): one row per service and name, its ports together when they answer
  // the same; what a row's tests said in detail behind its Details button; closed ports listed under the table ----
  var TAG = { web: "Web", mail: "Mail", remote: "VPN", ssh: "SSH", identity: "Sign-in", api: "API", admin: "Admin", dns: "DNS" };
  var SVC_ORDER = ["web", "mail", "remote", "ssh", "identity", "api", "admin", "dns"];
  var PROTO = { 443: "HTTPS", 8443: "HTTPS", 853: "DNS over TLS", 993: "IMAPS", 995: "POP3S", 465: "SMTPS", 587: "SMTP", 143: "IMAP", 110: "POP3", 22: "SSH" };
  var STARTTLS = [587, 143, 110];
  function svcOf(row) { var k = ""; try { k = String(P.serviceOf(row) || ""); } catch (e) {} return TAG[k] ? k : "web"; }
  function protoOf(row, k) {
    if (row.port === 22) { var m = /Software: ([A-Za-z]+)/.exec(row.note || ""); return m ? m[1].slice(0, 20) : "SSH"; }
    if (k === "remote" && (row.port === 443 || !PROTO[row.port])) return "SSL VPN";
    return PROTO[row.port] || "TLS";
  }
  /** The standard a row's key exchange follows, and the protocol it runs in. */
  function standardOf(row) {
    var kex = String(row.kex || ""), proto = row.port === 22 ? "SSHv2" : STARTTLS.indexOf(row.port) >= 0 ? "STARTTLS" : row.reason === "tls" ? "TLS 1.2 only" : "";
    var std = /mlkem1024/i.test(kex) ? "ML-KEM-1024 (FIPS 203)" : /mlkem/i.test(kex) ? "ML-KEM (FIPS 203)" : /kyber/i.test(kex) ? "Kyber draft (obsolete)" :
      /sntrup/i.test(kex) ? "sntrup761 (not NIST)" : kex ? "Classical (no ML-KEM)" : "";
    // hybrid ML-KEM groups exist only in TLS 1.3
    if (!proto && /mlkem|kyber/i.test(kex)) proto = "TLS 1.3";
    return [std, proto].filter(Boolean).join(" · ");
  }
  function notesOf(row) {
    var s = service(row);
    return [s.note, row.note || ""].concat((row.issues || []).map(function (k) { return ISSUE[k]; })).filter(Boolean).join(" ");
  }
  var rowSeq = 0;
  function renderRows(tbody, rows) {
    var groups = [], closed = [];
    rows.forEach(function (r) {
      var l = service(r);
      if (l.cls === "none") { closed.push(r.host + ":" + r.port + " " + l.text.toLowerCase()); return; }
      var k = svcOf(r), std = standardOf(r), fam = STARTTLS.indexOf(r.port) >= 0 ? "STARTTLS" : [465, 993, 995].indexOf(r.port) >= 0 ? "Mail TLS" : protoOf(r, k);
      var key = [k, r.host, l.text, r.kex || "", std, fam].join("|");
      var g0 = groups.filter(function (x) { return x.key === key; })[0];
      if (g0) g0.rows.push(r); else groups.push({ key: key, k: k, label: l, std: std, fam: fam, rows: [r] });
    });
    groups.sort(function (a, b) { return SVC_ORDER.indexOf(a.k) - SVC_ORDER.indexOf(b.k); });
    groups.forEach(function (g) {
      var r0 = g.rows[0], tr = el("tr", "pqrow " + g.label.cls);
      var tdS = el("td", "pqsvccell"); tdS.appendChild(el("span", "pqtag", TAG[g.k])); tdS.appendChild(el("span", "pqproto", g.rows.length > 1 ? g.fam : protoOf(r0, g.k))); tr.appendChild(tdS);
      var ports = g.rows.map(function (r) { return r.port; }).sort(function (a, b) { return a - b; });
      var tdN = el("td", "mono pqname"); tdN.appendChild(document.createTextNode(r0.host + " ")); tdN.appendChild(el("span", "pqport", ":" + ports.join(" / "))); tr.appendChild(tdN);
      var tdP = el("td"); tdP.appendChild(el("span", "pill " + g.label.cls, g.label.cls === "yes" ? "✓ Post-quantum" : g.label.cls === "no" && g.label.text === "No" ? "✕ Classical" : g.label.text)); tr.appendChild(tdP);
      tr.appendChild(el("td", "mono pqkex", r0.kex || "–"));
      tr.appendChild(el("td", "pqstdcell", g.std || "–"));
      // details: each port's notes and what the two engines said
      var det = el("tr", "pqdet"); det.hidden = true;
      var td = el("td"); td.colSpan = 6;
      var any = false;
      g.rows.forEach(function (r) {
        var line = el("div", "pqdetline"), n = notesOf(r), c = P.consensus(r);
        line.appendChild(el("span", "mono", r.host + ":" + r.port));
        if (n) { line.appendChild(el("span", "", n)); any = true; }
        if (c && c.state !== "single") { line.appendChild(el("span", "pqeng " + c.state, c.text)); any = true; }
        td.appendChild(line);
      });
      det.appendChild(td);
      var differ = g.rows.some(function (r) { var c = P.consensus(r); return c && (c.state === "disagree" || c.state === "prefers-classical"); });
      var tdB = el("td", "pqdetcell");
      if (any) {
        var b = el("button", "pqdetbtn" + (differ ? " flag" : ""), differ ? "Why" : "Details"); b.type = "button";
        var id = "pqdet" + (++rowSeq); det.id = id; b.setAttribute("aria-controls", id); b.setAttribute("aria-expanded", "false");
        b.addEventListener("click", function () { det.hidden = !det.hidden; b.setAttribute("aria-expanded", det.hidden ? "false" : "true"); tr.classList.toggle("open", !det.hidden); });
        tdB.appendChild(b);
      }
      tr.appendChild(tdB);
      tbody.appendChild(tr); tbody.appendChild(det);
    });
    var cd = $("pqClosed");
    if (cd) {
      cd.hidden = !closed.length;
      $("pqClosedSum").textContent = closed.length + " name" + (closed.length === 1 ? "" : "s") + " and port" + (closed.length === 1 ? "" : "s") + " gave nothing to test";
      $("pqClosedList").textContent = closed.join(", ");
    }
  }
  // ---- the live progress panel: one bar, the stages with their counts, what is being tested now, the latest answers ----
  var STAGES = [
    { id: "names", label: "Names", sub: "Finding names in public DNS and certificate transparency logs", w: 8 },
    { id: "pq", label: "Web & ports", sub: "Cloudflare Radar tests each name and port for post-quantum key exchange", w: 47 },
    { id: "own", label: "Handshake", sub: "CyberView's own test: every post-quantum group, mail STARTTLS and SSH", w: 20 },
    { id: "checks", label: "Mail & DNS", sub: "SPF, DMARC, MTA-STS, CAA, DNSSEC, certificates", w: 15 },
    { id: "plan", label: "Plan", sub: "Readiness score, services, deadlines and fixes", w: 5 },
    { id: "browser", label: "Browser", sub: "Real-browser and header scans: can take a minute; drawn in when they land", w: 5 }
  ];
  var prog = null;
  function progStart(b) {
    var box = $("pqProg"); if (!box) return;
    prog = { b: b, t0: Date.now(), s: {}, feed: [] };
    STAGES.forEach(function (x) { prog.s[x.id] = { state: "wait", done: 0, total: 0 }; });
    $("pqProgTitle").textContent = "Checking " + b; $("pqNow").textContent = "Starting…";
    box.hidden = false; box.classList.remove("finished");
    var ol = $("pqStages"); clear(ol);
    STAGES.forEach(function (x) {
      var li = el("li", "pqstage wait"); li.id = "pqs-" + x.id; li.title = x.sub;
      li.appendChild(el("span", "pqdot", ""));
      li.appendChild(el("span", "pqslabel", x.label));
      li.appendChild(el("span", "pqcount", "")); ol.appendChild(li);
    });
    progDraw();
  }
  function stage(id, state, done, total) {
    if (!prog || !prog.s[id]) return;
    var s = prog.s[id];
    if (state) s.state = state;
    if (done != null) s.done = done;
    if (total != null) s.total = total;
    progDraw();
  }
  function progDraw() {
    if (!prog) return;
    var sum = 0, all = 0;
    STAGES.forEach(function (x) {
      var s = prog.s[x.id], f = s.state === "done" || s.state === "skip" ? 1 : s.state === "run" ? (s.total ? Math.min(0.95, s.done / s.total) : 0.15) : 0;
      sum += x.w * f; all += x.w;
      var li = $("pqs-" + x.id); if (!li) return;
      li.className = "pqstage " + s.state;
      li.lastChild.textContent = s.state === "skip" ? "skipped" : s.total ? Math.min(s.done, s.total) + "/" + s.total : "";
    });
    var pct = Math.round(100 * sum / all);
    $("pqBarFill").style.width = pct + "%"; $("pqProgPct").textContent = pct + "%";
    var bar = $("pqBar"); bar.setAttribute("aria-valuenow", String(pct));
  }
  function progNow(text) { if (prog) $("pqNow").textContent = text; }
  function progFeed(row) {
    if (!prog || !row || row.exists === false) return;
    var l = P.label(row);
    progNow(row.host + ":" + row.port + " · " + l.text + (row.kex ? " · " + row.kex : ""));
  }
  function progDone() {
    if (!prog) return;
    STAGES.forEach(function (x) { if (x.id !== "browser" && prog.s[x.id].state !== "skip") prog.s[x.id].state = "done"; });
    progDraw();
    var secs = Math.max(1, Math.round((Date.now() - prog.t0) / 1000));
    $("pqProgTitle").textContent = "Scan complete: " + prog.b + " in " + secs + " s";
    progNow(prog.s.browser.state === "done" ? "All results are in." : "Results are below. The real-browser and header scans are still running and will be drawn in when they land.");
    $("pqProg").classList.add("finished");
  }

  function runCheck(domain, subs, ports, fresh) {
    var out = $("pqOut"), box = $("pqResult"), tbody = $("pqTable") && $("pqTable").tBodies[0], go = $("pqGo"), re = $("pqRetest");
    var b = P.base(domain);
    if (!b) { msg(out, ERR["bad-host"], "bad"); return; }
    current = { domain: b, subs: subs, ports: ports };
    try { history.replaceState(null, "", P.toHash(b, subs, ports)); } catch (e) {}
    clear(tbody); box.hidden = true; $("pqGrade").textContent = ""; $("pqGrade").className = "pqgrade"; ring(null);
    $("pqHeadline").textContent = b; $("pqSummary").textContent = ""; note($("pqFound"), ""); note($("pqProbe"), ""); note($("pqEngines"), ""); msg(out, "");
    $("pqMissing").hidden = true; $("pqPosture").hidden = true; $("pqOverall").hidden = true; $("pqPlan").hidden = true; $("pqTodoSec").hidden = true;
    clear($("pqStats")); $("pqCbom").disabled = true;
    lastPq = null; lastItems = null; lastPlan = null; lastOverall = null; lastScore = null;
    go.disabled = true; re.disabled = true; go.textContent = "Checking…";
    progStart(b);
    var names = P.names(b, subs), rows = [], total = names.length, done = 0, q = fresh ? "&fresh=1" : "";
    stage("names", "run"); stage("pq", "run", 0, total); stage("checks", "run");
    function progress(row) { rows.push(row); done++; stage("pq", null, done, total); progFeed(row); }
    function starting(j) { progNow("Testing " + j.host + (j.port !== 443 ? " on port " + j.port : "") + "…"); }
    // names found in public certificate logs (workers/pq/src/discover.mjs), tested after the common names
    var found = subs ? getJson("/api/pq/names?domain=" + encodeURIComponent(b)) : Promise.resolve(null);
    if (!subs) stage("names", "skip");
    var facts = getJson("/api/pq/posture?domain=" + encodeURIComponent(b));
    var heads = getJson("/api/pq/headers?domain=" + encodeURIComponent(b));    // Mozilla's scan: slow, so drawn in when it lands
    // a real browser's look through Cloudflare's URL Scanner: takes up to a minute, asked once more if still scanning
    var brow = getJson("/api/pq/browser?domain=" + encodeURIComponent(b)).then(function (r) {
      if (!r || r.error !== "still-scanning") return r;
      return new Promise(function (ok) { setTimeout(ok, 15000); }).then(function () { return getJson("/api/pq/browser?domain=" + encodeURIComponent(b)); });
    });
    var st = { facts: null, names: null, heads: null, brow: null, probe: null, rows: null };
    function draw() {
      if (current.domain !== b || !st.facts) return;
      safe(function () { renderPosture(P.withBrowser(P.withHeaders(st.facts, st.heads), st.brow), st.names); });
    }
    stage("browser", "run", 0, 2);
    var bdone = 0;
    function bland() { bdone++; stage("browser", bdone >= 2 ? "done" : "run", bdone, 2); if (bdone >= 2 && prog && prog.b === b && $("pqProg").classList.contains("finished")) progNow("All results are in."); }
    found.then(function (f) { if (current.domain === b && subs) stage("names", "done", f && Array.isArray(f.names) ? f.names.length : 0, f && Array.isArray(f.names) ? f.names.length : 0); });
    Promise.all([facts, found]).then(function (x) {
      st.facts = x[0]; st.names = x[1]; draw(); stage("checks", "done");
      heads.then(function (h) { if (h && h.observatory) { st.heads = h; draw(); } bland(); });
      brow.then(function (r) { if (r && r.browser) { st.brow = r; draw(); } bland(); });
    });
    runAll(names.map(function (h) { return { host: h, port: 443 }; }), fresh, progress, starting).then(function () {
      progNow("Reading names from public certificate logs…");
      return found.then(function (f) {
        var more = f && Array.isArray(f.names) ? f.names.map(P.clean).filter(function (h) { return h && h.slice(-(b.length + 1)) === "." + b && names.indexOf(h) < 0; }).slice(0, 40) : [];
        if (f && Array.isArray(f.names)) msg($("pqFound"), more.length ? "Also tested " + more.length + " name" + (more.length === 1 ? "" : "s") + " found in public certificate logs" + (f.source ? " (" + String(f.source).slice(0, 40) + ")" : "") + "." : "No other names found in public certificate logs.");
        total += more.length; stage("pq", null, done, total);
        return runAll(more.map(function (h) { return { host: h, port: 443 }; }), fresh, progress, starting);
      });
    }).then(function () {
      var extra = ports ? P.extraPorts(b, rows) : [];
      total += extra.length; stage("pq", null, done, total);
      return runAll(extra, fresh, progress, starting);
    }).then(function () {
      stage("pq", "done");
      // CyberView's own handshake test: the main name (every post-quantum group), a second opinion where Radar's test got
      // no answer that said why, and with "Other ports" SSH on port 22 and the STARTTLS mail ports on mail.<domain>
      var mainHost = rows.some(function (r) { return r.host === b && r.port === 443 && r.exists !== false; }) ? b : "www." + b;
      var failed = rows.filter(function (r) { return typeof r.pq !== "boolean" && r.exists !== false && r.error === "unreachable" && (!r.reason || r.reason === "timeout"); }).slice(0, PROBE_FALLBACKS);
      var jobs = [], owned = 0;
      function own(label, p) { jobs.push(p.then(function (x) { owned++; stage("own", null, owned); progNow("CyberView's own test: " + label + " answered."); return x; })); }
      own(mainHost, getJson("/api/pq/probe?host=" + encodeURIComponent(mainHost) + "&cert=1" + q).then(function (x) {
        st.probe = x; if (current.domain !== b) return;
        facts.then(function (f) { if (current.domain === b) note($("pqProbe"), P.probeNote(x, P.onCloudflare(f))); });
        // the certificate the main name serves joins the checklist
        facts.then(function () { if (st.facts && x && x.cert) { st.facts.served = x.cert; st.facts.served_host = mainHost; draw(); } });
      }));
      failed.forEach(function (r) {
        own(r.host + ":" + r.port, getJson("/api/pq/probe?host=" + encodeURIComponent(r.host) + (r.port !== 443 ? "&port=" + r.port : "") + q).then(function (x) {
          var t = x && x.tls;
          if (!t || typeof t !== "object") return;
          if (t.tls === "1.2") { r.reason = "tls"; r.by = "probe"; return; }
          if (t.chosen) { r.pq = t.chosen_pq === true; r.kex = String(t.chosen).replace(/[^\w.-]/g, "").slice(0, 60); r.by = "probe"; r.error = "";
            if (!r.pq) r.note = "From CyberView's own handshake test (Radar's test gave no answer)" + (t.supports_pq ? "; it supports " + String(t.supports).replace(/[^\w.-]/g, "") + " but picked a classical group." : ".");
          }
        }));
      });
      if (ports && rows.some(function (r) { return r.host === b && r.exists !== false; })) {
        own(b + ":22", getJson("/api/pq/probe?host=" + encodeURIComponent(b) + "&port=22" + q).then(function (x) { var row = P.sshRow(b, x); if (row) { rows.push(row); progFeed(row); } }));
      }
      // mail: mail.<domain> when it exists, and the domain's own mail servers from its MX records (up to three on the domain
      // itself; a provider's servers, such as Google's or Microsoft's, are not the domain's to change and are not tested)
      var mailHosts = [];
      if (rows.some(function (r) { return r.host === "mail." + b && r.port === 443 && r.exists !== false; })) mailHosts.push("mail." + b);
      var mailDone = !ports ? Promise.resolve() : facts.then(function (f) {
        var mx = f && Array.isArray(f.mx_hosts) ? f.mx_hosts.map(P.clean).filter(function (h) { return h && h.slice(-(b.length + 1)) === "." + b && mailHosts.indexOf(h) < 0; }).slice(0, 3) : [];
        mailHosts = mailHosts.concat(mx);
        if (current.domain !== b) return;
        mailHosts.forEach(function (mh) {
          P.STARTTLS_PORTS.forEach(function (port) {
            own(mh + ":" + port, getJson("/api/pq/probe?host=" + encodeURIComponent(mh) + "&port=" + port + q).then(function (x) {
              var row = P.starttlsRow(mh, port, x); if (row) { rows.push(row); progFeed(row); }
            }));
          });
        });
      });
      // the second engine on every other name and port Radar answered (the main name's answer is reused)
      var second = rows.filter(function (r) { return typeof r.pq === "boolean" && !r.by && !(r.host === mainHost && r.port === 443); }).slice(0, SECOND_OPINIONS);
      var secondDone = 0;
      jobs.push(pool(second, 4, function (r) {
        progNow("Second engine: " + r.host + (r.port !== 443 ? " on port " + r.port : "") + "…");
        return getJson("/api/pq/probe?host=" + encodeURIComponent(r.host) + (r.port !== 443 ? "&port=" + r.port : "") + q).then(function (x) {
          r.own = x && x.tls ? x.tls : { error: x && x.error ? String(x.error) : "no-answer" };
          secondDone++; stage("own", null, owned + secondDone, jobs.length - 1 + second.length);
        });
      }));
      stage("own", "run", 0, jobs.length - 1 + second.length);
      return mailDone.then(function () { return Promise.all(jobs); }).then(function () {
        var mr = rows.filter(function (r) { return r.host === mainHost && r.port === 443; })[0];
        if (mr && st.probe) mr.own = st.probe.tls ? st.probe.tls : { error: st.probe.error || "no-answer" };
      });
    }).then(function () {
      stage("own", "done");
      if (rows.every(function (r) { return r.error === "not-configured"; })) { msg(out, ERR["not-configured"], "bad"); box.hidden = true; $("pqProg").hidden = true; return; }
      if (rows.some(function (r) { return r.error === "busy"; })) msg(out, ERR.busy, "bad"); else msg(out, "");
      stage("plan", "run"); progNow("Building your readiness plan…");
      st.rows = rows;
      return facts.then(function (f) {
        if (current.domain !== b) return;
        if (!st.facts) st.facts = f;
        // CyberView's own test cannot connect to Cloudflare's addresses; on a Cloudflare site its "connect" failure on the
        // main names is that, not a fault of the site
        var cf = P.onCloudflare(f);
        if (cf) rows.forEach(function (r) { if ((r.host === b || r.host === "www." + b) && r.own && r.own.error === "connect") r.own = { error: "blocked" }; });
        box.hidden = false;
        var rank = function (r) { return r.host === b ? 0 : r.host === "www." + b ? 1 : 2; };
        var shown = rows.filter(function (r) { return r.exists !== false; }), missing = rows.filter(function (r) { return r.exists === false; });
        shown.sort(function (x, y) { return rank(x) - rank(y) || (x.host < y.host ? -1 : x.host > y.host ? 1 : x.port - y.port); });
        renderRows(tbody, shown);
        var det = $("pqMissing");
        if (missing.length) {
          det.hidden = false;
          $("pqMissingSum").textContent = missing.length + " name" + (missing.length === 1 ? " is" : "s are") + " not in DNS, so there is nothing to test";
          $("pqMissingList").textContent = missing.map(function (r) { return r.host; }).sort().join(", ");
        }
        var g = P.grade(b, rows);
        $("pqGrade").textContent = g.letter ? "Grade " + g.letter : "No grade"; $("pqGrade").className = "pqgrade g-" + (g.letter || "none").toLowerCase();
        $("pqSummary").textContent = P.summary(b, g);
        lastPq = g.letter || ""; drawOverall();
        var cc = P.consensusCount(rows), both = cc.checked - cc.single;
        if (cc.checked && !both) note($("pqEngines"), "Every row was read by Cloudflare Radar alone: " + (cf ? "CyberView's own test cannot connect to sites on Cloudflare's network." : "CyberView's own test got no usable answer from these names."));
        else if (cc.checked) note($("pqEngines"), "Two engines: Radar and CyberView's own test agree on " + cc.agree + " of the " + both + " names and ports both read" +
          (cc.differ ? "; " + cc.differ + (cc.differ === 1 ? " differs" : " differ") + " (the note on the row says why)" : "") + (cc.single ? ". " + cc.single + " more read by Radar alone" : "") + ".");
        lastPlan = st; drawPlan(); stage("plan", "done"); progDone();
      });
    }).then(function () { go.disabled = false; re.disabled = false; go.textContent = "Check"; }, function () { go.disabled = false; re.disabled = false; go.textContent = "Check"; });
  }
  function getJson(u) {
    return fetch(u, { cache: "no-store", credentials: "omit" }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
  }

  // ---- the readiness plan (pq-lib plan, deadlines, mosca, cbom) ----
  var lastPlan = null, lastScore = null, lastSteps = null;
  function mainRowOf(st) { return P.mainRow(current.domain, st.rows || []); }
  function drawPlan() {
    var st = lastPlan, sec = $("pqPlan");
    if (!st || !sec || !current) return;
    var region = $("pqRegion") ? $("pqRegion").value : "ca";
    var plan = P.plan(current.domain, st.rows || [], st.probe, st.facts, region);
    lastSteps = plan.steps;
    var tested = 0, ok = 0;
    plan.services.forEach(function (c) { tested += c.total; ok += c.pq; });
    stat("pqNamesStat", tested ? ok + " of " + tested + " post-quantum" : "nothing answered", tested && ok === tested ? "good" : ok ? "warn" : "bad");
    // the scorecard
    var sc = P.scorecard(current.domain, st.rows || [], st.probe, st.facts, region), box = $("pqScore"); clear(box);
    lastScore = sc.overall;
    stat("pqScoreStat", sc.overall === null ? "not measured" : sc.overall + " / 100", band(sc.overall));
    sc.parts.forEach(function (x) {
      var row = el("div", "pqscorerow" + (x.score === null ? " na" : ""));
      var top = el("div", "pqscoretop"); top.appendChild(el("strong", "", x.label)); top.appendChild(el("span", "", x.score === null ? "not measured" : x.score + " / 100")); row.appendChild(top);
      var bar = el("div", "pqscorebar"), fill = el("span", x.score >= 80 ? "hi" : x.score >= 50 ? "mid" : "lo"); fill.style.width = (x.score || 0) + "%"; bar.appendChild(fill); row.appendChild(bar);
      row.appendChild(el("span", "pqscorewhy", x.text));
      if (x.checks && x.checks.length) {
        var ul = el("ul", "pqscorechecks");
        x.checks.forEach(function (k) {
          var li = el("li", k.ok === true ? "ok" : k.ok === false ? "no" : "na");
          li.appendChild(el("span", "pqck", k.ok === true ? "✓" : k.ok === false ? "✕" : "–"));
          var t = el("span"); t.appendChild(el("strong", "", k.label + (k.pts && x.key === "config" ? " (" + k.pts + ")" : "")));
          if (k.note) t.appendChild(el("span", "", k.note));
          li.appendChild(t); ul.appendChild(li);
        });
        row.appendChild(ul);
      }
      box.appendChild(row);
    });
    drawBenchmark(st);
    var cl = $("pqClients"); clear(cl);
    var list = P.clients(mainRowOf(st), st.probe && st.probe.tls), got = 0, known = 0;
    list.forEach(function (c) {
      if (c.result !== "unknown") known++;
      if (c.result === "pq") got++;
      var li = el("li", "pqclient " + c.result);
      li.appendChild(el("span", "pqcmark", c.result === "pq" ? "✓" : c.result === "classical" ? "✕" : "?"));
      var t = el("div"); t.appendChild(el("strong", "", c.name)); t.appendChild(el("span", "", c.since + (c.why ? ". " + c.why : "")));
      li.appendChild(t); cl.appendChild(li);
    });
    stat("pqClientsStat", got + " of " + list.length + " post-quantum" + (known < list.length ? ", " + (list.length - known) + " unknown" : ""), "");
    drawDeadlines(); drawMosca(); drawTodo(); drawStats();
    $("pqCbom").disabled = false;
    sec.hidden = false;
  }
  /** A section header's number, with a colour band. */
  function stat(id, text, cls) { var n = $(id); if (!n) return; n.textContent = text; n.className = "pqsecstat" + (cls ? " " + cls : ""); }
  function band(v) { return v === null || v === undefined ? "" : v >= 80 ? "good" : v >= 50 ? "warn" : "bad"; }
  /** The score ring at the top: the readiness score out of 100, its colour by band. */
  function ring(v) {
    var arc = $("pqRingArc"), num = $("pqRingNum"), box = $("pqRing"); if (!arc || !num) return;
    var n = typeof v === "number" ? Math.max(0, Math.min(100, Math.round(v))) : null;
    arc.setAttribute("stroke-dasharray", (n === null ? 0 : (263.9 * n / 100).toFixed(1)) + " 264");
    num.textContent = n === null ? "–" : String(n);
    box.className = "pqring " + band(n);
    box.setAttribute("aria-label", n === null ? "Quantum readiness score not measured" : "Quantum readiness score " + n + " out of 100");
  }
  /** One tile per kind of service tested: the share of its names and ports that are post-quantum. Tapping one opens the table. */
  var lastOverall = null;
  function drawStats() {
    var box = $("pqStats"); if (!box || !current) return;
    clear(box);
    ring(lastScore);
    var svc = lastPlan ? P.services(lastPlan.rows || []) : [];
    svc.sort(function (a, b) { return SVC_ORDER.indexOf(a.key) - SVC_ORDER.indexOf(b.key); });
    svc.forEach(function (c) {
      if (!c.total) return;
      var pct = Math.round(100 * c.pq / c.total), b = el("button", "pqstat " + band(pct)); b.type = "button";
      b.title = c.label + ": " + c.pq + " of " + c.total + " post-quantum";
      b.setAttribute("aria-label", b.title);
      b.appendChild(el("span", "pqstatlabel", TAG[c.key] || c.label)); b.appendChild(el("strong", "", String(pct))); b.appendChild(el("span", "pqstatsub", c.pq + " of " + c.total));
      b.addEventListener("click", function () { var d = $("pqNamesSec"); if (!d) return; try { d.scrollIntoView({ behavior: "smooth", block: "start" }); } catch (e) { d.scrollIntoView(); } });
      box.appendChild(b);
    });
  }
  /** One list of what to do: post-quantum work now and next, then the top security fixes, then the longer-term plan. */
  function drawTodo() {
    var ol = $("pqSteps"), sec = $("pqTodoSec"); if (!ol || !sec) return;
    clear(ol);
    var steps = (lastSteps || []).slice(), fixes = lastOverall ? lastOverall.fixes.filter(function (f) { return f.title !== "Post-quantum key exchange"; }) : [];
    var items = steps.filter(function (x) { return x.when !== "plan"; })
      .concat(fixes.map(function (f) { return { when: "security", title: f.title, text: f.text, url: "" }; }))
      .concat(steps.filter(function (x) { return x.when === "plan"; }));
    if (!steps.some(function (x) { return x.when === "now"; }) && lastPq === "A") {
      var li0 = el("li", "pqstep done"); li0.appendChild(el("span", "pqwhen", "Done"));
      var t0 = el("div"); t0.appendChild(el("strong", "", "Post-quantum key exchange is on everywhere tested")); t0.appendChild(el("span", "", "Nothing urgent for post-quantum. Keep it that way when servers or providers change, and retest after each change."));
      li0.appendChild(t0); ol.appendChild(li0);
    }
    items.forEach(function (x) {
      var li = el("li", "pqstep " + x.when);
      li.appendChild(el("span", "pqwhen", x.when === "now" ? "Now" : x.when === "next" ? "Next" : x.when === "security" ? "Security" : "Later"));
      var t = el("div"); t.appendChild(el("strong", "", x.title)); t.appendChild(el("span", "", x.text));
      if (safeUrl(x.url) !== "#") { var a = el("a", "plink", "Source"); a.href = safeUrl(x.url); a.target = "_blank"; a.rel = "noopener noreferrer"; t.appendChild(a); }
      li.appendChild(t); ol.appendChild(li);
    });
    var more = $("pqStepsMore"), extra = Array.prototype.slice.call(ol.children, 3);
    extra.forEach(function (li) { li.hidden = true; });
    if (more) {
      more.hidden = !extra.length;
      more.textContent = "Show " + extra.length + " more step" + (extra.length === 1 ? "" : "s");
      more.onclick = function () { extra.forEach(function (li) { li.hidden = false; }); more.hidden = true; };
    }
    sec.hidden = !ol.children.length;
  }
  var trackerData = null, trackerAsked = false;
  function drawBenchmark(st) {
    var box = $("pqBench"); if (!box) return;
    if (!trackerAsked) {
      trackerAsked = true;
      fetch("data/pq-tracker.json", { cache: "no-cache" }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; })
        .then(function (d) { trackerData = d; safe(function () { drawBenchmark(lastPlan); }); });
      return;
    }
    clear(box);
    var bm = P.benchmark(trackerData, current.domain), sec = $("pqBenchSec");
    if (!bm) { sec.hidden = true; return; }
    var mainRow = st && mainRowOf(st);
    stat("pqBenchStat", Math.round(100 * bm.overall.pq / bm.overall.tested) + "% of " + bm.overall.tested + " tracked", "");
    var you = mainRow ? (mainRow.pq && !mainRow.draft) : null;
    var pct = function (g) { return Math.round(100 * g.pq / g.tested); };
    box.appendChild(el("p", "pqbenchlead", (you === null ? "" : current.domain + "'s main site is " + (you ? "" : "not ") + "post-quantum. ") +
      pct(bm.overall) + "% of the " + bm.overall.tested + " organizations CyberView tracks are (week of " + bm.updated_at + ")" + (bm.mine ? "; " + current.domain + " is one of them, in " + bm.mine : "") + "."));
    var ul = el("ul", "pqbench");
    bm.groups.slice().sort(function (a, b2) { return pct(b2) - pct(a); }).forEach(function (g) {
      var li = el("li", g.name === bm.mine ? "mine" : "");
      li.appendChild(el("span", "pqbname", g.name));
      var bar = el("span", "pqbbar"), f = el("span", ""); f.style.width = pct(g) + "%"; bar.appendChild(f); li.appendChild(bar);
      li.appendChild(el("span", "pqbval", pct(g) + "% of " + g.tested));
      ul.appendChild(li);
    });
    box.appendChild(ul);
    sec.hidden = false;
  }
  function drawDeadlines() {
    var region = $("pqRegion") ? $("pqRegion").value : "ca", r = P.REGIONS[region] || P.REGIONS.ca, ol = $("pqDead");
    if (!ol) return;
    clear(ol);
    P.deadlines(region, Date.now()).forEach(function (d) {
      var li = el("li", "pqdl" + (d.past ? " past" : d.days < 3 * 365 ? " soon" : ""));
      li.appendChild(el("span", "pqdldate", d.date.slice(0, 4) === d.date.slice(0, 4) && /-12-31$/.test(d.date) ? "End of " + d.date.slice(0, 4) : d.date));
      li.appendChild(el("span", "pqdlwhat", d.what));
      li.appendChild(el("span", "pqdlleft", d.past ? "passed" : d.days > 730 ? Math.round(d.days / 365.25 * 10) / 10 + " years left" : d.days + " days left"));
      ol.appendChild(li);
    });
    var nx = P.deadlines(region, Date.now()).filter(function (d) { return !d.past; })[0];
    stat("pqDeadStat", r.name.replace(/ \(.*\)$/, "") + (nx ? " · next in " + (nx.days > 730 ? Math.round(nx.days / 365.25 * 10) / 10 + " years" : nx.days + " days") : ""), nx && nx.days < 3 * 365 ? "warn" : "");
    var src = $("pqDeadSrc"); clear(src);
    src.appendChild(el("span", "", "Source: "));
    var a = el("a", "", r.by); a.href = safeUrl(r.url); a.target = "_blank"; a.rel = "noopener noreferrer"; src.appendChild(a);
  }
  function drawMosca() {
    var ul = $("pqMosca"); if (!ul) return;
    var m = P.mosca($("pqShelf").value, $("pqMig").value, new Date().getUTCFullYear());
    clear(ul);
    ul.appendChild(el("li", "pqmline", "Traffic sent until your migration is done (about " + m.migrated_by + ") must stay secret until " + m.exposed_until + "."));
    m.scenarios.forEach(function (s) {
      ul.appendChild(el("li", "pqmline " + (s.at_risk ? "risk" : "ok"),
        "If a quantum computer able to break today's key exchange arrives by " + s.year + " (experts put the chance of that within " + s.years + " years at " + s.chance + "): " +
        (s.at_risk ? "traffic recorded today could be read " + (-s.margin) + " year" + (s.margin === -1 ? "" : "s") + " before it stops mattering. Move sooner, or shorten what must stay secret." : "you finish with " + s.margin + " year" + (s.margin === 1 ? "" : "s") + " to spare.")));
    });
    var risky = m.scenarios.filter(function (x) { return x.at_risk; }).length;
    stat("pqMoscaStat", risky === m.scenarios.length ? "at risk" : risky ? "at risk if early" : "on track", risky === m.scenarios.length ? "bad" : risky ? "warn" : "good");
    var src = $("pqMoscaSrc"); clear(src);
    src.appendChild(el("span", "", "Mosca's rule: if the years data must stay secret plus the years migration takes exceed the years until a quantum computer exists, recorded data is at risk. Expert ranges: "));
    var a = el("a", "", P.CRQC_SOURCE.by); a.href = safeUrl(P.CRQC_SOURCE.url); a.target = "_blank"; a.rel = "noopener noreferrer"; src.appendChild(a);
    src.appendChild(el("span", "", ". Nobody knows the date; plan for the range."));
  }
  function downloadCbom() {
    var st = lastPlan; if (!st || !current) return;
    var id = (window.crypto && crypto.randomUUID) ? crypto.randomUUID() : "00000000-0000-4000-8000-000000000000";
    var bom = P.cbom(current.domain, st.rows || [], st.probe, st.facts, id, new Date().toISOString().replace(/\.\d+Z$/, "Z"));
    var url = URL.createObjectURL(new Blob([JSON.stringify(bom, null, 2)], { type: "application/vnd.cyclonedx+json" })), a = el("a");
    a.href = blobUrl(url); a.download = "cbom-" + current.domain + "-" + new Date().toISOString().slice(0, 10) + ".cdx.json";
    document.body.appendChild(a); a.click(); document.body.removeChild(a);
    setTimeout(function () { URL.revokeObjectURL(url); }, 4000);
  }
  safe(function () {
    var r = $("pqRegion"); if (r) r.addEventListener("change", function () { safe(drawPlan); });
    ["pqShelf", "pqMig"].forEach(function (id) { var n = $(id); if (n) n.addEventListener("input", function () { safe(drawMosca); }); });
    var c = $("pqCbom"); if (c) c.addEventListener("click", function () { safe(downloadCbom); });
    var pr = $("pqPrint"); if (pr) pr.addEventListener("click", function () {
      if (!current) return;
      $("pqPrintHead").textContent = "CyberView post-quantum report: " + current.domain + ", " + new Date().toISOString().slice(0, 16).replace("T", " ") + " UTC";
      Array.prototype.forEach.call(document.querySelectorAll("#pqResult details"), function (d) { d.open = true; });
      try { window.print(); } catch (e) {}
    });
  });
  function getJson(u) {
    return fetch(u, { cache: "no-store", credentials: "omit" }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; });
  }
  // the overall score (pq-lib overall): drawn when the post-quantum grade and the checklist are both in, redrawn as more lands
  var lastPq = null, lastItems = null;
  function drawOverall() {
    var box = $("pqOverall");
    if (!box) return;
    var o = lastPq !== null && lastItems ? P.overall(lastPq, lastItems) : null;
    lastOverall = o;
    if (!o) { box.hidden = true; return; }
    $("pqOverallGrade").textContent = o.letter; $("pqOverallGrade").className = "minigrade g-" + o.letter.toLowerCase();
    $("pqOverallScore").textContent = o.score + " out of 100";
    box.hidden = false;
    if (lastPlan) { drawTodo(); drawStats(); }
  }
  function renderPosture(p, names) {
    var list = $("pqPostureList"), sec = $("pqPosture"), items = P.posture(p), ex = P.exposure(names);
    if (ex) items.unshift(ex);
    var tk = P.takeover(names);
    if (tk) items.unshift(tk);
    clear(list);
    if (!items.length) { sec.hidden = true; return; }
    var good = items.filter(function (x) { return x.state === "good"; }).length, scored = items.filter(function (x) { return x.state !== "info"; }).length;
    stat("pqPostureSum", good + " of " + scored + " in place", scored && good === scored ? "good" : good / Math.max(1, scored) >= 0.6 ? "warn" : "bad");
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
}, function () {
  // the engine did not load (a very old browser, or a failed download): say so where the form would be
  var out = document.getElementById("pqOut"), chip = document.getElementById("pqMine");
  if (out) { out.textContent = "The check could not start: its engine (WebAssembly) did not load. Reload the page, or use an up-to-date browser."; out.className = "appmsg bad"; }
  if (chip) chip.textContent = "Your connection: this check could not start in this browser.";
});
