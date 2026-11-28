// CyberView workbench: the matching and scoring rules, kept apart from the page so unit tests can run them in Node.
// Everything here runs in the visitor's browser; an inventory is never sent anywhere.
(function (root) {
  "use strict";
  var L = {};
  var MAX_ITEMS = 5000;
  function txt(v, n) { return String(v == null ? "" : v).replace(/[\u0000-\u001f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, n || 120); }
  function norm(s) { return String(s || "").toLowerCase().replace(/[^a-z0-9]+/g, " ").trim(); }
  function isVer(s) { return String(s).length <= 40 && /^v?\d+(?:[.\-_+~:][A-Za-z0-9]+)*$/i.test(s) && /\d/.test(s); }   // separators and parts never overlap: no catastrophic backtracking
  L.norm = norm;

  /* ---- versions ---- */
  // Compare dotted versions piece by piece: numbers as numbers, letters as text; a missing piece counts as 0 (7.2 == 7.2.0).
  function parts(v) { return String(v || "").toLowerCase().replace(/^v/, "").split(/[.\-_+~:]/).reduce(function (a, p) { return a.concat(p.match(/\d+|[a-z]+/g) || []); }, []); }
  L.cmp = function (a, b) {
    var x = parts(a), y = parts(b), n = Math.max(x.length, y.length);
    for (var i = 0; i < n; i++) {
      var p = x[i], q = y[i];
      if (p === undefined) p = "0"; if (q === undefined) q = "0";
      var pn = /^\d+$/.test(p), qn = /^\d+$/.test(q);
      if (pn && qn) { var d = parseInt(p, 10) - parseInt(q, 10); if (d) return d < 0 ? -1 : 1; }
      else if (pn !== qn) return pn ? 1 : -1;          // 7.2.1 is later than 7.2.rc
      else if (p !== q) return p < q ? -1 : 1;
    }
    return 0;
  };
  // Is version v inside one affected range? Returns true, false, or null when the range cannot be judged.
  L.inRange = function (v, r) {
    if (!v) return null;
    if (r.exact) return L.cmp(v, r.exact) === 0;
    if (!r.from && !r.to) return true;                 // every version is listed as vulnerable
    if (r.from) { var c = L.cmp(v, r.from); if (c < 0 || (c === 0 && !r.from_incl)) return false; }
    if (r.to) { var d = L.cmp(v, r.to); if (d > 0 || (d === 0 && !r.to_incl)) return false; }
    return true;
  };

  /* ---- names ---- */
  var GENERIC = { server: 1, client: 1, manager: 1, core: 1, enterprise: 1, security: 1, cloud: 1, connect: 1, gateway: 1, office: 1, desktop: 1, agent: 1, platform: 1, suite: 1, center: 1, service: 1, services: 1, firmware: 1, software: 1, edge: 1, access: 1, one: 1, pro: 1 };
  // Does an inventory name refer to this vendor/product? Every word of the product must be in the name;
  // a short or generic product word ("server", "edge") also needs the vendor in the name.
  L.nameHit = function (name, vendor, product) {
    var n = " " + norm(name) + " ", pv = norm(product), vv = norm(vendor);
    if (!pv || n.length < 4) return false;
    var words = pv.split(" "), all = words.every(function (w) { return n.indexOf(" " + w + " ") >= 0; });
    if (!all && n.replace(/ /g, "").indexOf(pv.replace(/ /g, "")) < 0) return false;
    if (!all && pv.replace(/ /g, "").length < 5) return false;
    var hasVendor = !!vv && vv.split(" ").some(function (w) { return w.length > 2 && n.indexOf(" " + w + " ") >= 0; });
    var weak = pv.replace(/ /g, "").length < 5 || words.every(function (w) { return GENERIC[w] || /^\d+$/.test(w); });
    return weak ? hasVendor : true;
  };

  /* ---- inventory import ---- */
  function csvRows(text) {
    var rows = [], row = [], cur = "", q = false, sep = (text.split("\n")[0].match(/\t/g) || []).length > (text.split("\n")[0].match(/,/g) || []).length ? "\t" : (text.split("\n")[0].indexOf(";") >= 0 && text.split("\n")[0].indexOf(",") < 0 ? ";" : ",");
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
      else if (c === '"') q = true;
      else if (c === sep) { row.push(cur); cur = ""; }
      else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cur); cur = ""; if (row.some(function (x) { return x.trim(); })) rows.push(row); row = []; if (rows.length > MAX_ITEMS + 1) break; }
      else cur += c;
    }
    row.push(cur); if (row.some(function (x) { return x.trim(); })) rows.push(row);
    return rows;
  }
  function col(head, re) { for (var i = 0; i < head.length; i++) if (re.test(head[i])) return i; return -1; }
  function add(out, name, version, vendor, count) {
    name = txt(name, 120); version = txt(version, 40).replace(/^v(?=\d)/i, ""); vendor = txt(vendor, 80);
    if (name.length < 2 || /^(name|product|software|n\/a|unknown|null|none)$/i.test(name)) return;
    if (version && !isVer(version)) { var m = version.match(/\d+(\.\w+)+/); version = m ? m[0] : ""; }
    out.push({ name: name, vendor: vendor, version: version, count: Math.max(1, Math.min(1e6, Math.round(+count) || 1)) });
  }
  // Accepts: CycloneDX JSON (components), SPDX JSON (packages), CSV or TSV with a header (name/product/software,
  // version, vendor/publisher, count/devices), or plain lines such as "FortiOS 7.2.4" or "Google Chrome, 126.0.6478.61".
  L.parseInventory = function (fileName, text) {
    var out = [], kind = "list";
    text = String(text || "").slice(0, 8e6).replace(/^﻿/, "");
    var t = text.trim();
    if (t[0] === "{" || t[0] === "[") {
      try {
        var j = JSON.parse(t);
        var walk = function (cs) { (Array.isArray(cs) ? cs : []).forEach(function (c) { if (!c || typeof c !== "object" || out.length >= MAX_ITEMS) return; add(out, c.name, c.version, c.publisher || (c.supplier && c.supplier.name) || c.group, 1); walk(c.components); }); };
        if (j && Array.isArray(j.components)) { kind = "CycloneDX"; walk(j.components); }
        else if (j && Array.isArray(j.packages)) { kind = "SPDX"; j.packages.slice(0, MAX_ITEMS).forEach(function (p) { if (p) add(out, p.name, p.versionInfo, String(p.supplier || "").replace(/^(Organization|Person):\s*/i, "").replace(/NOASSERTION/i, ""), 1); }); }
        else if (Array.isArray(j)) { kind = "JSON list"; j.slice(0, MAX_ITEMS).forEach(function (p) { if (p && typeof p === "object") add(out, p.name || p.product || p.software || p.displayName, p.version || p.displayVersion, p.vendor || p.publisher, p.count || p.devices); else if (typeof p === "string") line(p); }); }
      } catch (e) { kind = "unreadable JSON"; }
    } else {
      var rows = csvRows(text), head = (rows[0] || []).map(function (h) { return norm(h); });
      var ni = col(head, /^(name|product|product name|software|software name|application|app|display ?name|title|package|component)$/), vi = col(head, /version/), pi = col(head, /^(vendor|publisher|manufacturer|supplier|company)$/), ci = col(head, /^(count|devices|device count|installs|install count|installations|hosts|quantity|qty|endpoints)$/);
      if (rows.length > 1 && ni >= 0) { kind = "table"; rows.slice(1, MAX_ITEMS + 1).forEach(function (r) { add(out, r[ni], vi >= 0 ? r[vi] : "", pi >= 0 ? r[pi] : "", ci >= 0 ? r[ci] : 1); }); }
      else text.split(/\r?\n/).slice(0, MAX_ITEMS).forEach(line);
    }
    function line(s) {
      s = txt(s, 200).replace(/^[-*•]\s*/, ""); if (!s || s[0] === "#") return;
      var p = s.split(/\s*[,;|\t]\s*/), name = p[0], version = "", count = 1;
      var w = name.split(" "), last = w[w.length - 1];
      if (w.length > 1 && isVer(last)) { version = last; name = w.slice(0, -1).join(" "); }
      // further fields: a dotted value is the version, a bare whole number after a version is the device count
      p.slice(1, 4).forEach(function (x) { if (!version && isVer(x)) version = x; else if (/^\d{1,7}$/.test(x)) count = x; });
      add(out, name, version, "", count);
    }
    // merge repeats of the same product and version
    var m = {}, list = [];
    out.forEach(function (x) { var k = norm(x.vendor + " " + x.name) + "|" + x.version; if (m[k]) m[k].count += x.count; else { m[k] = x; list.push(x); } });
    return { kind: kind, items: list.slice(0, MAX_ITEMS) };
  };

  /* ---- matching one flaw against the inventory ---- */
  // flaw: { vendor, product, affected: [ranges] }  ->  { state, items, fixed }
  //   affected  a version you run is inside a vulnerable range
  //   check     you run the product but the version is missing, or NVD has no ranges for it yet
  //   clear     you run the product and every version you listed is outside the ranges
  //   none      nothing in your list matches
  L.match = function (flaw, inv) {
    var ranges = Array.isArray(flaw.affected) ? flaw.affected : [], hit = [], fixed = {};
    (inv || []).forEach(function (it) {
      var full = (it.vendor ? it.vendor + " " : "") + it.name, mine = ranges.filter(function (r) { return L.nameHit(full, r.vendor, r.product); });
      var byName = mine.length > 0 || L.nameHit(full, flaw.vendor, flaw.product);
      if (!byName) return;
      var st = "check";
      if (it.version && mine.length) {
        var res = mine.map(function (r) { return L.inRange(it.version, r); });
        st = res.indexOf(true) >= 0 ? "affected" : res.every(function (x) { return x === false; }) ? "clear" : "check";
      }
      mine.forEach(function (r) { if (r.to && !r.to_incl && (!it.version || L.inRange(it.version, r) !== false)) fixed[r.to] = 1; });
      hit.push({ name: it.name, version: it.version, count: it.count, state: st });
    });
    if (!hit.length) return { state: "none", items: [], fixed: [] };
    var state = hit.some(function (h) { return h.state === "affected"; }) ? "affected" : hit.some(function (h) { return h.state === "check"; }) ? "check" : "clear";
    return { state: state, items: hit.slice(0, 20), fixed: Object.keys(fixed).sort(L.cmp).slice(-4) };
  };
  /* one affected range from data, checked (shared by the Vulnerabilities page and the downloadable scanner) */
  L.cleanRange = function (r) {
    var str = function (x, n) { return typeof x === "string" ? x.slice(0, n) : ""; };
    if (!r || typeof r !== "object" || !str(r.product, 60)) return null;
    var v = function (x) { x = str(x, 40); return /^[\w.+\-~:]+$/.test(x) ? x : ""; };
    return { vendor: str(r.vendor, 60), product: str(r.product, 60), from: v(r.from), from_incl: r.from_incl === true, to: v(r.to), to_incl: r.to_incl === true, exact: v(r.exact) };
  };
  /* one flaw against a software list, as the page and the scanner both judge it: version ranges first; a name-only range
     (flaws not yet in NVD's range data, marked nameOnly) can only say "you run this product" */
  L.matchFlaw = function (f, inv) {
    if (!inv || !inv.length) return null;
    var all = Array.isArray(f.affected) ? f.affected : [], real = all.filter(function (r) { return !r.nameOnly; });
    var m = L.match({ vendor: f.vendor, product: f.product, affected: real }, inv);
    if (m.state === "none" && real.length < all.length) {
      var hits = inv.filter(function (it) { return all.some(function (r) { return L.nameHit((it.vendor ? it.vendor + " " : "") + it.name, r.vendor, r.product); }); });
      if (hits.length) m = { state: "check", items: hits.slice(0, 20).map(function (it) { return { name: it.name, version: it.version, count: it.count, state: "check" }; }), fixed: [] };
    }
    return m;
  };
  // "fixed in" versions for a flaw when no inventory is loaded: the upper ends of its ranges
  L.fixedIn = function (flaw) {
    var f = {}; (flaw.affected || []).forEach(function (r) { if (r.to && !r.to_incl) f[(r.product || "") + " " + r.to] = 1; });
    return Object.keys(f).slice(0, 8);
  };

  /* ---- patch queue rank (points, 0 to 100) for the Known exploited view; every point is listed so the ranking can be checked.
     It only orders the queue: it is not the CyberView rating (cvedb-lib.js L.score, CVSS adjusted for exploitation) ---- */
  var EDGE = /vpn|firewall|gateway|fortios|fortigate|pan-os|globalprotect|ivanti|pulse|citrix|netscaler|adc\b|big-ip|sonicwall|sma\b|exchange|outlook web|sharepoint|confluence|jira|gitlab|jenkins|moveit|goanywhere|file transfer|web ?server|nginx|apache|tomcat|iis\b|router|access point|load balancer|proxy|remote (desktop|access|support)|screenconnect|connect secure|mail|zimbra|roundcube|wordpress|plugin|cms|vcenter|esxi|edge ?gateway|asa\b|firepower|ios xe|junos|check ?point|sophos|zyxel|d-link|tp-link|qnap|synology|nas\b/i;
  L.score = function (f, m, today) {
    var pts = [], add = function (n, why) { if (n > 0) pts.push([Math.round(n), why]); };
    if (f.kev) add(35, "Known exploited (CISA)"); else if (f.severity >= 3) add(15, "Rated high severity");
    if (f.ransomware) add(10, "Used by ransomware groups");
    if (typeof f.epss === "number") add(15 * f.epss, "EPSS " + Math.round(f.epss * 100) + "% chance of exploitation in 30 days");
    if (f.exploit_public) add(5, "Public exploit code");
    else if (f.repos > 0) add(3, f.repos + " public GitHub repositor" + (f.repos === 1 ? "y names" : "ies name") + " this CVE (possible exploit code)");
    if (f.exposure === "internet") add(10, "Internet-facing (from the advisory)");
    else if (!f.exposure && f.av !== "L" && f.av !== "P" && EDGE.test((f.vendor || "") + " " + (f.product || "") + " " + (f.name || ""))) add(10, "Likely internet-facing (by product keyword)");
    if (f.due) { var left = Math.round((Date.parse(f.due + "T12:00:00Z") - Date.parse(today + "T12:00:00Z")) / 864e5); if (left < 0) add(5, "Federal deadline passed"); else if (left <= 7) add(3, "Federal deadline within 7 days"); }
    if (m && m.state === "affected") add(20, "You run an affected version");
    else if (m && m.state === "check") add(10, "You run this product (version to check)");
    var total = Math.min(100, pts.reduce(function (s, p) { return s + p[0]; }, 0));
    return { total: total, points: pts };
  };
  /* ==== product names: W.normName and friends (match schema 3.3) ====================================================
     ONE implementation, used by the product dictionary build (scripts/products.mjs, run in Node through vm) and by the
     browser when it resolves a visitor's list, so the two can never disagree. Pure: no state is kept between calls.
       L.normVendor(vendor, table, product)  steps 1-4 -> vendor key ("Red Hat, Inc." -> "redhat")
       L.splitName(product, {vendor, vendors, editions})  steps 1-2 and 5-8 -> {key, version, release, build, update,
                                             platforms, distro, lang, edition}
       L.normName(product, opts)             splitName(...).key
       L.aliasKey(split)                     the key with its release kept ("windows_10_22h2"), as the alias index stores it
     `vendors` / `table` is config/match/vendors.json ({aliases, by_product}); without it only the built-in rules apply. */
  var NAME_MAX = 200;
  var LEGAL = { inc: 1, corp: 1, corporation: 1, co: 1, ltd: 1, limited: 1, llc: 1, gmbh: 1, ag: 1, sa: 1, bv: 1, nv: 1, plc: 1, pty: 1, srl: 1, oy: 1, ab: 1, kk: 1,
    se: 1, kg: 1, spa: 1, sro: 1, as: 1, asa: 1, ltda: 1, pte: 1, bhd: 1, sdn: 1, incorporated: 1, lp: 1 };
  var LANGS = { "en-us": 1, "en-gb": 1, "fr-fr": 1, "de-de": 1, "es-es": 1, "it-it": 1, "ja-jp": 1, "zh-cn": 1, "zh-tw": 1, "ko-kr": 1, "pt-br": 1, "ru-ru": 1, "nl-nl": 1 };
  var LANG_WORDS = "english|german|french|japanese|chinese|spanish|italian|korean|portuguese|russian|dutch|multilingual";
  var OS_WORDS = { windows: "windows", linux: "linux", macos: "macos", "mac os x": "macos", "mac os": "macos", "os x": "macos", mac: "macos", android: "android", ios: "ios", iphone: "ios", ipad: "ios", ipados: "ios" };
  function fold(s) {   // steps 1 and 2 (marks first: NFKD would turn the trademark sign into the letters "tm")
    return String(s == null ? "" : s).slice(0, 4 * NAME_MAX).replace(/[\u00ae\u2122\u00a9]/g, " ").normalize("NFKD")
      .replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/\((?:r|tm|c)\)/g, " ").replace(/\\(.)/g, "$1");
  }
  function words(s) { return s.replace(/[^a-z0-9]+/g, " ").trim().split(" ").filter(Boolean); }
  // steps 1-3: the vendor's words, legal forms and a leading "the" removed
  function vendorWords(v) {
    var w = fold(v).replace(/[,()]/g, " ").split(/\s+/).filter(Boolean);
    while (w.length > 1 && LEGAL[w[w.length - 1].replace(/[.\/]/g, "")]) w.pop();
    // "s.a." / "s. a." / "co., ltd." split into pieces: drop trailing pieces that join into a legal form
    for (var k = 3; k >= 2; k--) if (w.length > k && LEGAL[w.slice(-k).join("").replace(/[.\/]/g, "")]) { w = w.slice(0, -k); while (w.length > 1 && LEGAL[w[w.length - 1].replace(/[.\/]/g, "")]) w.pop(); }
    if (w.length > 1 && w[0] === "the") w.shift();
    return words(w.join(" "));
  }
  L.normVendor = function (v, table, product) {
    var w = vendorWords(v), phrase = w.join(" "), t = table && table.aliases || {}, key = Object.prototype.hasOwnProperty.call(t, phrase) ? String(t[phrase]) : w.join("");
    var byp = table && Array.isArray(table.by_product) ? table.by_product : [];
    if (product) { var first = words(fold(product))[0] || ""; for (var i = 0; i < byp.length; i++) if (byp[i] && byp[i].vendor === key && byp[i].product_prefix === first) key = String(byp[i].to); }
    return key.slice(0, 80);
  };
  L.splitName = function (product, o) {
    o = o || {};
    var out = { key: "", version: "", release: "", build: "", update: "", platforms: [], distro: null, lang: "", edition: "" };
    var s = " " + fold(product).replace(/_/g, " ") + " ", plat = {}, m;
    var cut = function (re, fn) { s = s.replace(re, function () { fn.apply(null, arguments); return " "; }); };
    // step 5: platforms, languages, builds, updates, releases, versions and editions move into fields
    s = s.replace(/\bx86[ -]64\b/g, " x64 ").replace(/\bamd64\b/g, " x64 ").replace(/\baarch64\b/g, " arm64 ");
    cut(/\bfor (x64|x86|arm64|arm|32-bit|64-bit|itanium)[- ]based systems\b/g, function (a, p) { plat[p === "32-bit" ? "x86" : p === "64-bit" ? "x64" : p] = 1; });
    cut(/\bfor (32|64)-bit systems\b/g, function (a, b) { plat[b === "32" ? "x86" : "x64"] = 1; });
    cut(/\(?\b(32|64)[- ]bit\b\)?/g, function (a, b) { plat[b === "32" ? "x86" : "x64"] = 1; });
    cut(/\((x64|x86|arm64|arm)\)/g, function (a, p) { plat[p] = 1; });
    cut(/ (x64|x86|arm64|i386|i686)(?= )/g, function (a, p) { plat[p === "i386" || p === "i686" ? "x86" : p] = 1; });
    cut(/\bfor (?:rhel|red hat enterprise linux)(?: (\d+(?:\.\d+)?))?\b/g, function (a, r) { out.distro = { name: "rhel", release: r || "" }; });
    cut(/\bfor (windows|linux|macos|mac os x|mac os|os x|mac|android|ios|iphone|ipad|ipados)\b/g, function (a, p) { plat[OS_WORDS[p]] = 1; });
    cut(new RegExp("\\((?:" + LANG_WORDS + ")\\)", "g"), function () { if (!out.lang) out.lang = "lang"; });
    s = s.replace(/ ([a-z]{2}-[a-z]{2})(?= )/g, function (a, l) { if (LANGS[l]) { out.lang = l; return " "; } return a; });
    if (out.lang === "lang") out.lang = "";
    cut(/\(server core installation\)/g, function () { out.edition = out.edition || "server core"; });
    cut(/\(?\bbuild (\d[\w.]*)\)?/g, function (a, b) { if (!out.build) out.build = b; });
    cut(/\bservice pack (\d+)\b/g, function (a, n) { out.update = "sp" + n; });
    cut(/ sp ?(\d+)(?= )/g, function (a, n) { out.update = "sp" + n; });
    cut(/\bupdate (\d+)\b/g, function (a, n) { out.update = "update " + n; });
    cut(/\b(?:version|ver\.?) (v?\d[\w.\-]*)/g, function (a, x) { x = x.replace(/^v/, ""); if (/^\d{2}h\d$|^\d{4}$/.test(x)) out.release = out.release || x; else out.version = out.version || x; });
    cut(/ v (\d+(?:\.\d+)+)(?= )/g, function (a, x) { out.version = out.version || x; });
    cut(/ (\d{2}h[12])(?= )/g, function (a, r) { out.release = out.release || r; });
    var ed = Array.isArray(o.editions) ? o.editions : [];
    for (var e = 0; e < ed.length; e++) { var ew = words(fold(ed[e])).join(" "); if (ew) cut(new RegExp(" " + ew.replace(/ /g, " ") + "(?= )", "g"), function () { out.edition = out.edition || ew; }); }
    var tok = s.split(/\s+/).filter(Boolean), keep = [];
    for (var i = 0; i < tok.length; i++) {
      var t = tok[i].replace(/^[(\[]+|[)\],;]+$/g, "");
      // a dotted version (6.17, v3.1.5, 9.8p1, 1.2.x) after the first word is a version, never part of the name
      if (i > 0 && /^v?\d+(?:\.\d+)+(?:[-.+~]?[a-z0-9]+)*$|^v?\d+(?:\.\d+)*\.[x*]$/.test(t)) { out.version = out.version || t.replace(/^v/, ""); continue; }
      if (i > 0 && /^v\d+$/.test(t)) { out.version = out.version || t.slice(1); continue; }
      if (t) keep.push(tok[i]);
    }
    // step 7: "asp.net" -> "aspdotnet", ".net" -> "dotnet", "c#" -> "csharp", "notepad++" -> "notepadplusplus", then
    // punctuation to single spaces
    var w = words(keep.join(" ").replace(/([a-z0-9])\.net\b/g, "$1dotnet").replace(/(^|[^a-z0-9])\.net\b/g, "$1dotnet").replace(/\+/g, "plus").replace(/#/g, "sharp"));
    // step 6: the vendor repeated at the start of the product is removed (never down to nothing)
    if (o.vendor) {
      // the longest run of leading words that is the vendor: its own words, its key run together, or a table alias
      var vw = vendorWords(o.vendor), vk = L.normVendor(o.vendor, o.vendors, product), n = 0;
      for (var j = Math.min(5, w.length - 1); j >= 1 && !n; j--) {
        var lead = w.slice(0, j);
        if (lead.join(" ") === vw.join(" ") || lead.join("") === vk || L.normVendor(lead.join(" "), o.vendors) === vk) n = j;
      }
      if (n) w = w.slice(n);
    }
    // step 8
    out.key = w.join("_").slice(0, NAME_MAX).replace(/_+$/, "");
    out.platforms = Object.keys(plat).sort();
    return out;
  };
  L.normName = function (product, o) { return L.splitName(product, o).key; };
  L.aliasKey = function (sp) { return sp && sp.key ? (sp.release ? sp.key + "_" + sp.release : sp.key) : ""; };
  /* ==== end of product names ==== */

  L.MAX_ITEMS = MAX_ITEMS;

  if (typeof module !== "undefined" && module.exports) module.exports = L; else root.CVWorkbench = L;
})(typeof window !== "undefined" ? window : this);
