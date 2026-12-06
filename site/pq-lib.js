// CyberView post-quantum check: the rules (which names and ports to test, the grade, the CSV), kept apart from the page so
// unit tests can run them in Node (tests/unit/pq-lib.test.mjs). Runs in the visitor's browser; nothing here is sent anywhere.
(function (root) {
  "use strict";
  var L = {};
  var BLOCKED = /(^|\.)(localhost|local|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)$/;
  var NAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
  L.SUBS = ["api", "app", "login", "auth", "sso", "my", "portal", "secure", "admin", "vpn", "mail"];
  L.WEB_PORTS = [8443, 853];
  L.MAIL_PORTS = [993, 995, 465];
  L.MAX_BULK = 25;

  /** A visitor's text -> a lowercase public hostname, or "" (same rule as the Worker's cleanHost). */
  L.clean = function (v) {
    var s = String(v == null ? "" : v).trim().toLowerCase();
    if (s.length > 300) return "";
    s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[\/?#]/)[0].replace(/\.$/, "");
    if (/[@:]/.test(s) || s.length > 253 || !NAME.test(s) || BLOCKED.test(s)) return "";
    return s;
  };

  /** The domain a check is about: the cleaned name without a leading "www.". */
  L.base = function (v) { var h = L.clean(v); return h.replace(/^www\.(?=[^.]+\.[^.]+)/, ""); };

  /** The 443 names to test for a domain: the domain, www, and (with subs) the common subdomains. A subdomain entered
   *  (shop.example.com) is treated as a domain of its own. */
  L.names = function (domain, subs) {
    var b = L.base(domain);
    if (!b) return [];
    var out = [b, "www." + b];
    if (subs) L.SUBS.forEach(function (s) { out.push(s + "." + b); });
    return out.filter(function (h, i) { return out.indexOf(h) === i && L.clean(h) === h; });
  };

  /** The extra ports to test once the 443 answers are in: admin/DoT ports on the domain and www when they exist, mail
   *  ports on mail.<domain> when it exists. */
  L.extraPorts = function (domain, rows) {
    var b = L.base(domain), out = [];
    function exists(h) { return rows.some(function (r) { return r.host === h && r.port === 443 && r.exists !== false; }); }
    [b, "www." + b].forEach(function (h) { if (exists(h)) L.WEB_PORTS.forEach(function (p) { out.push({ host: h, port: p }); }); });
    if (exists("mail." + b)) L.MAIL_PORTS.forEach(function (p) { out.push({ host: "mail." + b, port: p }); });
    return out;
  };

  /** Rows that answered the TLS test (a pq true or false). */
  function answered(rows) { return rows.filter(function (r) { return typeof r.pq === "boolean"; }); }

  /** The grade for a domain's rows: { letter, main, answered, pq, issues } where main is the domain's (else www's) 443 row.
   *  A: all post-quantum, no problems; B: all post-quantum, some problems; C: main yes, others not; D: main no, something
   *  else yes; F: none. letter "" when nothing answered. */
  L.grade = function (domain, rows) {
    var b = L.base(domain), a = answered(rows);
    var main = a.filter(function (r) { return r.host === b && r.port === 443; })[0] || a.filter(function (r) { return r.host === "www." + b && r.port === 443; })[0] || null;
    var yes = a.filter(function (r) { return r.pq; }).length, issues = a.filter(function (r) { return r.issues && r.issues.length; }).length;
    var letter = "";
    if (a.length) {
      if (yes === a.length) letter = issues ? "B" : "A";
      else if (main && main.pq) letter = "C";
      else if (yes) letter = "D";
      else letter = "F";
    }
    return { letter: letter, main: main, answered: a.length, pq: yes, issues: issues };
  };

  /** One plain sentence for a grade. */
  L.summary = function (domain, g) {
    var b = L.base(domain);
    if (!g.letter) return "No name on " + b + " answered a TLS 1.3 test on the names and ports tried.";
    var of = g.pq + " of " + g.answered + " name" + (g.answered === 1 ? "" : "s") + " and ports that answered";
    if (g.letter === "A") return "Everything on " + b + " that answered uses a post-quantum key exchange (" + of + ").";
    if (g.letter === "B") return "Everything on " + b + " is post-quantum, but " + g.issues + " answered with a handshake problem that can break connections (" + of + ").";
    if (g.letter === "C") return "The main site of " + b + " is post-quantum, but other names or ports are not (" + of + ").";
    if (g.letter === "D") return "The main site of " + b + " is not post-quantum, though something else on it is (" + of + ").";
    return "Nothing on " + b + " that answered is post-quantum (" + of + "). Traffic recorded today could be decrypted once a large quantum computer exists.";
  };

  /** Parse a pasted list: one domain per line (commas and spaces work too), cleaned, without duplicates, at most MAX_BULK. */
  L.parseList = function (text) {
    var out = [], bad = [];
    String(text || "").split(/[\s,;]+/).forEach(function (t) {
      if (!t) return;
      var b = L.base(t);
      if (!b) { if (bad.length < 10) bad.push(t.slice(0, 60)); return; }
      if (out.indexOf(b) < 0) out.push(b);
    });
    return { domains: out.slice(0, L.MAX_BULK), dropped: Math.max(0, out.length - L.MAX_BULK), bad: bad };
  };

  /** A CSV cell: quoted, quotes doubled, and a leading = + - @ neutralized so a spreadsheet never runs it as a formula. */
  function cell(v) { var s = String(v == null ? "" : v); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return '"' + s.replace(/"/g, '""') + '"'; }
  L.csv = function (rows) {
    var head = ["domain", "grade", "main_site_pq", "main_site_kex", "www_pq", "www_kex", "checked_at"];
    return [head.join(",")].concat(rows.map(function (r) { return [r.domain, r.grade, r.mainPq, r.mainKex, r.wwwPq, r.wwwKex, r.checkedAt].map(cell).join(","); })).join("\r\n") + "\r\n";
  };

  /** The share link's hash: #d=<domain>&s=<0|1>&p=<0|1>, and back. */
  L.toHash = function (domain, subs, ports) { return "#d=" + encodeURIComponent(L.base(domain)) + "&s=" + (subs ? 1 : 0) + "&p=" + (ports ? 1 : 0); };
  L.fromHash = function (hash) {
    var q = {};
    String(hash || "").replace(/^#/, "").split("&").forEach(function (kv) { var i = kv.indexOf("="); if (i > 0) { try { q[kv.slice(0, i)] = decodeURIComponent(kv.slice(i + 1)); } catch (e) {} } });
    var d = L.base(q.d || "");
    return d ? { domain: d, subs: q.s !== "0", ports: q.p === "1" } : null;
  };

  /** How a row is shown: { text, cls, note }. A failed test says why when the test said why. */
  L.label = function (row) {
    if (row.exists === false) return { text: "Not in DNS", cls: "none", note: "" };
    if (row.pq === true) return { text: "Yes", cls: "yes", note: "" };
    if (row.pq === false) return { text: "No", cls: "no", note: "" };
    var e = row.error, r = row.reason;
    if (e === "busy") return { text: "Busy", cls: "none", note: "Too many tests right now; Retest in a minute." };
    if (e === "not-configured") return { text: "Not checked", cls: "none", note: "" };
    if (r === "refused") return { text: "Port not open", cls: "none", note: "Nothing answers on this port." };
    if (r === "timeout") return { text: "Timed out", cls: "none", note: "No answer in time; it may block tests." };
    if (r === "dns") return { text: "Not in DNS", cls: "none", note: "" };
    if (r === "tls") return { text: "No TLS 1.3", cls: "no", note: "Answers, but not with TLS 1.3, so no post-quantum key exchange is possible." };
    return { text: "No TLS 1.3 answer", cls: "none", note: "Nothing answered a TLS 1.3 test here: the port may be closed or the service may block tests." };
  };

  /** Should a failed test be tried once more? (busy, or no answer that gave no reason) */
  L.retryable = function (row) { return row && (row.error === "busy" || (row.error === "unreachable" && row.reason !== "refused" && row.reason !== "dns")); };

  /** Merge the separate Mozilla Observatory answer (/api/pq/headers) into the posture facts: its grade always, and its HSTS
      reading only when CyberView's own HTTPS request was refused, marked as Mozilla's. Returns a new object. */
  L.withHeaders = function (p, h) {
    if (!p || typeof p !== "object") return p;
    var o = h && typeof h === "object" && h.observatory && typeof h.observatory === "object" ? h.observatory : null, out = {}, k;
    for (k in p) if (Object.prototype.hasOwnProperty.call(p, k)) out[k] = p[k];
    if (!o) return out;
    out.observatory = o;
    if (p.https_unreadable === true && o.hsts !== undefined) {
      out.hsts = o.hsts && typeof o.hsts === "object" ? o.hsts : null;
      out.hsts_source = "observatory";
      var host = typeof o.destination === "string" ? (/^https:\/\/([^\/:?#]+)/i.exec(o.destination) || [])[1] : "";
      out.hsts_host = host ? L.clean(host) : null;
    }
    return out;
  };

  /** Pure: a Strict-Transport-Security header -> { max_age, subdomains, preload } or null. */
  L.parseHsts = function (h) {
    if (!h) return null;
    var m = /max-age\s*=\s*"?(\d+)/i.exec(String(h));
    return { max_age: m ? Math.min(Number(m[1]), 1e9) : 0, subdomains: /includesubdomains/i.test(h), preload: /preload/i.test(h) };
  };

  /** Merge the real-browser scan (/api/pq/browser) into the posture facts. Its HSTS reading is used when CyberView's own
      request did not read one; the scan is kept for its own checklist item. Returns a new object. */
  L.withBrowser = function (p, r) {
    if (!p || typeof p !== "object") return p;
    var b = r && typeof r === "object" && r.browser && typeof r.browser === "object" ? r.browser : null, out = {}, k;
    for (k in p) if (Object.prototype.hasOwnProperty.call(p, k)) out[k] = p[k];
    if (!b || b.on_domain !== true) return out;
    out.browser = b;
    if (b.challenged === true) return out;     // a challenge page is not the site: its headers prove nothing
    var hv = b.headers && typeof b.headers === "object" ? b.headers["strict-transport-security"] : "";
    if (!(p.hsts_source === "cyberview" && p.hsts)) {
      out.hsts = L.parseHsts(hv); out.hsts_source = "browser"; out.hsts_host = L.clean(b.final_host || "") || null;
    }
    return out;
  };

  var GRADE_POINTS = { A: 100, B: 80, C: 60, D: 35, F: 0 };
  // what to fix first: what an attacker uses soonest, then what protects visitors and mail
  var PRIORITY = ["takeover", "certs", "hsts", "dmarc", "spf", "spf-lookups", "browser", "redirect", "internal", "mta-sts", "caa", "dnssec", "rpki",
    "observatory", "security-txt", "preload", "dkim", "ns", "tls-rpt", "ipv6"];

  /** Pure: the post-quantum grade letter and the checklist -> { score 0-100, letter, fixes: up to 3 { title, text } }. */
  L.overall = function (pqLetter, items) {
    var scored = (items || []).filter(function (x) { return x && (x.state === "good" || x.state === "warn" || x.state === "bad"); });
    var post = scored.length ? scored.reduce(function (a, x) { return a + (x.state === "good" ? 1 : x.state === "warn" ? 0.5 : 0); }, 0) / scored.length : null;
    var pq = Object.prototype.hasOwnProperty.call(GRADE_POINTS, pqLetter) ? GRADE_POINTS[pqLetter] : null;
    if (post === null && pq === null) return null;
    var score = Math.round(pq === null ? post * 100 : post === null ? pq : 0.3 * pq + 0.7 * post * 100);
    var letter = score >= 90 ? "A" : score >= 80 ? "B" : score >= 65 ? "C" : score >= 50 ? "D" : "F";
    var rank = function (x) { var i = PRIORITY.indexOf(x.key); return (x.state === "bad" ? 0 : 100) + (i < 0 ? 50 : i); };
    var fixes = scored.filter(function (x) { return x.state !== "good"; }).sort(function (a, b) { return rank(a) - rank(b); })
      .map(function (x) { return { title: x.title, text: x.text }; });
    // post-quantum is the point of this tool: when the main site lacks it, it is the first fix, or second after a "bad" one
    if (pq !== null && pq < 60) fixes.splice(scored.some(function (x) { return x.state === "bad"; }) ? 1 : 0, 0,
      { title: "Post-quantum key exchange", text: "Turn on the hybrid X25519MLKEM768 key exchange on the main site (most CDNs and current web servers support it), so traffic recorded today cannot be decrypted later." });
    return { score: score, letter: letter, fixes: fixes.slice(0, 3) };
  };

  /** Domain security facts (workers/pq posture) -> checklist [{ key, title, state: good|warn|bad|info, text }]. */
  L.posture = function (p) {
    if (!p || typeof p !== "object") return [];
    var out = [], d = L.base(p.domain || "") || "this domain";
    function add(key, title, state, text) { out.push({ key: key, title: title, state: state, text: text }); }
    if (p.redirect_https === true) add("redirect", "HTTPS redirect", "good", "http://" + d + " sends visitors to https://.");
    else if (p.redirect_https === false) add("redirect", "HTTPS redirect", p.https ? "bad" : "info", p.https ? "http://" + d + " does not send visitors to https://, so a first visit can be read or changed on the way." : "Nothing answers on http:// or https:// at " + d + " itself.");
    var o = p.observatory && typeof p.observatory === "object" ? p.observatory : null;
    var when = o && typeof o.scanned_at === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(o.scanned_at) ? o.scanned_at.slice(0, 16).replace("T", " ") + " UTC" : "";
    var byMoz = " (read by Mozilla's HTTP Observatory" + (when ? ", scanned " + when : "") + ", because " + d + " did not complete an HTTPS connection with CyberView's checker)";
    var bw = p.browser && typeof p.browser === "object" ? p.browser : null;
    var bwhen = bw && typeof bw.scanned_at === "string" && /^\d{4}-\d\d-\d\dT\d\d:\d\d/.test(bw.scanned_at) ? bw.scanned_at.slice(0, 16).replace("T", " ") + " UTC" : "";
    if (p.hsts_source === "browser") {
      var bh = p.hsts, on3 = p.hsts_host && p.hsts_host !== p.domain ? " on " + L.clean(p.hsts_host) : "", byB = " (seen by a real browser through Cloudflare's URL Scanner" + (bwhen ? ", " + bwhen : "") + ")";
      if (bh && bh.max_age >= 15768000) add("hsts", "HSTS", "good", "Browsers are told to use HTTPS only" + on3 + ", for " + Math.round(bh.max_age / 86400) + " days" + (bh.subdomains ? ", subdomains too" : "") + (bh.preload ? ", and it asks to be preloaded" : "") + byB + ".");
      else if (bh && bh.max_age > 0) add("hsts", "HSTS", "warn", "HSTS is set" + on3 + " but short (" + Math.round(bh.max_age / 86400) + " days)" + byB + ".");
      else add("hsts", "HSTS", "bad", "No HSTS header" + on3 + byB + ": browsers may connect without encryption before being redirected.");
    } else if (p.https && p.https_unreadable === true && p.hsts_source === "observatory") {
      var mh = p.hsts, on2 = p.hsts_host && p.hsts_host !== p.domain ? " on " + L.clean(p.hsts_host) : "";
      if (mh && mh.max_age >= 15768000) add("hsts", "HSTS", "good", "Browsers are told to use HTTPS only" + on2 + ", for " + Math.round(mh.max_age / 86400) + " days" + byMoz + ".");
      else if (mh && mh.max_age > 0) add("hsts", "HSTS", "warn", "HSTS is set" + on2 + " but short (" + Math.round(mh.max_age / 86400) + " days)" + byMoz + ".");
      else add("hsts", "HSTS", "bad", "No HSTS header" + on2 + byMoz + ": browsers may connect without encryption before being redirected.");
    } else if (p.https && p.https_unreadable === true) {
      add("hsts", "HSTS", "info", "Could not be read: " + d + " did not complete an HTTPS connection with CyberView's checker, so its HTTPS headers and security.txt are unknown, not missing.");
    } else if (p.https) {
      var h = p.hsts;
      var on = p.hsts_host && p.hsts_host !== p.domain ? " (set on " + L.clean(p.hsts_host) + ", where " + d + " sends visitors)" : "";
      if (h && h.max_age >= 15768000) add("hsts", "HSTS", "good", "Browsers are told to use HTTPS only" + on + ", for " + Math.round(h.max_age / 86400) + " days" + (h.subdomains ? ", subdomains too" : "") + (h.preload ? ", and it asks to be preloaded" : "") + ".");
      else if (h && h.max_age > 0) add("hsts", "HSTS", "warn", "HSTS is set" + on + " but short (" + Math.round(h.max_age / 86400) + " days); six months or more is recommended.");
      else add("hsts", "HSTS", "bad", "No HSTS header: browsers may connect without encryption before being redirected.");
    }
    if (typeof p.hsts_preload_list === "string") {
      var st = p.hsts_preload_list;
      if (st === "preloaded") add("preload", "HSTS preload list", "good", d + " is on the HTTPS-only list built into Chrome, Firefox, Safari and Edge, so even a first visit uses HTTPS.");
      else if (st === "pending") add("preload", "HSTS preload list", "info", d + " is waiting to be added to the HTTPS-only list built into browsers.");
      else add("preload", "HSTS preload list", "info", d + " is not on the HTTPS-only list built into browsers (hstspreload.org), so a first visit can still start over plain HTTP.");
    }
    if (p.certs && typeof p.certs === "object" && Number.isFinite(p.certs.count)) {
      // judged on the newest certificate: an older one running out is normal once its replacement is issued
      var c = p.certs, newest = c.newest_not_after ? Date.parse(c.newest_not_after) : NaN, days = Number.isFinite(newest) ? Math.floor((newest - Date.now()) / 86400000) : null;
      var iss = Array.isArray(c.issuers) && c.issuers.length ? " Issued by " + c.issuers.slice(0, 3).map(String).join(", ") + "." : "";
      if (!c.count) add("certs", "Certificates", "warn", "No unexpired certificate for " + d + " is listed in public certificate logs.");
      else if (days !== null && days < 14) add("certs", "Certificates", "bad", "The newest certificate naming " + d + " expires in " + Math.max(0, days) + " day" + (days === 1 ? "" : "s") + " (" + c.newest_not_after.slice(0, 10) + ") and no replacement is in the public logs yet." + iss);
      else add("certs", "Certificates", days !== null && days < 30 ? "warn" : "good", c.count + " unexpired certificate" + (c.count === 1 ? "" : "s") + " naming " + d + " in public logs; the newest runs to " + String(c.newest_not_after || "").slice(0, 10) + "." + iss);
    }
    if (p.ns && typeof p.ns === "object" && Number.isFinite(p.ns.count) && p.ns.count > 0) {
      var prov = Array.isArray(p.ns.providers) ? p.ns.providers.map(function (x) { return String(x).replace(/[^a-z0-9.-]/gi, ""); }) : [];
      var fam = prov.map(function (x) { return x.split(".")[0]; }).filter(function (x, i, a) { return a.indexOf(x) === i; });
      if (p.ns.count < 2) add("ns", "Name servers", "bad", d + " has only one name server: if it fails, the domain disappears from the internet.");
      else if (fam.length < 2) add("ns", "Name servers", "info", p.ns.count + " name servers, all with one provider (" + prov.slice(0, 2).join(", ") + "): an outage there takes " + d + " offline.");
      else add("ns", "Name servers", "good", p.ns.count + " name servers across " + fam.length + " providers (" + prov.slice(0, 3).join(", ") + ").");
    }
    if (p.routing && typeof p.routing === "object" && Number.isFinite(p.routing.asn)) {
      var rt = p.routing, who = "AS" + rt.asn + (rt.holder ? " (" + String(rt.holder).slice(0, 60) + ")" : ""), pre2 = String(rt.prefix || "").replace(/[^0-9./]/g, "");
      if (rt.rpki === "valid") add("rpki", "Route signing (RPKI)", "good", d + " is announced by " + who + " in " + pre2 + ", and the route is signed (RPKI valid), which guards against hijacked routes.");
      else if (/^invalid/.test(rt.rpki)) add("rpki", "Route signing (RPKI)", "bad", "The route to " + d + " (" + pre2 + ", " + who + ") does not match its RPKI signature (" + rt.rpki + "); networks that check RPKI may drop it.");
      else if (rt.rpki) add("rpki", "Route signing (RPKI)", "warn", d + " is announced by " + who + " in " + pre2 + ", but the route is not signed (RPKI " + rt.rpki + "), so a hijacked route cannot be told apart.");
    }
    if (p.ipv6 === true) add("ipv6", "IPv6", "good", d + " has an IPv6 address as well as IPv4.");
    else if (p.ipv6 === false) add("ipv6", "IPv6", "info", d + " has no IPv6 address; visitors on IPv6-only networks reach it through translation.");
    if (p.dnssec === true) add("dnssec", "DNSSEC", "good", "DNS answers for " + d + " are signed and were validated.");
    else if (p.dnssec === false) add("dnssec", "DNSSEC", "warn", "DNS answers are not signed with DNSSEC, so a forged answer cannot be detected.");
    if (Array.isArray(p.caa)) {
      if (p.caa.length) add("caa", "Certificate authorities (CAA)", "good", "Only " + p.caa.slice(0, 4).join(", ") + (p.caa.length > 4 ? " and others" : "") + " may issue certificates for " + d + ".");
      else add("caa", "Certificate authorities (CAA)", "warn", "No CAA record: any certificate authority may issue a certificate for " + d + ".");
    }
    if (p.spf === false) add("spf", "SPF (who may send its mail)", p.null_mx ? "warn" : "bad", "No SPF record, so anyone can send mail that claims to be from " + d + ".");
    else if (p.spf && typeof p.spf === "object") {
      var all = p.spf.all || "";
      if (all === "-all") add("spf", "SPF (who may send its mail)", "good", "Lists its mail servers and rejects all others (-all).");
      else if (all === "~all") add("spf", "SPF (who may send its mail)", "warn", "Lists its mail servers but only marks others as suspicious (~all).");
      else add("spf", "SPF (who may send its mail)", "bad", "An SPF record exists but does not reject other senders" + (all ? " (" + all + ")" : "") + ".");
    }
    if (Number.isFinite(p.spf_lookups) && p.spf && typeof p.spf === "object") {
      if (p.spf_lookups > 10) add("spf-lookups", "SPF size", "bad", "The SPF record needs more than 10 DNS lookups (" + p.spf_lookups + " counted). Receivers then treat it as an error, so it protects nothing.");
      else if (p.spf_lookups >= 8) add("spf-lookups", "SPF size", "warn", "The SPF record needs " + p.spf_lookups + " of the 10 DNS lookups allowed; one more service and it breaks.");
    }
    if (Array.isArray(p.dkim)) {
      if (p.dkim.length) add("dkim", "DKIM (signed mail)", "good", "Mail is signed: DKIM keys found at " + p.dkim.slice(0, 5).map(function (x) { return String(x).replace(/[^a-z0-9-]/gi, ""); }).join(", ") + ".");
      else add("dkim", "DKIM (signed mail)", "info", "No DKIM key at the common selectors (google, selector1, selector2 and others). A custom selector cannot be found from outside, so this is not proof it is missing.");
    }
    if (p.dmarc === false) add("dmarc", "DMARC", "bad", "No DMARC policy: receivers are not told to reject mail forged in " + d + "'s name.");
    else if (p.dmarc && typeof p.dmarc === "object") {
      var pol = p.dmarc.p;
      var pct = Number.isFinite(p.dmarc.pct) ? p.dmarc.pct : 100;
      var rep = p.dmarc.rua === false ? " No aggregate reports are asked for, so the owner does not see who sends mail in its name." : "";
      if ((pol === "reject" || pol === "quarantine") && pct >= 100) add("dmarc", "DMARC", rep ? "warn" : "good", "Receivers are told to " + (pol === "reject" ? "reject" : "quarantine") + " mail that fails the checks." + rep);
      else if (pol === "reject" || pol === "quarantine") add("dmarc", "DMARC", "warn", "Receivers are told to " + (pol === "reject" ? "reject" : "quarantine") + " only " + pct + "% of mail that fails the checks; the rest is delivered." + rep);
      else add("dmarc", "DMARC", "warn", "DMARC is set to monitor only (p=none): forged mail is still delivered." + rep);
    }
    if (p.mx === true) {
      var mode = p.mta_sts_mode;
      if (!p.mta_sts) add("mta-sts", "Encrypted mail delivery (MTA-STS)", "warn", "No MTA-STS: mail sent to " + d + " can be downgraded to unencrypted on the way.");
      else if (mode === "testing") add("mta-sts", "Encrypted mail delivery (MTA-STS)", "warn", "MTA-STS is only in testing mode: failures to deliver over verified TLS are reported, not blocked.");
      else if (mode === "none") add("mta-sts", "Encrypted mail delivery (MTA-STS)", "bad", "MTA-STS is published but its policy is switched off (mode: none).");
      else if (mode === "unreadable" || mode === "unknown") add("mta-sts", "Encrypted mail delivery (MTA-STS)", "warn", "MTA-STS is announced in DNS, but its policy file at mta-sts." + d + " could not be read, so mail servers cannot apply it.");
      else add("mta-sts", "Encrypted mail delivery (MTA-STS)", "good", "Other mail servers are told to deliver to it over verified TLS only (mode: enforce).");
      add("tls-rpt", "Mail TLS reports (TLS-RPT)", p.tls_rpt ? "good" : "info", p.tls_rpt ? "It asks for reports when encrypted delivery fails." : "No TLS-RPT: it is not told when encrypted delivery to it fails.");
    } else if (p.null_mx) add("mx", "Mail", "info", d + " says it receives no mail (null MX).");
    if (bw && bw.challenged === true) {
      add("browser", "What a browser sees" + (bwhen ? " (" + bwhen + ")" : ""), "info", d + " answered Cloudflare's URL Scanner with a bot challenge" +
        (Number.isFinite(bw.status) ? " (HTTP " + bw.status + ")" : "") + " instead of its page, so its security headers could not be seen this way.");
    } else if (bw) {
      var hh = bw.headers && typeof bw.headers === "object" ? bw.headers : {}, gaps = [], csp = String(hh["content-security-policy"] || "");
      if (!csp) gaps.push("Content-Security-Policy");
      if (!hh["x-frame-options"] && !/frame-ancestors/i.test(csp)) gaps.push("X-Frame-Options or frame-ancestors");
      if (!/nosniff/i.test(String(hh["x-content-type-options"] || ""))) gaps.push("X-Content-Type-Options");
      if (!hh["referrer-policy"]) gaps.push("Referrer-Policy");
      var tl = bw.tls && typeof bw.tls === "object" ? bw.tls : null, ck = bw.cookies && typeof bw.cookies === "object" ? bw.cookies : {};
      var ins = Math.max(0, Math.floor(+ck.insecure || 0));
      var parts = [];
      if (tl) parts.push("Connected with " + String(tl.protocol).replace(/[^\w .]/g, "") + (tl.kex ? ", key exchange " + String(tl.kex).replace(/[^\w-]/g, "") + (tl.pq ? " (post-quantum)" : " (not post-quantum)") : "") + ".");
      if (bw.final_host && bw.final_host !== p.domain) parts.push("Ends on " + L.clean(bw.final_host) + ".");
      parts.push(gaps.length ? "Missing: " + gaps.join(", ") + "." : "All the main security headers are set.");
      if (ins) parts.push(ins + " cookie" + (ins === 1 ? " is" : "s are") + " set without the Secure flag.");
      add("browser", "What a browser sees" + (bwhen ? " (" + bwhen + ")" : ""), ins || gaps.length > 2 ? "bad" : gaps.length ? "warn" : "good",
        parts.join(" ") + " Read by Cloudflare's URL Scanner, which loads the page the way a visitor's browser does.");
    }
    if (o && typeof o.grade === "string" && /^[A-F][+-]?$/.test(o.grade)) {
      var g0 = o.grade.charAt(0), miss = [];
      var hd = o.headers && typeof o.headers === "object" ? o.headers : {};
      if (hd.csp && hd.csp.pass === false) miss.push("Content-Security-Policy");
      if (hd.frame && hd.frame.pass === false) miss.push("X-Frame-Options or frame-ancestors");
      if (hd.nosniff && hd.nosniff.pass === false) miss.push("X-Content-Type-Options");
      if (hd.referrer && hd.referrer.pass === false) miss.push("Referrer-Policy");
      if (hd.cookies && hd.cookies.pass === false) miss.push("cookies sent without the Secure flag");
      add("observatory", "Web security headers (Mozilla HTTP Observatory)", g0 === "A" ? "good" : g0 === "B" || g0 === "C" ? "warn" : "bad",
        "Grade " + o.grade + (Number.isFinite(o.score) ? " (score " + o.score + ")" : "") + " from Mozilla's HTTP Observatory" + (when ? ", scanned " + when : "") +
        (miss.length ? ". Missing or weak: " + miss.join(", ") + "." : ".") + " Mozilla's scanners can be answered differently from a browser, so a grade can move between scans.");
    }
    if (p.security_txt === true && p.security_txt_expired === true) add("security-txt", "security.txt", "warn", "security.txt is published but expired on " + String(p.security_txt_expires || "").slice(0, 10) + ", so its contact details may be out of date.");
    else if (p.security_txt === true) add("security-txt", "security.txt", "good", "Publishes how to report a security problem (/.well-known/security.txt).");
    else if (p.security_txt === false && p.https) add("security-txt", "security.txt", "warn", "No security.txt: researchers have no published way to report a problem.");
    return out;
  };

  /** The exposure finding from /api/pq/names: internal-looking names in public certificate logs that have a public DNS address.
      Returns one checklist item, or null when the logs were not read. */
  L.exposure = function (n) {
    if (!n || typeof n !== "object" || !n.internal || typeof n.internal !== "object") return null;
    var i = n.internal, d = L.base(n.domain || "") || "this domain";
    var found = Math.max(0, Math.floor(+i.found || 0)), pub = Math.max(0, Math.floor(+i.public_dns || 0)), checked = Math.max(0, Math.floor(+i.checked || 0));
    var ex = (Array.isArray(i.examples) ? i.examples : []).map(L.clean).filter(function (h) { return h && h.slice(-(d.length + 1)) === "." + d; }).slice(0, 10);
    var title = "Internal names in public view";
    if (!found) return { key: "internal", title: title, state: "good", text: "No internal-looking names (corp, staging, test and the like) in public certificate logs.", names: [] };
    var text = found + " name" + (found === 1 ? "" : "s") + " that look internal, pre-production or test (corp, staging, test, beta and the like) " + (found === 1 ? "is" : "are") +
      " listed in public certificate logs, where anyone can read them";
    if (pub) text += "; " + pub + " of the " + checked + " checked " + (pub === 1 ? "has" : "have") + " an address in public DNS. Check each is meant to be reachable from the internet and is patched like the main site.";
    else text += "; none of the " + checked + " checked has an address in public DNS, so they may be reachable only inside the company.";
    return { key: "internal", title: title, state: pub ? "bad" : "warn", text: text, names: ex };
  };

  /** The subdomain takeover finding from /api/pq/names: counts and services only, never host names. */
  L.takeover = function (n) {
    if (!n || typeof n !== "object" || !n.takeover || typeof n.takeover !== "object") return null;
    var t = n.takeover, d = L.base(n.domain || "") || "this domain", k = Math.max(0, Math.floor(+t.dangling || 0)), c = Math.max(0, Math.floor(+t.checked || 0));
    var sv = (Array.isArray(t.services) ? t.services : []).map(function (x) { return String(x).replace(/[^\w .]/g, "").slice(0, 40); }).filter(Boolean).slice(0, 5);
    var title = "Subdomain takeover risk";
    if (!c) return null;
    if (!k) return { key: "takeover", title: title, state: "good", text: "None of the " + c + " names checked points at a deleted cloud service name." };
    return { key: "takeover", title: title, state: "bad", text: k + " name" + (k === 1 ? "" : "s") + " under " + d + " point" + (k === 1 ? "s" : "") + " at " + (k === 1 ? "a name" : "names") + " on " + (sv.join(", ") || "a cloud service") + " that no longer exist" + (k === 1 ? "s" : "") + ". Anyone who registers that name there could serve content on " + d + ". The owner can find them by checking CNAME records against their cloud accounts; CyberView does not list them, so this is not a list of targets." };
  };

  if (typeof module !== "undefined" && module.exports) module.exports = L; else root.CVPQ = L;
})(typeof window !== "undefined" ? window : this);
