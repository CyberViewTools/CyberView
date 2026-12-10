// CyberView post-quantum check: the rules (which names and ports to test, the grade, the CSV), kept apart from the page so
// unit tests can run them in Node (tests/unit/pq-lib.test.mjs). Runs in the visitor's browser; nothing here is sent anywhere.
(function (root) {
  "use strict";
  var L = {};
  var BLOCKED = /(^|\.)(localhost|local|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)$/;
  var NAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/;
  L.SUBS = ["api", "app", "login", "auth", "sso", "my", "portal", "secure", "admin", "vpn", "remote", "sslvpn", "gateway", "mail", "webmail", "owa", "autodiscover"];
  L.WEB_PORTS = [8443, 853];
  /** Names that are usually remote access (VPN) portals, and the SSL VPN ports tried on them (Fortinet's 10443, and 4443). */
  L.REMOTE = ["vpn", "remote", "sslvpn", "gateway", "citrix", "access", "gp", "ra"];
  L.VPN_PORTS = [10443, 4443];
  /** STARTTLS mail ports tried on mail.<domain> by CyberView's own test (Radar's cannot reach them). */
  L.STARTTLS_PORTS = [587, 143, 110];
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
    rows.forEach(function (r) {
      var first = String(r.host || "").split(".")[0];
      if (r.port === 443 && r.exists !== false && L.REMOTE.indexOf(first) >= 0 && r.host.slice(-(b.length + 1)) === "." + b)
        L.VPN_PORTS.forEach(function (p) { if (!out.some(function (o) { return o.host === r.host && o.port === p; })) out.push({ host: r.host, port: p }); });
    });
    return out;
  };

  /** Rows that answered the TLS test (a pq true or false), and rows that answer but not with TLS 1.3 (reason "tls"):
   *  those cannot agree a post-quantum key exchange, so they count as "no" rather than being left out of the grade. */
  function answered(rows) {
    return rows.filter(function (r) { return typeof r.pq === "boolean" || (r.exists !== false && (r.reason === "tls" || r.reason === "plain")); })
      .map(function (r) {
        // an obsolete Kyber draft is not what current browsers get: it counts as "no" too
        if (typeof r.pq === "boolean" && !(r.pq && r.draft)) return r;
        return { host: r.host, port: r.port, pq: false, issues: r.issues || [], reason: r.reason || "draft" };
      });
  }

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
    if (row.pq === true && row.draft) return { text: "Draft only", cls: "no", note: "Agrees only an obsolete Kyber draft, which current browsers no longer offer, so they get a classical connection. Move to X25519MLKEM768." };
    if (row.pq === true) return { text: "Yes", cls: "yes", note: row.by === "probe" && !row.note ? "From CyberView's own handshake test (Radar's test gave no answer)." : "" };
    if (row.pq === false) return { text: "No", cls: "no", note: "" };
    var e = row.error, r = row.reason;
    if (e === "busy") return { text: "Busy", cls: "none", note: "Too many tests right now; Retest in a minute." };
    if (e === "not-configured") return { text: "Not checked", cls: "none", note: "" };
    if (r === "refused") return { text: "Port not open", cls: "none", note: "Nothing answers on this port." };
    if (r === "timeout") return { text: "Timed out", cls: "none", note: "No answer in time; it may block tests." };
    if (r === "dns") return { text: "Not in DNS", cls: "none", note: "" };
    if (r === "tls") return { text: "No TLS 1.3", cls: "no", note: "Answers, but not with TLS 1.3, so no post-quantum key exchange is possible." };
    if (r === "plain") return { text: "No encryption", cls: "no", note: "Answers, but does not offer STARTTLS, so mail here travels unencrypted." };
    return { text: "No TLS 1.3 answer", cls: "none", note: "Nothing answered a TLS 1.3 test here: the port may be closed or the service may block tests." };
  };

  /** One line from CyberView's own handshake test (/api/pq/probe) on the main name: which group the server picks when a
   *  client offers both kinds, and whether it supports a post-quantum group at all. "" when there is nothing to say. */
  L.probeNote = function (res, cf) {
    if (!res || typeof res !== "object") return "";
    var who = "CyberView's own handshake test" + (res.via === "outside" ? " (run from outside Cloudflare's network)" : "");
    var clean = function (x) { return String(x || "").replace(/[^\w.-]/g, "").slice(0, 40); };
    if (res.exists === false) return "";
    if (!res.tls || typeof res.tls !== "object") {
      if (res.error === "blocked" || (cf && res.error === "connect")) return "This site is on Cloudflare's network, which " + who + " cannot connect to, so the results come from Radar's test alone. That is normal for Cloudflare sites and is not counted against the domain.";
      return res.error ? who + " got no usable answer, so Radar's answer stands alone." : "";
    }
    var t = res.tls;
    if (t.tls === "1.2") return who + ": the server speaks only TLS 1.2, where no post-quantum key exchange exists. Enabling TLS 1.3 is the first step.";
    var all = Array.isArray(t.groups) ? t.groups.map(clean).filter(Boolean) : [];
    var also = all.length > 1 ? " It supports " + all.length + " post-quantum groups: " + all.join(", ") + "." : "";
    var k1024 = t.mlkem1024 ? " That includes ML-KEM-1024, which CNSA 2.0 and Australia's ISM require." : all.length ? " None of them is ML-KEM-1024, which CNSA 2.0 (US national security systems) and Australia's ISM require." : "";
    if (t.chosen_pq) return who + " agrees: offered post-quantum and classical groups, the server picks " + clean(t.chosen) + "." + also + k1024;
    if (t.supports_pq === true && t.draft_only) return who + ": the server only supports the obsolete " + clean(t.supports) + " draft, which current browsers no longer offer.";
    if (t.supports_pq === true) return who + ": the server supports " + clean(t.supports) + " but picked " + clean(t.chosen) + " when offered both, so clients that also offer classical groups can end up classical. Make the post-quantum hybrid its first choice." + also + k1024;
    if (t.supports_pq === false) return who + ": the server picked " + (clean(t.chosen) || "a classical group") + " and supports no post-quantum group.";
    return "";
  };

  /** CyberView's own SSH test on port 22 (/api/pq/probe?port=22) -> a table row { host, port, pq, kex, note, issues }, or
   *  null when nothing answered as SSH. SSH lets the client choose, so "offers" is the honest word. */
  L.sshRow = function (domain, res) {
    var b = L.base(domain);
    if (!b || !res || typeof res !== "object" || !res.ssh || typeof res.ssh !== "object") return null;
    var s = res.ssh, pq = Array.isArray(s.pq) ? s.pq.map(function (x) { return String(x).replace(/[^\w@.+-]/g, "").slice(0, 60); }).filter(Boolean) : [];
    var sw = String(s.software || "").replace(/[^\w .+~-]/g, "").slice(0, 60);
    return { host: b, port: 22, pq: pq.length > 0, kex: pq[0] || String(s.first || "").replace(/[^\w@.+-]/g, "").slice(0, 60), issues: [], by: "ssh",
      note: (pq.length ? "SSH server offers " + pq.slice(0, 3).join(", ") + "." : "SSH server offers no post-quantum key exchange (OpenSSH 9.0 and later have one; 10.0 uses it by default).") + (sw ? " Software: " + sw + "." : "") };
  };

  /** CyberView's own test on a STARTTLS mail port (587, 143, 110) -> a table row, or null when nothing answered. */
  var STARTTLS_NAME = { 587: "SMTP submission", 143: "IMAP", 110: "POP3" };
  L.starttlsRow = function (host, port, res) {
    var h = L.clean(host);
    if (!h || !res || typeof res !== "object" || res.exists === false) return null;
    var what = (STARTTLS_NAME[port] || "mail") + " with STARTTLS. Tested by CyberView's own handshake test.";
    if (res.error === "no-starttls") return { host: h, port: port, error: "unreachable", reason: "plain", issues: [], by: "probe" };
    var t = res.tls && typeof res.tls === "object" ? res.tls : null;
    if (!t) return null;
    if (t.tls === "1.2") return { host: h, port: port, error: "unreachable", reason: "tls", issues: [], by: "probe", note: what };
    if (!t.chosen) return null;
    var groups = Array.isArray(t.groups) ? t.groups.map(function (x) { return String(x).replace(/[^\w.-]/g, ""); }).filter(Boolean) : [];
    return { host: h, port: port, pq: t.chosen_pq === true, kex: String(t.chosen).replace(/[^\w.-]/g, "").slice(0, 60), issues: [], by: "probe",
      note: what + (!t.chosen_pq && groups.length ? " It supports " + groups[0] + " but picked a classical group." : "") };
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

  /** A DNS name as shown in text (SPF redirect targets such as _spf.example.com may hold an underscore), or "". */
  function dnsName(v) { var s = String(v || "").toLowerCase().replace(/\.$/, ""); return /^[a-z0-9_](?:[a-z0-9_-]{0,62}\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(s) && s.length <= 253 ? s : ""; }

  var GRADE_POINTS = { A: 100, B: 80, C: 60, D: 35, F: 0 };
  // what to fix first: what an attacker uses soonest, then what protects visitors and mail
  var PRIORITY = ["takeover", "dnssec-bogus", "certs", "hsts", "dmarc", "spf", "spf-lookups", "browser", "redirect", "internal", "mta-sts", "caa", "dnssec", "rpki",
    "observatory", "security-txt", "preload", "dkim", "ns", "tls-rpt", "ipv6", "cert-keys"];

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
    if (p.redirect_https === true) add("redirect", "HTTPS redirect", "good", "http://" + d + " sends visitors to https://" + (p.redirect_hops > 1 ? " (after " + Math.min(9, Math.floor(+p.redirect_hops)) + " redirects; one straight to https:// is faster and leaks less)" : "") + ".");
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
      // judged on the newest certificate: an older one running out is normal once its replacement is issued. "Soon" is
      // measured against how long that certificate was valid: a 6-day certificate with 3 days left is on schedule, a
      // 90-day one with 3 days left is not (renewal usually happens with a third of the lifetime left).
      var c = p.certs, newest = c.newest_not_after ? Date.parse(c.newest_not_after) : NaN, days = Number.isFinite(newest) ? Math.floor((newest - Date.now()) / 86400000) : null;
      var life = Number.isFinite(c.newest_days) && c.newest_days > 0 ? c.newest_days : 90;
      var badAt = Math.min(14, life * 0.15), warnAt = Math.min(30, life / 3);
      var iss = Array.isArray(c.issuers) && c.issuers.length ? " Issued by " + c.issuers.slice(0, 3).map(String).join(", ") + "." : "";
      var part = c.complete === false ? " (the logs list more certificates than were read, so a newer one may exist)" : "";
      if (!c.count) add("certs", "Certificates", "warn", "No unexpired certificate for " + d + " is listed in public certificate logs.");
      else if (days !== null && days < badAt && c.complete !== false) add("certs", "Certificates", "bad", "The newest certificate naming " + d + " expires in " + Math.max(0, days) + " day" + (days === 1 ? "" : "s") + " (" + c.newest_not_after.slice(0, 10) + ") and no replacement is in the public logs yet." + iss);
      else add("certs", "Certificates", days !== null && days < warnAt && c.complete !== false ? "warn" : "good", c.count + " unexpired certificate" + (c.count === 1 ? "" : "s") + " naming " + d + " in public logs; the newest runs to " + String(c.newest_not_after || "").slice(0, 10) + (Number.isFinite(c.newest_days) ? " (a " + c.newest_days + "-day certificate)" : "") + part + "." + iss);
      var keys = Array.isArray(c.keys) ? c.keys.map(function (k) { return String(k).replace(/[^\w -]/g, "").slice(0, 20); }).filter(Boolean) : [];
      var served = p.served && Array.isArray(p.served.chain) && p.served.chain.length;     // the served chain says it better
      if (keys.length && !served) {
        var weak = keys.filter(function (k) { var m = /^RSA (\d+)$/.exec(k); return m && +m[1] < 2048; });
        add("cert-keys", "Certificate keys (post-quantum signatures)", weak.length ? "bad" : "info", weak.length
          ? "A certificate uses a key shorter than 2048 bits (" + weak.join(", ") + "), which is weak today, quantum computer or not."
          : "Certificates use " + keys.join(" and ") + " keys: classical signatures, like every public website today. That is not a harvest-now risk (a signature has to be forged at the moment of the connection), and no public certificate authority issues ML-DSA certificates yet; plan to switch when they do.");
      }
    }
    var sv = p.served && typeof p.served === "object" ? p.served : null;
    if (sv && Array.isArray(sv.chain) && sv.chain.length) {
      var leaf = sv.chain[0], cl = function (x) { return String(x == null ? "" : x).replace(/[^\w .,&()'@-]/g, "").slice(0, 60); };
      var keyTxt = function (x) { return x.key === "RSA" ? "RSA " + (x.key_bits || "?") : x.key === "EC" ? "ECDSA " + cl(x.curve) : cl(x.key); };
      var weakKey = sv.chain.slice(0, -1).concat(sv.chain.length === 1 ? [leaf] : []).some(function (x) { return x.key === "RSA" && x.key_bits && x.key_bits < 2048; });
      var sha1 = sv.chain.slice(0, Math.max(1, sv.chain.length - 1)).some(function (x) { return /sha1|SHA1/.test(String(x.sig)); });
      var pqc = sv.chain.some(function (x) { return x.pq_key || x.pq_sig; });
      var end = leaf.not_after ? Date.parse(leaf.not_after) : NaN, expired = Number.isFinite(end) && end < Date.now();
      var selfSigned = sv.chain.length === 1 && leaf.subject && leaf.subject === leaf.issuer;
      var host = L.clean(p.served_host || "") || d;
      var txt = host + " serves a certificate for " + cl(leaf.subject) + " with an " + keyTxt(leaf) + " key, signed with " + cl(leaf.sig) + " by " + cl(leaf.issuer) +
        (leaf.not_after ? ", valid to " + String(leaf.not_after).slice(0, 10) : "") + "; " + sv.chain.length + " certificate" + (sv.chain.length === 1 ? "" : "s") + " in the chain (" +
        sv.chain.map(function (x) { return keyTxt(x); }).join(", ") + ").";
      if (pqc) txt += " It uses a post-quantum signature (ML-DSA or SLH-DSA).";
      else txt += " All classical, like every public website today: plan for ML-DSA once certificate authorities and browsers support it.";
      add("served-cert", "Certificate served", expired || weakKey || sha1 ? "bad" : selfSigned ? "warn" : "good",
        (expired ? "Expired. " : "") + (weakKey ? "A key in the chain is shorter than 2048 bits. " : "") + (sha1 ? "A certificate in the chain is signed with SHA-1. " : "") + (selfSigned ? "Self-signed: browsers will not trust it. " : "") + txt);
    }
    if (sv && sv.tls12 === true) add("tls12", "TLS 1.2", "info", "TLS 1.2 is still switched on, as on most sites for older clients. Post-quantum key exchange exists only in TLS 1.3, so connections that fall back to TLS 1.2 are never post-quantum: turn it off once your clients allow.");
    else if (sv && sv.tls12 === false) add("tls12", "TLS 1.2", "info", "TLS 1.2 is switched off: every connection uses TLS 1.3, where post-quantum key exchange is possible. (The certificate is read from the public logs instead.)");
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
    if (p.edge && typeof p.edge === "object" && p.edge.provider) add("edge", "Where encryption ends", "Visitors' encrypted connections to " + d + " end at " + String(p.edge.provider).replace(/[^\w .-]/g, "").slice(0, 40) +
      " (told by its " + String(p.edge.by || "").replace(/[^\w ]/g, "").slice(0, 20) + "), so its post-quantum setting is what visitors get; the connection on to the site's own server is separate.");
    else if (typeof p.server === "string" && p.server) add("edge", "Where encryption ends", d + "'s server names itself " + p.server.replace(/[^\w .\/()+;,:~-]/g, "").slice(0, 60) + "; the readiness plan below gives the setting for it.");
    if (p.https_rr && typeof p.https_rr === "object") {
      var alpn = Array.isArray(p.https_rr.alpn) ? p.https_rr.alpn.map(function (x) { return String(x).replace(/[^\w.-]/g, ""); }) : [];
      add("https-rr", "HTTPS record", (alpn.indexOf("h3") >= 0 ? "Advertises HTTP/3: browsers may connect over QUIC, whose handshake this check does not test (it tests TLS over TCP). " : "Publishes an HTTPS DNS record" + (alpn.length ? " (" + alpn.join(", ") + "). " : ". ")) +
        (p.https_rr.ech ? "Encrypted Client Hello is published, so the site name is hidden from the network." : "No Encrypted Client Hello key is published."));
    }
    if (Array.isArray(p.dnssec_algs) && p.dnssec_algs.length && p.dnssec === true) add("dnssec-alg", "DNSSEC signing algorithm", "Signed with " + p.dnssec_algs.map(function (x) { return String(x).replace(/[^\w -]/g, ""); }).join(" and ") +
      ": classical, like DNSSEC everywhere today. Forging it needs a quantum computer at the time of the lookup, so it is not a harvest-now risk; DNSSEC has no post-quantum algorithm in general use yet.");
    if (p.dnssec === "bogus") add("dnssec-bogus", "DNSSEC", "bad", "DNSSEC is broken for " + d + ": its signatures do not validate, so resolvers that check DNSSEC (Cloudflare's, Google's, most ISPs') cannot reach it at all.");
    else if (p.dnssec === true) add("dnssec", "DNSSEC", "good", "DNS answers for " + d + " are signed and were validated.");
    else if (p.dnssec === false) add("dnssec", "DNSSEC", "warn", "DNS answers are not signed with DNSSEC, so a forged answer cannot be detected.");
    if (Array.isArray(p.caa)) {
      var at = p.caa_at ? " (set on " + L.clean(p.caa_at) + ", which covers " + d + ")" : "";
      var mism = Array.isArray(p.caa_mismatch) ? p.caa_mismatch.map(function (x) { return String(x).replace(/[^\w .,&()'-]/g, "").slice(0, 60); }).filter(Boolean) : [];
      if (p.caa.length && mism.length) add("caa", "Certificate authorities (CAA)", "warn", "CAA allows only " + p.caa.slice(0, 4).join(", ") + at + ", but " + mism.join(", ") + " issued a certificate for " + d + " in the last 30 days. Either CAA was changed since, or a service (often a CDN) uses an authority CAA does not list and its next renewal will fail.");
      else if (p.caa.length) add("caa", "Certificate authorities (CAA)", "good", "Only " + p.caa.slice(0, 4).join(", ") + (p.caa.length > 4 ? " and others" : "") + " may issue certificates for " + d + at + ".");
      else if (p.caa_forbids_all) add("caa", "Certificate authorities (CAA)", "info", "CAA forbids every certificate authority from issuing for " + d + at + ".");
      else add("caa", "Certificate authorities (CAA)", "warn", "No CAA record on " + d + " or its parent domains: any certificate authority may issue a certificate for it.");
    }
    if (p.spf === false) add("spf", "SPF (who may send its mail)", p.null_mx ? "warn" : "bad", "No SPF record, so anyone can send mail that claims to be from " + d + ".");
    else if (p.spf_multiple === true) add("spf", "SPF (who may send its mail)", "bad", d + " publishes more than one SPF record. Receivers then treat SPF as an error (RFC 7208), so it protects nothing: merge them into one.");
    else if (p.spf && typeof p.spf === "object" && p.spf.broken) add("spf", "SPF (who may send its mail)", "bad", "The SPF record hands its policy to " + (dnsName(p.spf.via) || "another name") + " (redirect=), which has no single SPF record, so receivers treat SPF as an error.");
    else if (p.spf && typeof p.spf === "object") {
      var all = p.spf.all || "", via = dnsName(p.spf.via) ? " (the policy comes from " + dnsName(p.spf.via) + " through redirect=)" : "";
      if (all === "-all") add("spf", "SPF (who may send its mail)", "good", "Lists its mail servers and rejects all others (-all)" + via + ".");
      else if (all === "~all") add("spf", "SPF (who may send its mail)", "warn", "Lists its mail servers but only marks others as suspicious (~all)" + via + ".");
      else if (all === "+all") add("spf", "SPF (who may send its mail)", "bad", "The SPF record allows every server on the internet to send as " + d + " (+all)" + via + ".");
      else add("spf", "SPF (who may send its mail)", "bad", "An SPF record exists but does not reject other senders" + (all ? " (" + all + ")" : " (no all term, so others are neutral)") + via + ".");
    }
    if (Number.isFinite(p.spf_lookups) && p.spf && typeof p.spf === "object") {
      if (p.spf_lookups > 10) add("spf-lookups", "SPF size", "bad", "The SPF record needs more than 10 DNS lookups (" + p.spf_lookups + " counted). Receivers then treat it as an error, so it protects nothing.");
      else if (p.spf_lookups >= 8) add("spf-lookups", "SPF size", "warn", "The SPF record needs " + p.spf_lookups + " of the 10 DNS lookups allowed; one more service and it breaks.");
    }
    if (Array.isArray(p.dkim)) {
      if (p.dkim.length) add("dkim", "DKIM (signed mail)", "good", "Mail is signed: DKIM keys found at " + p.dkim.slice(0, 5).map(function (x) { return String(x).replace(/[^a-z0-9-]/gi, ""); }).join(", ") + ".");
      else add("dkim", "DKIM (signed mail)", "info", "No DKIM key at the common selectors (google, selector1, selector2 and others). A custom selector cannot be found from outside, so this is not proof it is missing.");
    }
    if (p.dmarc === false) add("dmarc", "DMARC", "bad", "No DMARC policy on " + d + " or its parent domain: receivers are not told to reject mail forged in its name.");
    else if (p.dmarc && typeof p.dmarc === "object" && p.dmarc.multiple) add("dmarc", "DMARC", "bad", d + " publishes more than one DMARC record, so receivers ignore DMARC for it: keep one.");
    else if (p.dmarc && typeof p.dmarc === "object") {
      var pol = p.dmarc.p, from = p.dmarc_at ? " (inherited from " + L.clean(p.dmarc_at) + ")" : "";
      var pct = Number.isFinite(p.dmarc.pct) ? p.dmarc.pct : 100;
      var rep = p.dmarc.rua === false ? " No aggregate reports are asked for, so the owner does not see who sends mail in its name." : "";
      if ((pol === "reject" || pol === "quarantine") && pct >= 100) add("dmarc", "DMARC", rep ? "warn" : "good", "Receivers are told to " + (pol === "reject" ? "reject" : "quarantine") + " mail that fails the checks" + from + "." + rep);
      else if (pol === "reject" || pol === "quarantine") add("dmarc", "DMARC", "warn", "Receivers are told to " + (pol === "reject" ? "reject" : "quarantine") + " only " + pct + "% of mail that fails the checks" + from + "; the rest is delivered." + rep);
      else if (pol === "none") add("dmarc", "DMARC", "warn", "DMARC is set to monitor only (p=none)" + from + ": forged mail is still delivered." + rep);
      else add("dmarc", "DMARC", "bad", "A DMARC record exists" + from + " but has no valid policy (p=), so receivers ignore it." + rep);
    }
    if (p.mx === true) {
      var mode = p.mta_sts_mode;
      if (!p.mta_sts) add("mta-sts", "Encrypted mail delivery (MTA-STS)", "warn", "No MTA-STS: mail sent to " + d + " can be downgraded to unencrypted on the way.");
      else if (mode === "testing") add("mta-sts", "Encrypted mail delivery (MTA-STS)", "warn", "MTA-STS is only in testing mode: failures to deliver over verified TLS are reported, not blocked.");
      else if (mode === "none") add("mta-sts", "Encrypted mail delivery (MTA-STS)", "bad", "MTA-STS is published but its policy is switched off (mode: none).");
      else if (mode === "unreadable" || mode === "unknown") add("mta-sts", "Encrypted mail delivery (MTA-STS)", "warn", "MTA-STS is announced in DNS, but its policy file at mta-sts." + d + " could not be read, so mail servers cannot apply it.");
      else if (mode === "enforce" && Array.isArray(p.mta_sts_uncovered) && p.mta_sts_uncovered.length) add("mta-sts", "Encrypted mail delivery (MTA-STS)", "bad", "MTA-STS enforces, but its policy does not list " + p.mta_sts_uncovered.slice(0, 3).map(L.clean).filter(Boolean).join(", ") + ", which DNS names as a mail server. Senders that apply MTA-STS will refuse to deliver to " + (p.mta_sts_uncovered.length === 1 ? "it" : "them") + ".");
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
    else if (p.security_txt === true && !p.security_txt_expires) add("security-txt", "security.txt", "warn", "Publishes how to report a security problem, but security.txt has no valid Expires field, which RFC 9116 requires.");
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

  // ---------------------------------------------------------------- the readiness plan (owner, 2026-12-10)

  /** Which kind of service a tested name and port is, and how much harvest-now-decrypt-later exposure it carries
   *  (weight 3: long-lived secrets cross it: remote access, mail, SSH, sign-in; 2: APIs, admin, DNS; 1: public websites). */
  var MAILN = ["mail", "webmail", "owa", "autodiscover", "smtp", "imap", "pop", "pop3", "mx", "exchange", "outlook"];
  var IDN = ["login", "auth", "sso", "id", "idp", "accounts", "account", "adfs", "sts", "okta", "signin"];
  L.CLASSES = {
    remote: { label: "Remote access (VPN)", noun: "remote access (VPN)", weight: 3 }, mail: { label: "Mail", noun: "mail", weight: 3 },
    ssh: { label: "SSH", noun: "SSH", weight: 3 }, identity: { label: "Sign-in", noun: "sign-in", weight: 3 }, api: { label: "APIs", noun: "APIs", weight: 2 },
    admin: { label: "Admin panels", noun: "admin panels", weight: 2 }, dns: { label: "DNS over TLS", noun: "DNS over TLS", weight: 2 }, web: { label: "Websites", noun: "websites", weight: 1 }
  };
  L.serviceOf = function (row) {
    var port = +row.port, first = String(row.host || "").split(".")[0];
    if (port === 22) return "ssh";
    if ([993, 995, 465, 587, 143, 110].indexOf(port) >= 0 || MAILN.indexOf(first) >= 0) return "mail";
    if (port === 853) return "dns";
    if (L.VPN_PORTS.indexOf(port) >= 0 || L.REMOTE.indexOf(first) >= 0) return "remote";
    if (IDN.indexOf(first) >= 0) return "identity";
    if (first === "api" || /^api[\d-]/.test(first)) return "api";
    if (port === 8443 || first === "admin") return "admin";
    return "web";
  };

  /** Rows that answered, grouped by kind of service, most exposed first:
   *  [{ key, label, weight, total, pq, gaps: ["host:port", ...] }]. A TLS 1.2-only or draft-only name is a gap. */
  L.exposure = L.exposure || null;
  L.services = function (rows) {
    var by = {};
    (rows || []).forEach(function (r) {
      if (r.exists === false) return;
      var answered = typeof r.pq === "boolean" || r.reason === "tls" || r.reason === "plain";
      if (!answered) return;
      var k = L.serviceOf(r), c = by[k] || (by[k] = { key: k, label: L.CLASSES[k].label, noun: L.CLASSES[k].noun, weight: L.CLASSES[k].weight, total: 0, pq: 0, gaps: [] });
      c.total++;
      if (r.pq === true && !r.draft) c.pq++; else c.gaps.push(r.host + ":" + r.port);
    });
    return Object.keys(by).map(function (k) { return by[k]; })
      .sort(function (a, b) { return (b.gaps.length ? 1 : 0) - (a.gaps.length ? 1 : 0) || b.weight - a.weight || b.gaps.length - a.gaps.length; });
  };

  /** Migration deadlines by jurisdiction, each with its official source. Dates are the end of the year named unless shown. */
  L.REGIONS = {
    ca: { name: "Canada", by: "Canadian Centre for Cyber Security, ITSM.40.001", url: "https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001",
      items: [["2026-04-30", "Federal departments have an initial migration plan (then report yearly)"], ["2031-12-31", "High-priority systems migrated"], ["2035-12-31", "All remaining systems migrated"]] },
    us: { name: "United States (federal)", by: "NIST IR 8547 (final, October 2026), Executive Order 14412 and OMB M-26-15", url: "https://csrc.nist.gov/pubs/ir/8547/final",
      items: [["2030-12-31", "High-value assets and high-impact systems use post-quantum key establishment"], ["2031-01-01", "RSA, ECDH and ECDSA deprecated at every key size"], ["2031-12-31", "High-value assets and high-impact systems use post-quantum signatures"], ["2036-01-01", "RSA, ECDH and ECDSA disallowed"]] },
    nss: { name: "US national security systems (CNSA 2.0)", by: "NSA, CNSA 2.0", url: "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF", needs1024: true,
      items: [["2025-12-31", "Web servers and cloud services support and prefer CNSA 2.0 (ML-KEM-1024)"], ["2026-12-31", "VPNs and routers support and prefer CNSA 2.0"], ["2030-12-31", "VPNs and routers use CNSA 2.0 only"], ["2033-12-31", "Web servers and cloud services use CNSA 2.0 only"]] },
    eu: { name: "European Union", by: "EU Coordinated Implementation Roadmap (June 2025)", url: "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography",
      items: [["2026-12-31", "Member States have national plans; pilots for high- and medium-risk uses"], ["2030-12-31", "High-risk uses migrated (critical infrastructure, data secret for 10+ years)"], ["2035-12-31", "Medium- and low-risk uses migrated as far as feasible"]] },
    uk: { name: "United Kingdom", by: "NCSC, Timelines for migration to post-quantum cryptography", url: "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines",
      items: [["2028-12-31", "Migration goals set, full discovery done, initial plan built"], ["2031-12-31", "Highest-priority migration done, plan refined"], ["2035-12-31", "Migration of all systems, services and products complete"]] },
    au: { name: "Australia", by: "ASD, Information Security Manual and Planning for post-quantum cryptography", url: "https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography", needs1024: true,
      items: [["2026-12-31", "A refined transition plan"], ["2030-12-31", "Traditional asymmetric cryptography (RSA, DH, ECDH, ECDSA) no longer used; ML-KEM-1024 for key agreement"]] }
  };
  /** Pure: a region's milestones with how far away each is from `now` (ms): [{ date, what, days, past }]. */
  L.deadlines = function (region, now) {
    var r = L.REGIONS[region] || L.REGIONS.ca, t = Number.isFinite(now) ? now : Date.now();
    return r.items.map(function (x) { var d = Date.parse(x[0] + "T23:59:59Z"), days = Math.floor((d - t) / 86400000); return { date: x[0], what: x[1], days: days, past: days < 0 }; });
  };

  /** Mosca's inequality: data sent before migration ends stays exposed until (migration end + how long it must stay secret).
   *  If that is later than a cryptographically relevant quantum computer (CRQC) arrives, recorded traffic can be read.
   *  Scenarios are the Global Risk Institute's Quantum Threat Timeline Report 2025 expert survey ranges. */
  L.CRQC = [{ years: 10, chance: "28% to 49%" }, { years: 15, chance: "51% to 70%" }];
  L.CRQC_SOURCE = { by: "Global Risk Institute, Quantum Threat Timeline Report 2025", url: "https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/" };
  L.mosca = function (shelfYears, migrateYears, nowYear) {
    var x = Math.max(0, Math.min(100, Math.floor(+shelfYears || 0))), y = Math.max(0, Math.min(30, Math.floor(+migrateYears || 0))), n = Math.floor(+nowYear || new Date().getUTCFullYear());
    var until = n + y + x;
    return { shelf: x, migrate: y, migrated_by: n + y, exposed_until: until,
      scenarios: L.CRQC.map(function (c) { var at = n + c.years; return { years: c.years, year: at, chance: c.chance, at_risk: until > at, margin: at - until }; }) };
  };

  /** What to change, by what terminates TLS: the edge network first (visitors' encryption ends there), then the server
   *  software from its Server header. -> { who, text, url } or null. Every claim here is from the vendor's own page. */
  L.fixFor = function (server, edge) {
    var e = edge && edge.provider ? String(edge.provider) : "", sv = String(server || "");
    if (e === "Cloudflare") return { who: "Cloudflare", text: "Visitors' encryption ends at Cloudflare's edge, which offers X25519MLKEM768. The connection from Cloudflare to your own server is separate: give the origin post-quantum TLS 1.3 too.", url: "" };
    if (e === "Akamai") return { who: "Akamai", text: "Akamai turned on X25519MLKEM768 by default for client connections on its Enhanced TLS network (generally available August 2026); the Akamai-to-origin leg is opt-in, so turn it on and give the origin post-quantum TLS 1.3.", url: "https://www.akamai.com/blog/security/future-proofing-internet-akamai-achieves-end-to-end-pqc" };
    if (e === "Fastly") return { who: "Fastly", text: "Fastly offers ML-KEM to clients (since April 2025) and to origins when it is turned on for the backend (since January 2026); the origin must support TLS 1.3 with X25519MLKEM768.", url: "https://www.fastly.com/blog/post-quantum-key-exchange-origins/" };
    if (e) return { who: e, text: "Visitors' encryption ends at " + e + "'s edge: check its post-quantum setting for client connections and for the connection back to your server.", url: "" };
    if (/^nginx/i.test(sv)) return { who: "nginx", text: "Run nginx on OpenSSL 3.5 or later, which offers X25519MLKEM768 first by default (leave ssl_ecdh_curve at its default), or set: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", url: "" };
    if (/^Apache(\/|$| )/i.test(sv)) return { who: "Apache httpd", text: "With OpenSSL 3.5 or later: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1", url: "" };
    if (/^Microsoft-IIS/i.test(sv) || /^Microsoft-HTTPAPI/i.test(sv)) return { who: "Windows (Schannel)", text: "Windows Server 2025 has hybrid ML-KEM in TLS 1.3 from the July 14, 2026 update (KB5099536), switched off by default: turn the ML-KEM groups on. Microsoft's Windows TLS 1.3 and post-quantum FAQ explains how.", url: "https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389" };
    if (/coyote|jetty|tomcat/i.test(sv)) return { who: "Java", text: "JDK 27 offers X25519MLKEM768 first by default (JEP 527); older JDKs have no post-quantum TLS.", url: "https://openjdk.org/jeps/527" };
    return { who: "", text: "Use a TLS library with ML-KEM and put X25519MLKEM768 first: OpenSSL 3.5 or later, BoringSSL, Go 1.24 or later, Java 27, or Windows Server 2025 with the July 2026 update.", url: "" };
  };
  /** Advice by kind of service for hosts other than the main site (their software is not known from here). */
  L.CLASS_FIX = {
    mail: { text: "Mail servers take this from their TLS library: run them on OpenSSL 3.5 or later, or on Windows Server 2025 with the July 2026 update and the ML-KEM groups turned on, and check their own group or curve settings do not leave X25519MLKEM768 out.", url: "" },
    remote: { text: "Ask the VPN vendor for a release with hybrid ML-KEM in its TLS handshake (and in IKEv2 for IPsec), then upgrade: remote access carries credentials and internal traffic for years.", url: "" }
  };
  L.SSH_FIX = { text: "OpenSSH 9.0 and later offer sntrup761x25519-sha512, 9.9 and later mlkem768x25519-sha256 (the default since 10.0): update the server, or check KexAlgorithms has not removed them.", url: "https://www.openssh.com/pq.html" };

  /** Pure: everything learned -> the plan: { summary, steps: [{ when: "now"|"next"|"plan", title, text, url }] }.
   *  probe: /api/pq/probe on the main name; p: the posture facts; region: a key of REGIONS. */
  L.plan = function (domain, rows, probe, p, region) {
    var b = L.base(domain) || "this domain", steps = [], reg = L.REGIONS[region] || L.REGIONS.ca;
    var svc = L.services(rows), t = probe && probe.tls && typeof probe.tls === "object" ? probe.tls : null;
    var fix = L.fixFor(p && p.server, p && p.edge);
    function add(when, title, text, url) { steps.push({ when: when, title: title, text: text, url: url || "" }); }
    var list = function (a) { return a.slice(0, 4).join(", ") + (a.length > 4 ? " and " + (a.length - 4) + " more" : ""); };
    var tls12 = (rows || []).filter(function (r) { return r.exists !== false && r.reason === "tls"; }).map(function (r) { return r.host + ":" + r.port; });
    if (t && t.tls === "1.2" && tls12.indexOf(b + ":443") < 0) tls12.unshift(b + ":443");
    if (tls12.length) add("now", "Turn on TLS 1.3", "Post-quantum key exchange exists only in TLS 1.3. These answer with TLS 1.2 only: " + list(tls12) + ".");
    // the software named by the main site's Server header (or its edge) only says how the main site is run: other hosts
    // (mail, VPN, sign-in) are usually other machines, so they get the advice for their kind of service instead
    var mainNames = [b, "www." + b];
    svc.forEach(function (c) {
      var gaps = c.gaps.filter(function (g) { return tls12.indexOf(g) < 0; });     // TLS 1.2-only names are in the step above
      if (!gaps.length) return;
      var onMain = gaps.every(function (g) { return mainNames.indexOf(g.split(":")[0]) >= 0; });
      var how = c.key === "ssh" ? L.SSH_FIX : onMain ? fix : L.CLASS_FIX[c.key] || L.fixFor("", null);
      add(c.weight >= 3 ? "now" : "next", "Make " + c.noun + " post-quantum",
        (c.weight >= 3 ? "Traffic here carries long-lived secrets (credentials, internal data), the first target for harvest now, decrypt later. " : "") +
        gaps.length + " of " + c.total + " not post-quantum: " + list(gaps) + ". " + how.text, how.url);
    });
    if (t && t.supports_pq === true && !t.chosen_pq && !t.draft_only) add("now", "Prefer the post-quantum group on " + b, b + " supports " + String(t.supports).replace(/[^\w.-]/g, "") + " but picks " + String(t.chosen).replace(/[^\w.-]/g, "") + " when a client offers both. Put X25519MLKEM768 first in the server's group list.", fix.url);
    if (reg.needs1024 && t && t.tls === "1.3" && !t.mlkem1024) add("next", "Add ML-KEM-1024", reg.name + " requires ML-KEM-1024 for key establishment; " + b + " offers no ML-KEM-1024 group. Add MLKEM1024 (the CNSA 2.0 TLS profile) or the SecP384r1MLKEM1024 hybrid alongside X25519MLKEM768.", reg.url);
    if (p && p.edge && p.edge.provider && fix.who === p.edge.provider) add("next", "Cover the second leg", "Visitors' encryption ends at " + p.edge.provider + "'s edge. The connection from there to your own server is encrypted separately, and a recording of that leg is as useful to an attacker as the first: give your origin server post-quantum TLS 1.3 too (OpenSSL 3.5 or later, or your platform's equivalent)" + (fix.url ? ". " + fix.who + "'s note on its origin connections is linked." : "."), fix.url);
    if (p && p.mx === true) add("next", "Ask about inbound mail", "Mail from other servers arrives on port 25, which CyberView cannot test: Cloudflare's network, where the checker runs, does not allow outbound port 25. Ask your mail provider or check your mail server's TLS library: the same ML-KEM groups apply to SMTP STARTTLS.");
    var c = p && p.certs && typeof p.certs === "object" ? p.certs : null;
    if (c && Number.isFinite(c.newest_days) && c.newest_days > 100) add("plan", "Automate certificate renewal", "The newest certificate is valid for " + c.newest_days + " days. Public certificates are capped at 100 days from March 15, 2027 and 47 days from March 15, 2029 (CA/Browser Forum ballot SC-081), and automated renewal is also how certificates will move to post-quantum signatures.", "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/");
    var lf = p && p.served && Array.isArray(p.served.chain) && p.served.chain[0];
    if (lf && (lf.pq_key || lf.pq_sig)) add("plan", "Keep the post-quantum certificate", b + " already serves a post-quantum signed certificate: check every client you serve accepts it.", reg.url);
    else add("plan", "Plan for post-quantum certificates", (lf ? "Your certificate uses " + (lf.key === "RSA" ? "RSA " + (lf.key_bits || "") : lf.key === "EC" ? "ECDSA " + (lf.curve || "") : lf.key) + " signed with " + lf.sig + ". " : "") + "Certificates and DNSSEC still sign with RSA or ECDSA everywhere on the public web. That is not a harvest-now risk, but the timeline you picked (" + reg.name + ") retires them too: keep an inventory and choose suppliers who will support ML-DSA.", reg.url);
    add("plan", "Add this to your cryptographic inventory", "Download the CBOM (CycloneDX) with the button at the top and keep it with your inventory; retest after each change.");
    var tested = svc.reduce(function (a, x) { return a + x.total; }, 0), ok = svc.reduce(function (a, x) { return a + x.pq; }, 0);
    var worst = svc.filter(function (x) { return x.gaps.length && x.weight >= 3; }).map(function (x) { return x.noun; });
    var joined = worst.length > 1 ? worst.slice(0, -1).join(", ") + " and " + worst[worst.length - 1] : worst.join("");
    var summary = tested ? ok + " of " + tested + " tested services on " + b + " are post-quantum" + (worst.length ? "; the riskiest gaps are " + joined + "." : ".") : "";
    return { summary: summary, steps: steps, services: svc };
  };

  // ---------------------------------------------------------------- two engines, one answer (round 1, 2026-12-10)

  /** Pure: Radar's reading (row.pq) beside CyberView's own (row.own = the probe's tls verdict, or { error }) ->
   *  { state: "agree" | "prefers-classical" | "disagree" | "single", text }. Radar offers a post-quantum and a classical key
   *  share at once, like a browser, so it shows what browsers get; CyberView's test offers no key, so it shows what the
   *  server prefers and supports. */
  L.consensus = function (row) {
    var o = row && row.own;
    if (!row || typeof row.pq !== "boolean" || row.by === "probe" || row.by === "ssh") return null;
    if (!o || typeof o !== "object" || o.error || !o.tls) {
      var why = o && o.error === "blocked" ? "could not connect, because the address is on Cloudflare's network, which the checker may not open connections to" : "got no usable answer";
      return { state: "single", text: "Radar's reading only: CyberView's own test " + why + "." };
    }
    var radar = row.pq === true && !row.draft;
    if (o.tls === "1.2") return { state: "disagree", text: "Engines disagree: Radar agreed TLS 1.3, CyberView's test got TLS 1.2. Servers behind this name may be set up differently (a load balancer with mixed back ends)." };
    if (radar && o.chosen_pq) return { state: "agree", text: "Both engines agree." };
    if (!radar && o.supports_pq === false) return { state: "agree", text: "Both engines agree: no post-quantum group at all." };
    if (!radar && o.supports_pq === true && !o.chosen_pq) return { state: "prefers-classical", text: "Both engines agree: it supports " + String(o.supports).replace(/[^\w.-]/g, "") + " but prefers a classical group, so browsers get classical. Put the post-quantum group first." };
    if (!radar && o.chosen_pq) return { state: "disagree", text: "Engines differ: asked to choose, the server picks " + String(o.chosen).replace(/[^\w.-]/g, "") + ", but when a client sends a classical key share too (as browsers do) it takes that one to save a round trip. Browsers get classical; make it accept the post-quantum share." };
    if (radar && o.supports_pq === false) return { state: "disagree", text: "Engines disagree: Radar got post-quantum, CyberView's test found no post-quantum group. Servers behind this name may be set up differently (a load balancer with mixed back ends): check every one." };
    return { state: "agree", text: "Both engines agree." };
  };
  /** Pure: rows -> { agree, differ, single, checked } counts of the consensus states. */
  L.consensusCount = function (rows) {
    var c = { agree: 0, differ: 0, single: 0, checked: 0 };
    (rows || []).forEach(function (r) { var k = L.consensus(r); if (!k) return; c.checked++; if (k.state === "agree" || k.state === "prefers-classical") c.agree++; else if (k.state === "single") c.single++; else c.differ++; });
    return c;
  };

  /** Which clients get a post-quantum connection, from what they offer by default (vendors' own documentation; see the
   *  How it works tab) and what the main name supports and picks. Browsers send an X25519MLKEM768 key share with a classical
   *  one, so for them the browser-like reading (Radar's, else the server's own pick) decides. */
  L.CLIENTS = [
    { name: "Chrome, Edge, Brave, Opera", since: "Chrome and Edge 131, Opera 116 (desktop and Android)", offers: ["X25519MLKEM768"], browser: true },
    { name: "Firefox", since: "132 on desktop, 145 on Android", offers: ["X25519MLKEM768"], browser: true },
    { name: "Safari and apps on Apple devices", since: "iOS, iPadOS and macOS 26", offers: ["X25519MLKEM768"], browser: true, apple: true },
    { name: "curl and tools on OpenSSL 3.5+", since: "OpenSSL 3.5 (e.g. Ubuntu 25.10 and later)", offers: ["X25519MLKEM768"] },
    { name: "Go programs", since: "Go 1.24", offers: ["X25519MLKEM768", "SecP256r1MLKEM768"] },
    { name: "Java programs", since: "JDK 27", offers: ["X25519MLKEM768"] },
    { name: "Windows apps using Schannel", since: "Windows 11 and Server 2025 updates of 2026, switched off by default", offers: [] }
  ];
  /** Pure: (main row, main probe verdict) -> [{ name, since, result: "pq" | "classical" | "unknown", why }]. */
  L.clients = function (mainRow, probeTls) {
    var t = probeTls && typeof probeTls === "object" && probeTls.tls ? probeTls : null;
    var groups = t && Array.isArray(t.groups) ? t.groups : [];
    var browserPq = mainRow && typeof mainRow.pq === "boolean" ? mainRow.pq === true && !mainRow.draft : t ? t.chosen_pq === true : null;
    var split = !!(mainRow && Array.isArray(mainRow.issues) && mainRow.issues.indexOf("splitClientHello") >= 0);
    return L.CLIENTS.map(function (c) {
      var overlap = c.offers.filter(function (g) { return groups.indexOf(g) >= 0; });
      var res = "unknown", why = "";
      if (!c.offers.length) { res = "classical"; why = "Offers no post-quantum group until an administrator turns it on."; }
      else if (t && t.tls === "1.2") { res = "classical"; why = "The server speaks TLS 1.2 only."; }
      else if (c.browser && browserPq !== null) { res = browserPq ? "pq" : "classical"; why = browserPq ? "" : overlap.length ? "The server supports it but takes the classical key share browsers also send." : "The server supports none of the groups it offers."; }
      else if (t && t.tls) {
        res = overlap.length ? (t.chosen_pq || browserPq ? "pq" : "classical") : "classical";
        why = overlap.length ? (res === "pq" ? "" : "The server supports " + overlap[0] + " but prefers a classical group.") : groups.length ? "The server's post-quantum groups (" + groups.join(", ") + ") are not ones it offers." : "The server supports no post-quantum group.";
      }
      // no own test: Radar's reading still shows the server takes its group when a classical share comes with it, which
      // is how these clients send it too
      else if (mainRow && mainRow.pq === true && !mainRow.draft && c.offers.indexOf(String(mainRow.kex || "")) >= 0) { res = "pq"; why = "The server took " + mainRow.kex + " in Radar's test."; }
      if (c.apple && split) why = (why ? why + " " : "") + "Radar saw this server refuse a large greeting split over two packets: Apple warns such servers can fail to connect with iOS 26 and macOS 26.";
      return { name: c.name, since: c.since, result: res, why: why };
    });
  };

  // ---------------------------------------------------------------- scorecard and benchmark (round 3, 2026-12-10)

  /** Pure: CyberView's readiness scorecard, four areas scored 0-100 (null when nothing could be measured), and their mean.
   *  - Exposure: the share of tested services that are post-quantum, each weighted by its harvest-now weight (3/2/1).
   *  - Configuration: the main name picks post-quantum when offered both (50), no TLS 1.2-only names (25), both engines
   *    agree everywhere they both read (25).
   *  - Agility: the newest certificate's lifetime, a sign of automated renewal (100 at 100 days or less, 60 at 200, else 20).
   *  - Rules: of the chosen jurisdiction's checks, the share met: every high-risk service post-quantum, every service
   *    post-quantum, and ML-KEM-1024 where it is required. */
  /** Pure: is the domain served from Cloudflare's network (its edge header, or the network that routes it)? CyberView's
   *  own handshake test runs on Cloudflare Workers, which may not open connections to Cloudflare's own addresses. */
  L.onCloudflare = function (p) {
    return !!(p && typeof p === "object" && ((p.edge && p.edge.provider === "Cloudflare") || (p.routing && +p.routing.asn === 13335)));
  };

  /** Pure: the main name's 443 row (the domain's, else www's) with a Radar reading, or null. */
  L.mainRow = function (domain, rows) {
    var b = L.base(domain), ok = function (h) { return (rows || []).filter(function (r) { return r.host === h && +r.port === 443 && typeof r.pq === "boolean" && r.by !== "probe"; })[0]; };
    return ok(b) || ok("www." + b) || null;
  };

  /** Score from checks [{ pts, ok: true|false|null }]: the share of the points that could be measured, or null. A check
   *  that could not be read is left out, never counted against the domain. */
  function scoreOf(checks) {
    var got = 0, all = 0;
    checks.forEach(function (x) { if (x.ok === null) return; all += x.pts; if (x.ok) got += x.pts; });
    return all ? Math.round(100 * got / all) : null;
  }

  L.scorecard = function (domain, rows, probe, p, region) {
    var svc = L.services(rows), t = probe && probe.tls && typeof probe.tls === "object" ? probe.tls : null, reg = L.REGIONS[region] || L.REGIONS.ca;
    var b = L.base(domain) || "the main site", cf = L.onCloudflare(p), main = L.mainRow(domain, rows);
    var w = 0, wpq = 0;
    svc.forEach(function (c) { w += c.weight * c.total; wpq += c.weight * c.pq; });
    var exposure = w ? Math.round(100 * wpq / w) : null;
    // configuration: three checks, each measured or left out
    var conf = [];
    if (t || svc.length) {
      var cc = L.consensusCount(rows), tls12 = (rows || []).some(function (r) { return r.exists !== false && r.reason === "tls"; }) || !!(t && t.tls === "1.2");
      var pref = { pts: 50, label: "Picks post-quantum when a client offers both", ok: null, note: "" };
      if (t && t.tls) { pref.ok = t.tls !== "1.2" && t.chosen_pq === true; pref.note = "CyberView's own handshake test on " + b + "."; }
      else if (main) { pref.ok = main.pq === true && !main.draft; pref.note = "Read by Radar, which offers a post-quantum and a classical key share together, as browsers do."; }
      else pref.note = "Neither test read " + b + ".";
      conf.push(pref);
      conf.push({ pts: 25, label: "No name answers with TLS 1.2 only", ok: !tls12, note: "" });
      var both = cc.checked - cc.single;
      conf.push({ pts: 25, label: "Both engines agree", ok: both > 0 ? cc.differ === 0 : null,
        note: both > 0 ? (cc.differ ? cc.differ + " of " + both + " read by both differ." : "Agree on all " + both + " read by both.") :
          cf ? "Not measured: CyberView's own test cannot connect to sites on Cloudflare's network, so Radar read them alone." : "Not measured: only Radar could read these names." });
    }
    var c = p && p.certs && typeof p.certs === "object" ? p.certs : null, life = c && Number.isFinite(c.newest_days) ? c.newest_days : null;
    var agility = life === null ? null : life <= 100 ? 100 : life <= 200 ? 60 : 20;
    var checks = [];
    if (svc.length) {
      var high = svc.filter(function (x) { return x.weight >= 3; });
      if (high.length) checks.push({ pts: 1, label: "Every high-risk service is post-quantum (remote access, mail, SSH, sign-in)", ok: high.every(function (x) { return !x.gaps.length; }) });
      checks.push({ pts: 1, label: "Every tested service is post-quantum", ok: svc.every(function (x) { return !x.gaps.length; }) });
    }
    if (reg.needs1024) checks.push({ pts: 1, label: "Offers ML-KEM-1024", ok: t && t.tls ? !!t.mlkem1024 : null, note: t && t.tls ? "" : "Not measured: only CyberView's own test can see every group a server supports." });
    var parts = [
      { key: "exposure", label: "Harvest-now exposure", score: exposure, text: exposure === null ? "Nothing answered." : "Post-quantum share of tested services; remote access, mail, SSH and sign-in count three times as much as websites.", checks: [] },
      { key: "config", label: "Configuration", score: scoreOf(conf), text: "How the servers are set up for post-quantum key exchange.", checks: conf },
      { key: "agility", label: "Crypto agility", score: agility, text: life === null ? "No certificate found in the public logs." : "Certificate lifetime " + life + " days. Short lifetimes mean automated renewal, which is how certificates will move to post-quantum.", checks: [] },
      { key: "rules", label: "Rules: " + reg.name, score: scoreOf(checks), text: "Measured against this jurisdiction's roadmap.", checks: checks }
    ];
    var got = parts.filter(function (x) { return x.score !== null; });
    var overall = got.length ? Math.round(got.reduce(function (a, x) { return a + x.score; }, 0) / got.length) : null;
    return { overall: overall, parts: parts };
  };

  /** Pure: the weekly tracker (site/data/pq-tracker.json) -> how organizations' main sites compare:
   *  { overall: { pq, tested }, groups: [{ name, pq, tested }], mine: group name when the domain is tracked, or "" }. */
  L.benchmark = function (tracker, domain) {
    if (!tracker || typeof tracker !== "object" || !Array.isArray(tracker.groups)) return null;
    var res = tracker.results && typeof tracker.results === "object" ? tracker.results : {}, b = L.base(domain), mine = "", all = { pq: 0, tested: 0 };
    var groups = tracker.groups.slice(0, 30).map(function (g) {
      var hosts = Array.isArray(g.hosts) ? g.hosts : [], out = { name: String(g.name || "").slice(0, 80), pq: 0, tested: 0 };
      hosts.forEach(function (h) {
        var r = res[h.host];
        if (L.base(h.host) === b) mine = out.name;
        if (!r || typeof r.pq !== "boolean") return;
        out.tested++; all.tested++;
        if (r.pq) { out.pq++; all.pq++; }
      });
      return out;
    }).filter(function (g) { return g.tested; });
    if (!all.tested) return null;
    return { overall: all, groups: groups, mine: mine, updated_at: String(tracker.updated_at || "").slice(0, 10) };
  };

  // ---------------------------------------------------------------- the CBOM (CycloneDX 1.6, made in the browser)
  var KEX = {
    X25519MLKEM768: { prim: "kem", ps: "768", curve: "x25519", q: 3, c: 128 }, SecP256r1MLKEM768: { prim: "kem", ps: "768", curve: "secp256r1", q: 3, c: 128 },
    SecP384r1MLKEM1024: { prim: "kem", ps: "1024", curve: "secp384r1", q: 5, c: 192 }, MLKEM512: { prim: "kem", ps: "512", q: 1, c: 128 },
    MLKEM768: { prim: "kem", ps: "768", q: 3, c: 192 }, MLKEM1024: { prim: "kem", ps: "1024", q: 5, c: 256 },
    X25519Kyber768Draft00: { prim: "kem", ps: "768", curve: "x25519", q: 3, c: 128 },
    X25519: { prim: "key-agree", curve: "x25519", q: 0, c: 128 }, secp256r1: { prim: "key-agree", curve: "secp256r1", q: 0, c: 128 },
    secp384r1: { prim: "key-agree", curve: "secp384r1", q: 0, c: 192 }, P256: { prim: "key-agree", curve: "secp256r1", q: 0, c: 128 },
    "mlkem768x25519-sha256": { prim: "kem", ps: "768", curve: "x25519", q: 3, c: 128 }, "sntrup761x25519-sha512": { prim: "kem", ps: "761", curve: "x25519", q: 1, c: 128 },
    "curve25519-sha256": { prim: "key-agree", curve: "x25519", q: 0, c: 128 }
  };
  /** Pure: findings -> a CycloneDX 1.6 BOM object with cryptographic-asset components (algorithms and the TLS and SSH
   *  endpoints that use them). serial: a UUID made by the caller; now: an ISO time. Nothing is sent anywhere. */
  L.cbom = function (domain, rows, probe, p, serial, now) {
    var b = L.base(domain), algs = {}, comps = [];
    function alg(name) {
      var n = String(name || "").replace(/[^\w@.-]/g, "").slice(0, 60);
      if (!n) return "";
      var ref = "crypto/algorithm/" + n;
      if (!algs[ref]) {
        var k = KEX[n] || KEX[n.replace(/@.*$/, "")] || null, ap = { primitive: k ? k.prim : "unknown", cryptoFunctions: k && k.prim === "kem" ? ["keygen", "encapsulate", "decapsulate"] : ["keygen", "keyderive"] };
        if (k && k.ps) ap.parameterSetIdentifier = k.ps;
        if (k && k.curve) ap.curve = k.curve;
        if (k) { ap.classicalSecurityLevel = k.c; ap.nistQuantumSecurityLevel = k.q; }
        algs[ref] = { type: "cryptographic-asset", name: n, "bom-ref": ref, cryptoProperties: { assetType: "algorithm", algorithmProperties: ap } };
      }
      return ref;
    }
    (rows || []).forEach(function (r) {
      if (r.exists === false || !(typeof r.pq === "boolean" || r.reason === "tls")) return;     // no TLS at all: nothing to list
      var ssh = +r.port === 22, refs = [], a = r.kex ? alg(r.kex) : "";
      if (a) refs.push(a);
      var props = [{ name: "cyberview:host", value: r.host }, { name: "cyberview:port", value: String(r.port) },
        { name: "cyberview:post-quantum", value: r.pq === true && !r.draft ? "true" : "false" },
        { name: "cyberview:service", value: L.serviceOf(r) },
        { name: "cyberview:source", value: ssh ? "CyberView SSH key exchange offer" : r.by === "probe" ? "CyberView handshake test" : "Cloudflare Radar post-quantum TLS test" }];
      if (r.reason === "tls") props.push({ name: "cyberview:note", value: "no TLS 1.3" });
      var pp = { type: ssh ? "ssh" : "tls" };
      if (!ssh && r.reason !== "tls") pp.version = "1.3";
      if (refs.length) pp.cryptoRefArray = refs;
      comps.push({ type: "cryptographic-asset", name: (ssh ? "SSH " : "TLS ") + r.host + ":" + r.port, "bom-ref": "crypto/protocol/" + (ssh ? "ssh" : "tls") + "@" + r.host + ":" + r.port,
        cryptoProperties: { assetType: "protocol", protocolProperties: pp }, properties: props });
    });
    var t = probe && probe.tls && typeof probe.tls === "object" ? probe.tls : null;
    if (t && Array.isArray(t.groups)) t.groups.forEach(alg);
    var c = p && p.certs && typeof p.certs === "object" ? p.certs : null;
    (c && Array.isArray(c.keys) ? c.keys : []).forEach(function (k) {
      var m = /^(RSA) (\d+)$|^(ECDSA) (P-\d+)$/.exec(String(k)), ref = "crypto/algorithm/certificate-key-" + String(k).replace(/[^\w-]/g, "-");
      if (!m || algs[ref]) return;
      var ap = { primitive: "signature", cryptoFunctions: ["sign", "verify"], nistQuantumSecurityLevel: 0 };
      if (m[1]) ap.parameterSetIdentifier = m[2]; else ap.curve = m[4] === "P-256" ? "secp256r1" : m[4] === "P-384" ? "secp384r1" : m[4];
      algs[ref] = { type: "cryptographic-asset", name: m[1] ? "RSA-" + m[2] : "ECDSA-" + m[4], "bom-ref": ref, cryptoProperties: { assetType: "algorithm", algorithmProperties: ap },
        properties: [{ name: "cyberview:use", value: "certificate key (from public certificate transparency logs)" }] };
    });
    var sv = p && p.served && Array.isArray(p.served.chain) ? p.served.chain : [];
    sv.forEach(function (x, i) {
      var sigRef = alg(String(x.sig || "").replace(/[^\w-]/g, "-"));
      if (sigRef && algs[sigRef]) {
        var ap = algs[sigRef].cryptoProperties.algorithmProperties;
        ap.primitive = "signature"; ap.cryptoFunctions = ["sign", "verify"]; ap.nistQuantumSecurityLevel = x.pq_sig ? 2 : 0;
        delete ap.parameterSetIdentifier; delete ap.curve; delete ap.classicalSecurityLevel;
      }
      var cp = { subjectName: "CN=" + String(x.subject || "").slice(0, 80), issuerName: "CN=" + String(x.issuer || "").slice(0, 80), certificateFormat: "X.509" };
      if (x.not_before) cp.notValidBefore = x.not_before;
      if (x.not_after) cp.notValidAfter = x.not_after;
      if (sigRef) cp.signatureAlgorithmRef = sigRef;
      comps.push({ type: "cryptographic-asset", name: (i ? "Certificate " + (i + 1) + " in chain: " : "Certificate: ") + String(x.subject || "").slice(0, 80), "bom-ref": "crypto/certificate/" + (b || "domain") + "/" + i,
        cryptoProperties: { assetType: "certificate", certificateProperties: cp },
        properties: [{ name: "cyberview:public-key", value: x.key === "RSA" ? "RSA " + (x.key_bits || "") : x.key === "EC" ? "ECDSA " + (x.curve || "") : String(x.key || "") },
          { name: "cyberview:source", value: "served by " + String(p.served_host || b) + " (CyberView TLS 1.2 handshake)" }] });
    });
    Object.keys(algs).sort().forEach(function (k) { comps.unshift(algs[k]); });
    return { bomFormat: "CycloneDX", specVersion: "1.6", serialNumber: "urn:uuid:" + String(serial || "").replace(/[^0-9a-f-]/gi, ""), version: 1,
      metadata: { timestamp: String(now || ""), tools: { components: [{ type: "application", name: "CyberView Post-quantum check", publisher: "CyberView Tools" }] },
        component: { type: "application", name: b || "domain", "bom-ref": "domain/" + (b || "domain") } },
      components: comps };
  };

  if (typeof module !== "undefined" && module.exports) module.exports = L; else root.CVPQ = L;
})(typeof window !== "undefined" ? window : this);
