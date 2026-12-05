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

  if (typeof module !== "undefined" && module.exports) module.exports = L; else root.CVPQ = L;
})(typeof window !== "undefined" ? window : this);
