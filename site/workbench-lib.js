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

  /* ---- versions (match schema section 5: schemes, normalisation, equality, text patterns) ----
     Every comparison below answers -1, 0 or 1, or null when the scheme cannot order the two strings with confidence; a null
     always becomes "check", never a guess. Each scheme follows its own published rules and is tested against that scheme's
     own tool and a separate reference implementation (tests/unit/match-versions.test.mjs). */
  function numCmp(p, q) { p = p.replace(/^0+(?=\d)/, ""); q = q.replace(/^0+(?=\d)/, ""); return p.length !== q.length ? (p.length < q.length ? -1 : 1) : p < q ? -1 : p > q ? 1 : 0; }
  function strCmp(p, q) { return p < q ? -1 : p > q ? 1 : 0; }
  var isN = function (w) { return /^\d+$/.test(w); }, isZ = function (w) { return /^0+$/.test(w); };

  // generic: dotted parts, numbers as numbers. A letter part directly after a release number: "rc", "beta", "alpha", "pre",
  // "dev" (and a/b before a number, as in 2.0b1) mark a build BEFORE that release; other letters (OpenSSH 9.8p1, OpenSSL
  // 1.0.2k, ProFTPD 1.3.5a) a patch AFTER it (desktop engine patch 0003). Each answer also says whether it is sure.
  function parts(v) { return String(v || "").toLowerCase().replace(/^v/, "").split(/[.\-_+~:]/).reduce(function (a, p) { return a.concat(p.match(/\d+|[a-z]+/g) || []); }, []); }
  var PRE = { rc: 1, alpha: 1, beta: 1, pre: 1, dev: 1, snapshot: 1, preview: 1, nightly: 1, cr: 1, m: 1 };
  var CORE = { alpha: 1, beta: 1, pre: 1, rc: 1 };     // the only pre-release words the schema orders among themselves
  function isPre(t, i) { var w = t[i]; return !!PRE[w] || ((w === "a" || w === "b") && isN(t[i + 1] || "")); }
  function restZero(t, i) { for (; i < t.length; i++) if (!isZ(t[i])) return false; return true; }
  function gen(a, b) {
    var x = parts(a), y = parts(b), n = Math.max(x.length, y.length);
    for (var i = 0; i < n; i++) {
      var p = x[i], q = y[i];
      if (p === undefined || q === undefined) {            // one version has ended: the other's next part decides (1.0 == 1; 9.8p1 > 9.8; 7.2rc1 < 7.2)
        var t = p === undefined ? y : x, sign = p === undefined ? -1 : 1;
        for (var j = i; j < t.length; j++) {
          if (!isN(t[j])) return [isPre(t, j) ? -sign : sign, isPre(t, j) || t[j].length <= 2];
          if (!isZ(t[j])) return [sign, true];
        }
        return [0, true];
      }
      var pn = isN(p), qn = isN(q);
      if (pn && qn) { var d = numCmp(p, q); if (d) return [d, true]; }
      else if (pn !== qn) {                                // 7.2.1 is later than 7.2.rc; 1.0.2k is later than 1.0.2.0
        var lt = pn ? y : x, pre = isPre(lt, i);
        return [(pn ? 1 : -1) * (pre ? 1 : -1), pre || (lt[i].length <= 2 && isZ(pn ? p : q) && restZero(pn ? x : y, i + 1))];
      } else if (p !== q) {
        var ap = isPre(x, i), bp = isPre(y, i);
        return [ap !== bp ? (ap ? -1 : 1) : strCmp(p, q), ap && bp ? !!(CORE[p] && CORE[q]) : ap !== bp ? (ap ? q : p).length <= 2 : p.length <= 2 && q.length <= 2];
      }
    }
    return [0, true];
  }
  function genericCmp(a, b) {
    var ok = function (s) { return s.length <= 64 && /^[0-9a-z][0-9a-z.\-_+~:]*$/i.test(s) && /\d/.test(s); };
    if (!ok(a) || !ok(b)) return null;
    var g = gen(a, b); return g[1] ? g[0] : null;
  }

  // openssh: OpenBSD release numbers, then the portable build pN; the bare release sorts before its first portable build
  function sshCmp(a, b) {
    var p = function (s) { var m = /^(\d+(?:\.\d+)*)(?:p(\d+))?$/i.exec(s.replace(/:/g, "")); return m ? [m[1].split("."), m[2] === undefined ? null : m[2]] : null; };
    var x = p(a), y = p(b); if (!x || !y) return null;
    for (var i = 0; i < Math.max(x[0].length, y[0].length); i++) { var c = numCmp(x[0][i] || "0", y[0][i] || "0"); if (c) return c; }
    if (x[1] === null || y[1] === null) return x[1] === y[1] ? 0 : x[1] === null ? -1 : 1;
    return numCmp(x[1], y[1]);
  }
  // windows_build: up to four numbers (10.0.19045.4529), part by part
  function winCmp(a, b) {
    var re = /^\d+(?:\.\d+){1,3}$/; if (!re.test(a) || !re.test(b)) return null;
    var x = a.split("."), y = b.split(".");
    for (var i = 0; i < 4; i++) { var c = numCmp(x[i] || "0", y[i] || "0"); if (c) return c; }
    return 0;
  }
  // cisco_ios and git: equality only
  function eqOnly(a, b) { return a.toLowerCase() === b.toLowerCase() ? 0 : null; }
  // date: ISO 8601 calendar dates or YYYYMMDD, compared as days
  function dateCmp(a, b) {
    var d = function (s) { var m = /^(\d{4})-?(\d{2})-?(\d{2})$/.exec(s); if (!m) return null; var t = Date.UTC(+m[1], +m[2] - 1, +m[3]), x = new Date(t); return x.getUTCFullYear() === +m[1] && x.getUTCMonth() === +m[2] - 1 && x.getUTCDate() === +m[3] ? t : null; };
    var x = d(a), y = d(b); return x === null || y === null ? null : x < y ? -1 : x > y ? 1 : 0;
  }

  // rpm: epoch:version-release (missing epoch = 0; a side without a release matches any release, as rpm's EVR compare),
  // each part by rpmvercmp: alphanumeric segments, "~" before anything, "^" after the base version
  function rpmSeg(a, b) {
    if (a === b) return 0;
    var re = /~|\^|\d+|[A-Za-z]+/g, x = a.match(re) || [], y = b.match(re) || [];
    for (var i = 0; ; i++) {
      var p = x[i], q = y[i];
      if (p === "~" || q === "~") { if (p !== "~") return 1; if (q !== "~") return -1; continue; }
      if (p === "^" || q === "^") { if (p === undefined) return -1; if (q === undefined) return 1; if (p !== "^") return 1; if (q !== "^") return -1; continue; }
      if (p === undefined || q === undefined) return p === q ? 0 : p === undefined ? -1 : 1;
      var pn = isN(p), qn = isN(q);
      if (pn !== qn) return pn ? 1 : -1;
      var c = pn ? numCmp(p, q) : strCmp(p, q); if (c) return c;
    }
  }
  function rpmCmp(a, b) {
    var p = function (s) { var m = /^(?:(\d+):)?(.*?)(?:-([^-]*))?$/.exec(s); return [m[1] || "0", m[2], m[3]]; };
    var x = p(a), y = p(b), c = numCmp(x[0], y[0]) || rpmSeg(x[1], y[1]);
    return c || x[2] === undefined || y[2] === undefined ? c : rpmSeg(x[2], y[2]);
  }

  // deb: dpkg order (deb-version(7)): epoch, upstream, revision; in letters-and-symbols runs "~" sorts before everything,
  // even the end of the string, letters before other symbols (ported from desktop engine patch 0006, distro.mjs)
  function debOrd(c) { return c === "~" ? -1 : !c || isN(c) ? 0 : /[A-Za-z]/.test(c) ? c.charCodeAt(0) : c.charCodeAt(0) + 256; }
  function debPart(a, b) {
    var i = 0, j = 0, dig = function (s, k) { return k < s.length && isN(s[k]); };
    while (i < a.length || j < b.length) {
      var first = 0;
      while ((i < a.length && !dig(a, i)) || (j < b.length && !dig(b, j))) { var ac = debOrd(a[i]), bc = debOrd(b[j]); if (ac !== bc) return ac < bc ? -1 : 1; i++; j++; }
      while (a[i] === "0") i++;
      while (b[j] === "0") j++;
      while (dig(a, i) && dig(b, j)) { if (!first) first = a.charCodeAt(i) - b.charCodeAt(j); i++; j++; }
      if (dig(a, i)) return 1;
      if (dig(b, j)) return -1;
      if (first) return first < 0 ? -1 : 1;
    }
    return 0;
  }
  function debCmp(a, b) {
    var p = function (s) {
      var c = s.indexOf(":"), e = c >= 0 ? s.slice(0, c) : "0", rest = c >= 0 ? s.slice(c + 1) : s, d = rest.lastIndexOf("-");
      var up = d >= 0 ? rest.slice(0, d) : rest, rev = d >= 0 ? rest.slice(d + 1) : "";
      return /^\d+$/.test(e) && /^\d[A-Za-z0-9.+~:-]*$/.test(up) && /^[A-Za-z0-9.+~]*$/.test(rev) && !(d >= 0 && !rev) ? [e, up, rev] : null;
    };
    var x = p(a), y = p(b); if (!x || !y) return null;
    return numCmp(x[0], y[0]) || debPart(x[1], y[1]) || debPart(x[2], y[2]);
  }

  // python: PEP 440 (epoch, release, pre a/b/rc, post, dev); the local label (+...) is ignored for ranges
  var PEP = /^\s*v?(?:(\d+)!)?(\d+(?:\.\d+)*)(?:[-_.]?(a|b|c|rc|alpha|beta|pre|preview)[-_.]?(\d+)?)?(?:-(\d+)|[-_.]?(post|rev|r)[-_.]?(\d+)?)?(?:[-_.]?(dev)[-_.]?(\d+)?)?(?:\+[a-z0-9]+(?:[-_.][a-z0-9]+)*)?\s*$/i;
  var PRE_RANK = { a: "0", alpha: "0", b: "1", beta: "1", c: "2", rc: "2", pre: "2", preview: "2" };
  function pyKey(s) {
    var m = PEP.exec(s); if (!m) return null;
    var rel = m[2].split("."); while (rel.length > 1 && isZ(rel[rel.length - 1])) rel.pop();
    var post = m[5] !== undefined ? m[5] : m[6] ? m[7] || "0" : null, dev = m[8] ? m[9] || "0" : null;
    // pre: [rank, n]; no pre sorts after every pre-release (+1), except a bare dev release, which sorts before them (-1)
    var pre = m[3] ? [PRE_RANK[m[3].toLowerCase()], m[4] || "0"] : post === null && dev !== null ? -1 : 1;
    return { e: m[1] || "0", rel: rel, pre: pre, post: post, dev: dev };
  }
  function pyCmp(a, b) {
    var x = pyKey(a), y = pyKey(b), i, c; if (!x || !y) return null;
    if ((c = numCmp(x.e, y.e))) return c;
    for (i = 0; i < Math.max(x.rel.length, y.rel.length); i++) if ((c = numCmp(x.rel[i] || "0", y.rel[i] || "0"))) return c;
    if (typeof x.pre === "number" || typeof y.pre === "number") { var u = typeof x.pre === "number" ? x.pre : 0, w = typeof y.pre === "number" ? y.pre : 0; if (u !== w) return u < w ? -1 : 1; }
    else if ((c = numCmp(x.pre[0], y.pre[0]) || numCmp(x.pre[1], y.pre[1]))) return c;
    if (x.post !== y.post) { if (x.post === null) return -1; if (y.post === null) return 1; if ((c = numCmp(x.post, y.post))) return c; }
    if (x.dev !== y.dev) { if (x.dev === null) return 1; if (y.dev === null) return -1; return numCmp(x.dev, y.dev); }
    return 0;
  }

  // maven: Maven's ComparableVersion (3.9.x): items are numbers, qualifiers and sub-lists ("-" opens a list);
  // qualifiers alpha < beta < milestone < rc = cr < snapshot < release (ga, final, release, "") < sp < anything else
  var MQ = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"], MALIAS = { ga: "", final: "", release: "", cr: "rc" };
  function mvStr(v, dig) { if (dig && v.length === 1) v = { a: "alpha", b: "beta", m: "milestone" }[v] || v; return { t: 1, v: MALIAS.hasOwnProperty(v) ? MALIAS[v] : v }; }
  function mvItem(dig, s) { return dig ? { t: 0, v: s.replace(/^0+(?=.)/, "") } : mvStr(s, false); }
  function mvQ(v) { var i = MQ.indexOf(v); return i < 0 ? MQ.length + "-" + v : String(i); }
  function mvNull(it) { return it.t === 0 ? isZ(it.v) : it.t === 1 ? it.v === "" : !it.l.length; }
  function mvCmp(a, b) {                               // b null: compare with "nothing"
    if (a.t === 0) return !b ? (isZ(a.v) ? 0 : 1) : b.t === 0 ? numCmp(a.v, b.v) : 1;
    if (a.t === 1) return !b ? strCmp(mvQ(a.v), "5") : b.t === 1 ? strCmp(mvQ(a.v), mvQ(b.v)) : -1;   // a qualifier sorts before a number or a list
    var i, c;
    if (!b) { for (i = 0; i < a.l.length; i++) if ((c = mvCmp(a.l[i], null))) return c; return 0; }
    if (b.t !== 2) return b.t === 0 ? -1 : 1;
    for (i = 0; i < Math.max(a.l.length, b.l.length); i++) {
      var l = a.l[i], r = b.l[i];
      c = l === undefined ? (r === undefined ? 0 : -mvCmp(r, null)) : mvCmp(l, r === undefined ? null : r);
      if (c) return c < 0 ? -1 : 1;
    }
    return 0;
  }
  function mvParse(s) {
    s = s.toLowerCase();
    var root = { t: 2, l: [] }, list = root, stack = [root], dig = false, st = 0, i, c;
    var sub = function () { var n = { t: 2, l: [] }; list.l.push(n); list = n; stack.push(n); };
    for (i = 0; i < s.length; i++) {
      c = s.charAt(i);
      if (c === "." || c === "-") { list.l.push(i === st ? { t: 0, v: "0" } : mvItem(dig, s.slice(st, i))); st = i + 1; if (c === "-") sub(); }
      else if (c >= "0" && c <= "9") { if (!dig && i > st) { if (list.l.length) sub(); list.l.push(mvStr(s.slice(st, i), true)); st = i; sub(); } dig = true; }
      else { if (dig && i > st) { list.l.push(mvItem(true, s.slice(st, i))); st = i; sub(); } dig = false; }
    }
    if (s.length > st) { if (!dig && list.l.length) sub(); list.l.push(mvItem(dig, s.slice(st))); }
    while (stack.length) { var x = stack.pop(); for (i = x.l.length - 1; i >= 0; i--) { if (mvNull(x.l[i])) x.l.splice(i, 1); else if (x.l[i].t !== 2) break; } }
    return root;
  }
  function mavenCmp(a, b) { if (!/^[\x21-\x7e]+$/.test(a) || !/^[\x21-\x7e]+$/.test(b)) return null; var c = mvCmp(mvParse(a), mvParse(b)); return c < 0 ? -1 : c > 0 ? 1 : 0; }

  // semver: SemVer 2.0.0 (pre-release after "-" before the release, identifiers numeric or ASCII, build metadata ignored);
  // Go's leading v and pseudo-versions order by these rules; NuGet's optional fourth number. Builder's call: a plain one-
  // or two-number version (1.2) is read with the missing numbers as 0.
  var SEMVER = /^[=v\s]*(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\s*$/;
  function semParse(s) { var m = SEMVER.exec(s); if (m) return m; m = /^[=v\s]*(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?\s*$/.exec(s); return m ? [s, m[1], m[2] || "0", "0", undefined, undefined] : null; }
  function semCmp(a, b) {
    var x = semParse(a), y = semParse(b), i, c; if (!x || !y) return null;
    for (i = 1; i <= 4; i++) if ((c = numCmp(x[i] || "0", y[i] || "0"))) return c;
    if (!x[5] || !y[5]) return !x[5] && !y[5] ? 0 : !x[5] ? 1 : -1;
    var p = x[5].split("."), q = y[5].split(".");
    for (i = 0; i < Math.max(p.length, q.length); i++) {
      if (p[i] === undefined || q[i] === undefined) return p[i] === undefined ? -1 : 1;
      var pn = isN(p[i]), qn = isN(q[i]);
      c = pn && qn ? numCmp(p[i], q[i]) : pn !== qn ? (pn ? -1 : 1) : strCmp(p[i], q[i]);
      if (c) return c;
    }
    return 0;
  }

  // gem: Gem::Version: segments of numbers and letters; a segment with letters starts a pre-release; trailing zeros of the
  // release and of the pre-release part are dropped before comparing ("-" is read as ".pre.")
  var GEM = /^\s*([0-9]+(?:\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)?\s*$/;
  function gemSegs(s) {
    if (!GEM.test(s)) return null;
    var g = s.trim().replace(/-/g, ".pre.").match(/[0-9]+|[a-z]+/gi) || [], k = 0;
    while (k < g.length && isN(g[k])) k++;
    var trim = function (a) { while (a.length && isN(a[a.length - 1]) && isZ(a[a.length - 1])) a.pop(); return a; };
    return trim(g.slice(0, k)).concat(trim(g.slice(k)));
  }
  function gemCmp(a, b) {
    var x = gemSegs(a), y = gemSegs(b); if (!x || !y) return null;
    for (var i = 0; i < Math.max(x.length, y.length); i++) {
      var p = x[i] === undefined ? "0" : x[i], q = y[i] === undefined ? "0" : y[i], pn = isN(p), qn = isN(q);
      if (pn && qn) { var c = numCmp(p, q); if (c) return c; }
      else if (pn !== qn) return pn ? 1 : -1;
      else if (p !== q) return strCmp(p, q);
    }
    return 0;
  }

  var CMP = { generic: genericCmp, semver: semCmp, python: pyCmp, maven: mavenCmp, rpm: rpmCmp, deb: debCmp, gem: gemCmp, openssh: sshCmp,
    windows_build: winCmp, cisco_ios: eqOnly, date: dateCmp, git: eqOnly };
  L.SCHEMES = Object.keys(CMP);
  // a row's versionType (CVE JSON 5), an ecosystem or a product's scheme -> the scheme; "custom" or none falls to the product's
  // default, then generic; any other value is read as generic too, and marked unknown (reason UNKNOWN_SCHEME)
  var SCHEME_OF = { npm: "semver", cargo: "semver", "crates.io": "semver", go: "semver", golang: "semver", nuget: "semver", hex: "semver", pub: "semver",
    pypi: "python", pep440: "python", rhel: "rpm", redhat: "rpm", "red hat": "rpm", suse: "rpm", opensuse: "rpm", sles: "rpm", fedora: "rpm", centos: "rpm",
    "amazon linux": "rpm", amazonlinux: "rpm", almalinux: "rpm", "rocky linux": "rpm", rocky: "rpm", "oracle linux": "rpm", debian: "deb", ubuntu: "deb", dpkg: "deb",
    rubygems: "gem", ruby: "gem" };
  L.SCHEMES.forEach(function (k) { SCHEME_OF[k] = k; });
  function schemeInfo(t, dflt) {
    var k = String(t == null ? "" : t).trim().toLowerCase();
    if (k && SCHEME_OF.hasOwnProperty(k)) return { s: SCHEME_OF[k], known: true };
    var d = dflt ? schemeInfo(dflt) : null;
    return { s: d && d.known ? d.s : "generic", known: !k || k === "custom" };
  }
  L.schemeOf = function (versionType, productScheme) { return schemeInfo(versionType, productScheme).s; };

  // 5.2 normalisation, the same on both sides: trim; drop a leading v or "version"; cut a trailing build tag in brackets
  // ("5.4 (build 1234)": build kept apart); 1.2.x / 1.2.* is the range >= 1.2, < 1.3 and "*" is every version; rpm and deb keep
  // their distribution suffix (.el9, +deb12u1, ubuntu0.22.04.1) and report the distribution it names.
  function distroOf(s, scheme) {
    var m;
    if (scheme === "rpm") {
      if ((m = /\.el(\d+)(?=[._]|$)/i.exec(s))) return { name: "rhel", release: m[1] };
      if ((m = /\.fc(\d+)(?=[._]|$)/i.exec(s))) return { name: "fedora", release: m[1] };
      if ((m = /\.amzn(\d+)(?=[._]|$)/i.exec(s))) return { name: "amazon", release: m[1] };
    } else if (scheme === "deb") {
      if ((m = /[+~]deb(\d+)u\d+/.exec(s))) return { name: "debian", release: m[1] };
      if ((m = /ubuntu0\.(\d{2}\.(?:04|10))(?:\.\d+)*$/.exec(s)) || (m = /ubuntu[\w.]*~(\d{2}\.(?:04|10))(?:\.\d+)*$/.exec(s))) return { name: "ubuntu", release: m[1] };
    }
    return null;
  }
  var LETTERED = { gem: 1, maven: 1, rpm: 1, deb: 1 };
  L.normVersion = function (v, scheme) {
    var s = String(v == null ? "" : v).trim(), build = null, wild = null, m;
    if (!s || s.length > 100) return null;
    var sc = schemeInfo(scheme).s;
    // rpm and dpkg compare a leading "v" as a letter (rpmvercmp: "v6.8.1" sorts before "6.8.1"), so only other schemes drop it
    s = s.replace(/^version\s*:?\s*/i, "");
    if (sc !== "rpm" && sc !== "deb") s = s.replace(/^v(?=\d)/i, "");
    if ((m = /\s*[([]\s*build\s+([\w.-]{1,20})\s*[)\]]$/i.exec(s))) { build = m[1]; s = s.slice(0, m.index).trim(); }
    if (!s) return null;
    if (s === "*") wild = "all";
    // 1.2.x is a wildcard except where a letter is part of the version itself (Gem 5.x, Maven, rpm and dpkg compare it)
    else if (!LETTERED[sc] && (m = /^(\d{1,15}(?:\.\d{1,15})*)\.[x*]$/i.exec(s))) { var p = m[1].split("."); p[p.length - 1] = String(+p[p.length - 1] + 1); wild = { from: m[1], to: p.join(".") }; }
    return { v: s, build: build, wild: wild, distro: sc === "rpm" || sc === "deb" ? distroOf(s, sc) : null };
  };
  // compare two versions under a scheme: -1, 0, 1, or null when they cannot be ordered with confidence (5.3: equal is the scheme's equal)
  function vcmpN(a, b, s) { return !a || !b || a.wild || b.wild ? null : CMP[s](a.v, b.v); }
  L.vcmp = function (a, b, scheme) { var s = schemeInfo(scheme).s; return vcmpN(L.normVersion(a, s), L.normVersion(b, s), s); };
  // the generic order as a total order, for sorting (a pair it is not sure of still gets an answer here: use vcmp to judge)
  L.cmp = function (a, b) { var x = L.normVersion(a), y = L.normVersion(b); return gen(x ? x.v : a, y ? y.v : b)[0]; };

  // 5.4: the only range patterns read from a free-text version string; anything else stays an exact string
  var V = "v?(\\d[\\w.+~:^-]{0,60})";
  var TEXT = [
    [new RegExp("^<\\s*" + V + "$", "i"), function (m) { return { fixed: m[1] }; }],
    [new RegExp("^<=\\s*" + V + "$", "i"), function (m) { return { last: m[1] }; }],
    [new RegExp("^>=\\s*" + V + "\\s*,?\\s*<\\s*" + V + "$", "i"), function (m) { return { intro: m[1], fixed: m[2] }; }],
    [new RegExp("^" + V + "\\s+(?:-|through|to)\\s+" + V + "$", "i"), function (m) { return { intro: m[1], last: m[2] }; }],
    [new RegExp("^(?:prior to|before)\\s+" + V + "$", "i"), function (m) { return { fixed: m[1] }; }],
    [new RegExp("^up to\\s+" + V + "$", "i"), function (m) { return { last: m[1] }; }],
    [new RegExp("^" + V + "\\s+and\\s+(?:earlier|prior)$", "i"), function (m) { return { last: m[1] }; }],
    [/^all versions$/i, function () { return { all_versions: true }; }],
  ];
  L.parseVersionText = function (s) {
    s = String(s == null ? "" : s).trim(); if (!s || s.length > 100) return null;
    for (var i = 0; i < TEXT.length; i++) {
      var m = TEXT[i][0].exec(s); if (!m) continue;
      var o = TEXT[i][1](m), r = { intro: null, intro_incl: true, fixed: null, last: null, all_versions: false, text_parsed: true };
      for (var k in o) if (o.hasOwnProperty(k)) r[k] = o[k];
      return r;
    }
    return null;
  };

  /* ---- one range: is a version inside it? ----
     Accepts the range records of the match schema (section 4: intro/intro_incl, fixed, last, exact list, open, all_versions,
     status, scheme, changes) and the older NVD shape (from/from_incl, to/to_incl, exact string). */
  function rangeOf(r) {
    var neu = ["intro", "fixed", "last", "open", "all_versions"].some(function (k) { return r[k] !== undefined; }) || Array.isArray(r.exact);
    var info = schemeInfo(r.scheme != null ? r.scheme : r.versionType), R = { s: info.s, known: info.known, lo: null, hi: null, exact: [], all: false };
    var lo = r.intro !== undefined ? r.intro : r.from, loIncl = r.intro !== undefined ? r.intro_incl !== false : r.from_incl === true;
    if (lo) R.lo = { v: String(lo), incl: loIncl };
    if (r.fixed) R.hi = { v: String(r.fixed), incl: false }; else if (r.last) R.hi = { v: String(r.last), incl: true }; else if (r.to) R.hi = { v: String(r.to), incl: r.to_incl === true };
    R.exact = (Array.isArray(r.exact) ? r.exact : r.exact ? [r.exact] : []).map(String);
    R.all = r.all_versions === true || (!neu && !R.lo && !R.hi && !R.exact.length) || (r.open === true && !R.lo && !R.hi);
    R.open = r.open === true && !R.hi;
    return R;
  }
  // a bound as a point, with a wildcard bound widened to the versions it covers; undefined = no bound
  function lower(b, s) { if (!b) return undefined; var n = L.normVersion(b.v, s); if (!n) return null; if (n.wild === "all") return undefined; return n.wild ? { n: L.normVersion(b.incl ? n.wild.from : n.wild.to, s), incl: true } : { n: n, incl: b.incl }; }
  function upper(b, s) { if (!b) return undefined; var n = L.normVersion(b.v, s); if (!n) return null; if (n.wild === "all") return undefined; return n.wild ? { n: L.normVersion(b.incl ? n.wild.to : n.wild.from, s), incl: false } : { n: n, incl: b.incl }; }
  // the item (a point, or a wildcard's span) against [lo, hi]: true inside, false outside, null part in, part out, or unorderable
  function within(it, lo, hi, s) {
    if (lo === null || hi === null) return null;
    var c, ilo = it.lo, ihi = it.hi;
    if (lo) { if ((c = vcmpN(ihi.n, lo.n, s)) === null) return null; if (c < 0 || (c === 0 && !(ihi.incl && lo.incl))) return false; }
    if (hi) { if ((c = vcmpN(ilo.n, hi.n, s)) === null) return null; if (c > 0 || (c === 0 && !(ilo.incl && hi.incl))) return false; }
    var inLo = !lo || ((c = vcmpN(ilo.n, lo.n, s)) !== null && (c > 0 || (c === 0 && (lo.incl || !ilo.incl))));
    var inHi = !hi || ((c = vcmpN(ihi.n, hi.n, s)) !== null && (c < 0 || (c === 0 && (hi.incl || !ihi.incl))));
    return inLo && inHi ? true : null;
  }
  function itemOf(v, s) {
    var n = L.normVersion(v, s); if (!n || n.wild === "all") return null;
    return n.wild ? { lo: { n: L.normVersion(n.wild.from, s), incl: true }, hi: { n: L.normVersion(n.wild.to, s), incl: false } } : { lo: { n: n, incl: true }, hi: { n: n, incl: true } };
  }
  function member(v, R) {
    if (!L.normVersion(v, R.s)) return null;
    if (R.all) return true;
    var it = itemOf(v, R.s), res = false, i;
    if (R.exact.length) {
      for (i = 0; i < R.exact.length; i++) {
        var e = { v: R.exact[i], incl: true }, m = it ? within(it, lower(e, R.s), upper(e, R.s), R.s) : null;
        if (m === null && it && (R.s === "cisco_ios" || R.s === "git") && it.lo.n === it.hi.n) m = false;   // equality-only schemes: not equal is a clear "no"
        if (m === true) return true;
        if (m === null) res = null;
      }
      if (!R.lo && !R.hi) return res;
    }
    if (!R.lo && !R.hi) return R.open ? true : null;
    if (!it) return null;
    var w = within(it, lower(R.lo, R.s), upper(R.hi, R.s), R.s);
    return w === false ? res : w;
  }
  // Is version v inside the range? true, false, or null when it cannot be judged (empty version, unorderable, part in part out).
  L.inRange = function (v, r) { return !v || !r ? null : member(v, rangeOf(r)); };
  // One range's answer for one version (schema 8.2 steps 3, 5 and 6): "in", "out", "fixed_in_build" (a CVE JSON 5 change marks
  // this build unaffected) or null, with reason codes: UNKNOWN_SCHEME, UNORDERABLE_VERSION, OPEN_RANGE, TEXT_PARSED_ONLY,
  // NO_VERSION_IN_LIST. An unaffected range only ever answers "out". Combining ranges into a verdict is not done here.
  L.evalRange = function (v, r) {
    var reasons = [], R = rangeOf(r || {});
    if (!String(v == null ? "" : v).trim()) return { result: null, reasons: ["NO_VERSION_IN_LIST"] };
    if (!R.known) reasons.push("UNKNOWN_SCHEME");
    var m = member(v, R);
    if (m === null) { reasons.push("UNORDERABLE_VERSION"); return { result: null, reasons: reasons }; }
    if (r.status === "unaffected" || !m) return { result: "out", reasons: reasons };
    var at = null, st = null, ch = Array.isArray(r.changes) ? r.changes : [];
    for (var i = 0; i < ch.length; i++) {
      var c = ch[i] && L.vcmp(v, ch[i].at, R.s);
      if (c === null || c === undefined) { reasons.push("UNORDERABLE_VERSION"); return { result: null, reasons: reasons }; }
      if (c >= 0 && (at === null || L.vcmp(ch[i].at, at, R.s) >= 0)) { at = ch[i].at; st = ch[i].status; }
    }
    if (st === "unaffected") return { result: "fixed_in_build", reasons: reasons };
    if (R.open) reasons.push("OPEN_RANGE");
    if (r.text_parsed) reasons.push("TEXT_PARSED_ONLY");
    return { result: "in", reasons: reasons };
  };

  /* ---- CVE JSON 5: one affected entry's version rows -> range records (schema 4.1) ----
     opts: { scheme: the product's default scheme, src: "cna" | "adp" | ... }. Rows with status "unknown" are counted, rows that
     cannot be read safely are dropped and counted; nothing is guessed. */
  var SAFE = /^[\w.+\-~:^!()*]{1,100}$/;
  L.cve5Ranges = function (entry, opts) {
    var out = { ranges: [], unknown: 0, dropped: 0 }, o = opts || {}, groups = [], gi = {};
    if (!entry || typeof entry !== "object") return out;
    var base = function (status, scheme) { var b = { status: status, scheme: scheme, intro: null, intro_incl: true, fixed: null, last: null, exact: [], changes: [], open: false, all_versions: false, text_parsed: false }; if (o.src) b.src = String(o.src).slice(0, 10); return b; };
    if (entry.defaultStatus === "affected") { var all = base("affected", L.schemeOf("", o.scheme)); all.all_versions = true; out.ranges.push(all); }
    (Array.isArray(entry.versions) ? entry.versions.slice(0, 500) : []).forEach(function (row) {
      if (!row || typeof row !== "object") { out.dropped++; return; }
      if (row.status === "unknown") { out.unknown++; return; }
      if (row.status !== "affected" && row.status !== "unaffected") { out.dropped++; return; }
      var ver = typeof row.version === "string" ? row.version.trim() : "", scheme = L.schemeOf(row.versionType, o.scheme), r = base(row.status, scheme);
      var lt = row.lessThan, le = row.lessThanOrEqual, bound = lt != null ? lt : le;
      if (bound != null) {
        bound = String(bound).trim();
        if (!SAFE.test(bound) || (ver && !SAFE.test(ver))) { out.dropped++; return; }
        r.intro = ver === "0" || ver === "*" || !ver ? null : ver;
        if (bound === "*") r.open = true; else if (lt != null) r.fixed = bound; else r.last = bound;
        r.changes = (Array.isArray(row.changes) ? row.changes.slice(0, 20) : []).filter(function (c) { return c && typeof c.at === "string" && SAFE.test(c.at) && (c.status === "affected" || c.status === "unaffected"); }).map(function (c) { return { at: c.at, status: c.status }; });
        out.ranges.push(r); return;
      }
      var t = ver.length <= 100 ? L.parseVersionText(ver) : null;
      if (t) { for (var k in t) if (t.hasOwnProperty(k)) r[k] = t[k]; out.ranges.push(r); return; }
      if (!SAFE.test(ver)) { out.dropped++; return; }
      var key = row.status + "|" + scheme;
      if (!gi[key]) { gi[key] = r; groups.push(r); }
      if (gi[key].exact.indexOf(ver) < 0 && gi[key].exact.length < 200) gi[key].exact.push(ver);
    });
    groups.filter(function (g) { return g.status === "affected"; }).concat(groups.filter(function (g) { return g.status !== "affected"; })).forEach(function (g) { out.ranges.push(g); });
    return out;
  };

  /* ==== verdicts: one item, one CVE (match schema 8; 7 for conditions; 12.4 strata, 12.5 gates 3 and 4) ===========
     W.matchVerdict(item, cveId, ranges, ctx) -> the explanation object of 8.5. ONE implementation: the back-end build
     (scripts/lib/match-verdict.mjs, through vm) measures it on the gold set, and the browser will run the same function on a
     visitor's list (Round 4). Pure: nothing is kept between calls and nothing is sent anywhere.
       item    a parsed list item (6.1): {line, raw, vendor, name, version, purl, cpe, ecosystem, arch, platform, edition,
               update, modules, distro: {name, release}, count}
       ranges  range records (section 4), every source side by side; records of another CVE, or of a product id the item did
               not resolve to (when the record carries `product_id`), are left out
       ctx     product: {id, ids (with successor and family applied), strength "A"|"B"|"C"|"AI"|"fuzzy", via, how, exact,
                         scheme (the product's default), vendor_key, ambiguous: [ids], release_unknown}
               list:    the other items of the list as [{ids, version}], for required products (7.6)
               trust:   {b_vendors: [vendor keys whose B aliases passed 12.3a], ai_trusted (12.3a for strength AI),
                         no_clear: ["nvd", "cna:<org>", "csaf:<vendor>", ...] sources downgraded by 12.3c}
               strata:  {<stratum key>: {proven, precision, n}} gate 3; left out = measuring (no stratum gate)
               clear_ok false: gate 4 (every not_affected becomes check)
     Rules beyond 8.2 (task contract, owner 2026-11-28): src "ai" ranges without may_clear and ranges of a source downgraded
     by 12.3c can make "affected" and never "not_affected"; an AI alias acts like C unless ai_trusted; an all_versions range
     is a finding only on an exact vendor+product resolution; KEV's product-level range is always "check"; a range whose
     bounds cannot be ordered gives "check"; the CPE update field is part of the version ("8.5" update "p1" is 8.5p1, "-"
     is the plain release), which the older page matcher (L.match) ignores. */
  var VCODES = ["AMBIGUOUS_PRODUCT", "WEAK_IDENTITY", "NAME_ONLY", "NO_VERSION_IN_LIST", "RELEASE_UNKNOWN", "NO_VERSION_DATA", "UNKNOWN_SCHEME", "UNORDERABLE_VERSION",
    "OPEN_RANGE", "PLATFORM_UNKNOWN", "EDITION_UNKNOWN", "COMPONENT_ONLY", "CONFIG_DEPENDENT", "TEXT_PARSED_ONLY", "SOURCES_DISAGREE", "UNPROVEN"];
  L.REASONS = VCODES.slice();
  var SRC_ORDER = ["cna", "csaf", "osv", "adp", "nvd", "ai", "kev"];
  var KNOWN_VT = { "": 1, custom: 1, vls: 1, "vers:generic": 1, "vers:intdot": 1, "vers:all": 1 };
  function low(s) { return String(s == null ? "" : s).trim().toLowerCase(); }
  function uniq(a) { var o = []; for (var i = 0; i < a.length; i++) if (o.indexOf(a[i]) < 0) o.push(a[i]); return o; }
  function addR(list, code) { if (code && list.indexOf(code) < 0) list.push(code); }
  // a range's scheme: its own scheme, else its versionType (an unknown one is marked), else the product's default, else generic
  function rangeScheme(r, dflt) {
    if (r.scheme) { var k = low(r.scheme); return { s: CMP[k] ? k : "generic", known: !!CMP[k] }; }
    var vt = low(r.vtype != null ? r.vtype : r.versionType);
    if (KNOWN_VT[vt]) return schemeInfo("", dflt);
    var i = schemeInfo(vt, dflt); return { s: i.s, known: !!SCHEME_OF[vt] };
  }
  // 7.2 platform words (CVE JSON 5 platforms, CPE target_sw / target_hw, the item's platform and arch) -> {os} or {arch}
  var OSW = { windows: "windows", win: "windows", microsoft_windows: "windows", linux: "linux", linux_kernel: "linux", macos: "macos", "mac os": "macos", "mac os x": "macos", mac_os_x: "macos", mac_os: "macos", "os x": "macos", osx: "macos",
    android: "android", ios: "ios", iphone_os: "ios", ipados: "ios", "iphone os": "ios" };
  var ARW = { x64: "x64", "x86_64": "x64", "x86-64": "x64", amd64: "x64", "64-bit": "x64", "64 bit": "x64", "64bit": "x64", x86: "x86", i386: "x86", i686: "x86", "32-bit": "x86", "32 bit": "x86", "32bit": "x86",
    arm64: "arm64", aarch64: "arm64", arm: "arm" };
  function platWord(w) { w = low(w).replace(/[()]/g, "").replace(/[- ]?based systems?$/, "").replace(/ systems?$/, "").trim(); return OSW[w] ? { os: OSW[w] } : ARW[w] ? { arch: ARW[w] } : null; }
  // does a platform condition fit the item? true, false, or null (the item does not say, or the range word is not known)
  function platFit(words, item) {
    var os = [], ar = [], unknown = false, i;
    for (i = 0; i < words.length; i++) { if (!words[i] || words[i] === "-") continue; var p = platWord(words[i]); if (!p) unknown = true; else if (p.os) os.push(p.os); else ar.push(p.arch); }
    // a range listing x86, x64 and arm64 names every architecture the platforms here run on: no architecture condition
    if (ar.indexOf("x86") >= 0 && ar.indexOf("x64") >= 0 && ar.indexOf("arm64") >= 0) ar = [];
    if (!os.length && !ar.length) return unknown ? null : true;
    var io = item.platform ? (platWord(item.platform) || {}).os || null : null, ia = item.arch ? (platWord(item.arch) || {}).arch || null : null;
    if (os.length) { if (!io) return null; if (os.indexOf(io) < 0) return false; }
    if (ar.length) { if (!ia) return null; if (ar.indexOf(ia) < 0) return false; }
    return true;
  }
  function edFit(eds, item) {
    var list = (eds || []).map(low).filter(function (e) { return e && e !== "-"; });
    if (!list.length) return true;
    var ie = low(item.edition).replace(/\s+/g, "_");
    if (!ie) return null;
    return list.some(function (e) { return e.replace(/\s+/g, "_") === ie; });
  }
  function normUpd(u) { return low(u).replace(/^update\s*/, "").replace(/^service pack\s*/, "sp").replace(/\s+/g, ""); }
  // the item's upstream version: a distribution build (epoch:version-revision) compared with an upstream range loses its
  // epoch and its distribution revision (1:9.2p1-2+deb12u3 -> 9.2p1); everything else is compared as listed
  function upstreamOf(item) {
    var v = String(item.version || "").trim();
    if (!item.distro || !v) return v;
    return v.replace(/^\d+:/, "").replace(/-[^-]*$/, "") || v;
  }
  function rangeText(r) {
    if (r.all_versions) return "every version";
    var s = [], lo = r.intro != null ? r.intro : r.from;
    if (lo) s.push(lo + (r.intro_incl === false ? " < v" : " ≤ v"));
    if (r.fixed) s.push((s.length ? "" : "v") + " < " + r.fixed);
    else if (r.last) s.push((s.length ? "" : "v") + " ≤ " + r.last);
    var t = s.join("").replace(/^\s+/, "");
    if (!t && r.open) t = "every version (no upper bound stated)";
    else if (r.open && !r.fixed && !r.last) t += " (no upper bound stated)";
    var ex = Array.isArray(r.exact) ? r.exact : [];
    if (ex.length) t += (t ? "; " : "") + "v = " + ex.slice(0, 5).join(", ") + (ex.length > 5 ? " (+" + (ex.length - 5) + " more)" : "");
    if (r.update) t += " (update " + r.update + ")";
    return String(t || "versions not stated").replace(/[\u0000-\u001f]/g, " ").slice(0, 200);
  }
  // the CPE update field is part of the version: "8.5" update "p1" is 8.5p1, update "-" the plain release only
  function withUpdate(r, item, scheme) {
    var u = r.update == null ? "" : String(r.update);
    if (!u) return { r: r, fit: true };
    var iu = normUpd(item.update);
    if (u === "-") return { r: r, fit: iu ? false : true };
    if (iu) return { r: r, fit: iu === normUpd(u) };
    var ex = Array.isArray(r.exact) ? r.exact : [];
    if (!ex.length || r.intro || r.fixed || r.last) return { r: r, fit: null };
    var both = [], c = {};
    for (var k in r) if (Object.prototype.hasOwnProperty.call(r, k)) c[k] = r[k];
    ex.forEach(function (v) { var a = [v + u, v + "-" + u].filter(function (x) { return L.vcmp(x, x, scheme) === 0; }); if (a.length) both.push(a[0]); });
    if (!both.length) return { r: r, fit: null };
    c.exact = both; c.update = null;
    return { r: c, fit: true };
  }
  // 7.6: every requirement group met by another item of the list (true), one not met (false), or not known (null)
  function requiresFit(req, list) {
    if (!req || !req.length) return true;
    if (!Array.isArray(list)) return null;
    var groups = {}, g, out = true;
    req.forEach(function (q) { var k = String(q.grp == null ? 0 : q.grp); (groups[k] = groups[k] || []).push(q); });
    for (g in groups) {
      var res = groups[g].map(function (q) {
        if (!q.id) return null;
        var on = list.filter(function (it) { return it && Array.isArray(it.ids) && it.ids.indexOf(q.id) >= 0; });
        if (!on.length) return null;
        if (q.all_versions) return true;
        var bounded = q.intro || q.fixed || q.last || (q.exact && q.exact.length);
        if (!bounded) return true;
        var any = null;
        for (var i = 0; i < on.length; i++) { var m = on[i].version ? L.inRange(on[i].version, q) : null; if (m === true) return true; if (m === false && any === null) any = false; }
        return any === false ? false : null;
      });
      var gr = res.indexOf(true) >= 0 ? true : res.indexOf(null) >= 0 ? null : false;
      if (gr === false) return false;
      if (gr === null) out = null;
    }
    return out;
  }
  function moduleFit(mods, item) {
    if (!mods || !mods.length) return true;
    var have = (Array.isArray(item.modules) ? item.modules : []).map(function (m) { return norm(m); });
    var name = " " + norm(item.name) + " ";
    return mods.some(function (m) { var w = norm(m); return w && (have.indexOf(w) >= 0 || name.indexOf(" " + w + " ") >= 0); }) ? true : null;
  }
  function stratumKey(state, steps, strength) {
    var dec = steps.filter(function (s) { return s.decides; });
    var sc = uniq(dec.map(function (s) { return s.scheme; })).sort(), src = uniq(dec.map(function (s) { return s.src; })).sort(function (a, b) { return SRC_ORDER.indexOf(a) - SRC_ORDER.indexOf(b); });
    return [state, sc.join("+") || "generic", strength || "-", src.join("+") || "-"].join("|");
  }
  L.stratumKey = function (v) {
    if (!v || typeof v !== "object") return null;
    var st = v.raw_state || v.state;
    if (st !== "affected" && st !== "not_affected" && st !== "fixed_in_build") return null;
    return v.stratum || stratumKey(st, v.steps || [], v.product && v.product.strength);
  };

  L.matchVerdict = function (item, cveId, ranges, ctx) {
    item = item && typeof item === "object" ? item : {}; ctx = ctx && typeof ctx === "object" ? ctx : {};
    var P = ctx.product && typeof ctx.product === "object" ? ctx.product : {}, T = ctx.trust && typeof ctx.trust === "object" ? ctx.trust : {};
    var ids = Array.isArray(P.ids) && P.ids.length ? P.ids : P.id ? [P.id] : [];
    var reasons = [], notes = [], steps = [];
    // identity (6.3, 12.3a): the strength that decides; C, fuzzy, an untrusted AI alias and a B alias of a vendor that did not
    // pass the identity test give no decisive verdict
    var raw = P.strength || null, eff = raw;
    if (raw === "AI") eff = T.ai_trusted === true ? "B" : "C";
    if (raw === "B" && Array.isArray(T.b_vendors) && T.b_vendors.indexOf(P.vendor_key || String(P.id || "").split(":")[0]) < 0) eff = "C";
    var decisiveId = eff === "A" || eff === "B";
    var exactId = P.exact !== undefined ? P.exact === true : raw === "A";
    if (Array.isArray(P.ambiguous) && P.ambiguous.length > 1) addR(reasons, "AMBIGUOUS_PRODUCT");
    else if (!decisiveId) addR(reasons, "WEAK_IDENTITY");
    var mine = (Array.isArray(ranges) ? ranges : []).filter(function (r) {
      return r && typeof r === "object" && (!r.cve || r.cve === cveId) && (!r.product_id || !ids.length || ids.indexOf(r.product_id) >= 0);
    });
    if (!mine.length) addR(reasons, "NAME_ONLY");
    var ver = String(item.version == null ? "" : item.version).trim();
    if (!ver) addR(reasons, "NO_VERSION_IN_LIST");
    if (P.release_unknown) addR(reasons, "RELEASE_UNKNOWN");
    // a CVE JSON 5 entry whose defaultStatus is "affected" says every version outside its rows is affected
    var seenDef = {}, all = mine.slice();
    mine.forEach(function (r) {
      var pr = r.product_ref || {};
      if (pr.default_status !== "affected" || r.all_versions) return;
      var k = r.src + "|" + JSON.stringify(pr);
      if (seenDef[k]) return; seenDef[k] = 1;
      all.push({ cve: r.cve, src: r.src, ref: r.ref, status: "affected", all_versions: true, intro: null, fixed: null, last: null, exact: [], product_ref: pr, platforms: r.platforms, modules: r.modules, _default: true });
    });
    var upstream = upstreamOf(item), bySrc = {}, distro = [];
    all.forEach(function (r0) {
      var src = String(r0.src || "?"), sc = rangeScheme(r0, P.scheme), pr = r0.product_ref || {};
      var st = { src: src, status: r0.status === "unaffected" ? "unaffected" : "affected", range: rangeText(r0), scheme: sc.s, result: null, ref: r0.ref || "", reasons: [] };
      if (r0._default) st.range = "every version outside the listed ones (the entry's default status)";
      var isDistro = r0.distro && r0.distro.name;
      if (isDistro) {
        st.distro = r0.distro.name + (r0.distro.release ? " " + r0.distro.release : "");
        var id = item.distro || null;
        if (!id || low(id.name) !== low(r0.distro.name) || (r0.distro.release && String(id.release || "") !== String(r0.distro.release))) { st.result = "excluded"; st.why = "another distribution's build"; steps.push(st); return; }
      }
      // 7: conditions
      var cond = [], fit = true, f;
      var u = withUpdate(r0, item, sc.s), r = u.r;
      f = u.fit; if (f === false) fit = false; else if (f === null) cond.push("EDITION_UNKNOWN");
      f = platFit((r.platforms || []).concat(r.target_sw ? [r.target_sw] : [], r.target_hw ? [r.target_hw] : []), item); if (f === false) fit = false; else if (f === null) cond.push("PLATFORM_UNKNOWN");
      f = edFit(r.editions, item); if (f === false) fit = false; else if (f === null) cond.push("EDITION_UNKNOWN");
      f = requiresFit(r.requires, ctx.list); if (f === false) fit = false; else if (f === null) cond.push("CONFIG_DEPENDENT");
      f = moduleFit(r.modules, item); if (f === null) cond.push("COMPONENT_ONLY");
      if (!fit) { st.result = "excluded"; st.why = "its platform, edition, update or required product is not the item's"; steps.push(st); return; }
      if (!ver) { st.result = null; steps.push(st); return; }
      // a distribution build is compared whole with a range in its own packaging scheme, and by its upstream part elsewhere
      var v = isDistro || sc.s === "deb" || sc.s === "rpm" ? ver : upstream, res, rr = [];
      var rs = {}; for (var k in r) if (Object.prototype.hasOwnProperty.call(r, k)) rs[k] = r[k];
      rs.scheme = sc.s; rs.versionType = undefined;
      var exactOnly = Array.isArray(rs.exact) && rs.exact.length && !rs.intro && !rs.fixed && !rs.last && !rs.all_versions && !rs.open;
      if (st.status === "unaffected") {
        var m = rs.all_versions ? true : L.inRange(v, rs);
        res = m === true && !cond.length ? "out" : "none";
        if (m === true) st.covers = true;
        if (m === true && cond.length) rr = cond.slice();
      } else {
        // a range whose own bounds are not versions of its scheme, or cannot be ordered against each other, decides nothing
        var bad = [rs.intro, rs.fixed, rs.last].filter(function (b) { return b != null && b !== ""; }).some(function (b) { return L.vcmp(b, b, sc.s) !== 0; }) ||
          (rs.intro && (rs.fixed || rs.last) && L.vcmp(rs.intro, rs.fixed || rs.last, sc.s) === null);
        var e = rs.all_versions ? { result: "in", reasons: [] } : bad ? { result: null, reasons: ["UNORDERABLE_VERSION"] } : L.evalRange(v, rs);
        res = e.result; rr = e.reasons.slice();
        if (!sc.known) addR(rr, "UNKNOWN_SCHEME");
        if (res === "in") {
          if (rs.open) { res = null; addR(rr, "OPEN_RANGE"); }
          else if (rs.all_versions) {
            st.all_versions = true;
            if (src === "kev") { res = null; addR(rr, "NO_VERSION_DATA"); }
            else if (!exactId) { res = null; addR(rr, "WEAK_IDENTITY"); }
          }
          if (res === "in" && cond.length) { res = null; cond.forEach(function (c) { addR(rr, c); }); }
          if (res === "in" && rs.text_parsed) st.text_parsed = true;
        } else if (res === "out") {
          if (!sc.known) { res = null; }
          else if (pr.cut) { res = null; addR(rr, "NO_VERSION_DATA"); }
          else if (pr.default_status === "unknown") res = "none";
          if (exactOnly) st.exact_miss = true;
        } else if (res === "fixed_in_build" && cond.length) { res = null; cond.forEach(function (c) { addR(rr, c); }); }
        if (res === "out" && rs.text_parsed) st.text_parsed = true;
      }
      st.result = res; st.reasons = rr;
      if (r0.may_clear === false || (src === "ai" && r0.may_clear !== true)) st.no_clear = "ai";
      var nc = Array.isArray(T.no_clear) ? T.no_clear : [];
      if (nc.indexOf(src) >= 0 || (pr.org && nc.indexOf(src + ":" + low(pr.org)) >= 0) || (pr.vendor && nc.indexOf(src + ":" + low(pr.vendor)) >= 0)) st.no_clear = st.no_clear || "trust";
      steps.push(st);
      if (isDistro) distro.push(st); else (bySrc[src] = bySrc[src] || []).push(st);
    });
    // 8.2 step 4: a miss on an exact list says nothing when the same source also gives bounded ranges for the product
    Object.keys(bySrc).forEach(function (s) {
      var list = bySrc[s], bounded = list.some(function (x) { return x.status === "affected" && !x.exact_miss && x.result !== "excluded"; });
      list.forEach(function (x) { if (x.exact_miss && x.result === "out" && bounded) x.result = "none"; });
    });
    // one answer per source: an explicit unaffected statement for this version wins inside its source; then in, fixed in
    // build, undecided, out; a source that only says nothing has no data. A clear from a source that may not clear is no data.
    function sourceOf(list) {
      var live = list.filter(function (x) { return x.result !== "excluded"; });
      var cov = live.filter(function (x) { return x.status === "unaffected" && x.result === "out" && x.covers; });
      var ins = live.filter(function (x) { return x.status === "affected" && x.result === "in"; });
      var fx = live.filter(function (x) { return x.result === "fixed_in_build"; });
      var nul = live.filter(function (x) { return x.result === null; });
      var outs = live.filter(function (x) { return x.result === "out"; });
      if (cov.length) return { r: "out", by: cov.concat(outs.filter(function (x) { return cov.indexOf(x) < 0; })) };
      if (ins.length) return { r: "in", by: ins };
      if (fx.length) return { r: "fixed_in_build", by: fx };
      if (nul.length) return { r: null, by: nul };
      if (outs.length) return { r: "out", by: outs };
      return { r: "none", by: [] };
    }
    var res = {};
    Object.keys(bySrc).forEach(function (s) {
      var o = sourceOf(bySrc[s]);
      if (o.r === "out" && o.by.some(function (x) { return x.no_clear; })) {
        o.by.forEach(function (x) { if (x.no_clear) addR(x.reasons, "UNPROVEN"); });
        if (o.by.every(function (x) { return x.no_clear; })) o = { r: "none", by: o.by, unproven: true };
      }
      res[s] = o;
    });
    // 8.2 step 6: a distribution build statement for the item's own build
    if (distro.length) {
      var d = sourceOf(distro);
      if (d.r === "out" && d.by.every(function (x) { return x.no_clear; })) d = { r: "none", by: d.by, unproven: true };
      if (d.r === "out") Object.keys(res).forEach(function (s) { if (res[s].r === "in") { res[s].by.forEach(function (x) { x.result = "fixed_in_build"; x.why = "the distribution's own build is fixed"; }); res[s] = { r: "fixed_in_build", by: res[s].by.concat(d.by) }; } });
      res["distro"] = d;
    }
    var srcs = Object.keys(res), pick = function (r) { return srcs.filter(function (s) { return res[s].r === r; }); };
    var inS = pick("in"), fxS = pick("fixed_in_build"), nuS = pick(null), outS = pick("out"), noneS = pick("none");
    var state = "check", dec = [];
    if (inS.length) { state = "affected"; inS.forEach(function (s) { dec = dec.concat(res[s].by); }); if (outS.length || nuS.length) addR(notes, "SOURCES_DISAGREE"); }
    else if (fxS.length) { state = "fixed_in_build"; fxS.forEach(function (s) { dec = dec.concat(res[s].by); }); }
    else if (nuS.length) { nuS.forEach(function (s) { res[s].by.forEach(function (x) { x.reasons.forEach(function (c) { addR(reasons, c); }); }); }); if (outS.length) addR(reasons, "SOURCES_DISAGREE"); if (!res[nuS[0]].by.some(function (x) { return x.reasons.length; })) addR(reasons, "UNORDERABLE_VERSION"); }
    else if (outS.length) { state = "not_affected"; outS.forEach(function (s) { dec = dec.concat(res[s].by); }); }
    else if (ver && mine.length) { if (noneS.some(function (s) { return res[s].unproven; })) addR(reasons, "UNPROVEN"); else addR(reasons, "NO_VERSION_DATA"); }
    dec.forEach(function (x) { x.decides = true; });
    // 8.4: confidence; a finding that rests only on a text pattern is medium on an exact identity and "check" on a B identity
    var confidence = null;
    if (state !== "check") {
      var textOnly = dec.length && dec.every(function (x) { return x.text_parsed; }), aiOnly = dec.length && dec.every(function (x) { return x.src === "ai"; });
      confidence = eff === "A" ? (textOnly || aiOnly ? "medium" : "high") : textOnly || aiOnly ? "low" : "medium";
      if (textOnly && eff !== "A") { addR(reasons, "TEXT_PARSED_ONLY"); }
      if (dec.some(function (x) { return x.all_versions; })) addR(notes, "ALL_VERSIONS");
    }
    var rawState = state;
    if (state !== "check" && (reasons.length || !ver || !decisiveId)) state = "check";
    var out = { item: txt((item.raw || [item.vendor, item.name, item.version].filter(Boolean).join(" ")) + (item.line ? "  · line " + item.line : ""), 240),
      product: { id: P.id || null, how: txt(P.how || P.via || "", 160), strength: raw }, cve: cveId, state: state, verdict: state,
      reason: null, reasons: reasons, confidence: state === "check" ? null : confidence, sources: uniq(steps.filter(function (x) { return x.result !== "excluded"; }).map(function (x) { return x.src; })), steps: steps, notes: notes, stratum: null };
    if (rawState !== "check") { out.raw_state = rawState; out.stratum = stratumKey(rawState, steps, raw); }
    // gates 3 and 4 (12.5): a decisive verdict ships only from a proven stratum, and no clear while the false-clear bar fails
    if (state !== "check") {
      if (ctx.strata && typeof ctx.strata === "object") {
        var p = ctx.strata[out.stratum];
        if (!p || p.proven !== true) { state = "check"; addR(reasons, "UNPROVEN"); }
        else out.proven = { precision: p.precision, n: p.n };
      }
      if (state === "not_affected" && ctx.clear_ok === false) { state = "check"; addR(reasons, "UNPROVEN"); delete out.proven; }
    }
    if (state === "check") { out.confidence = null; delete out.proven; if (!reasons.length) addR(reasons, rawState === "check" ? "NO_VERSION_DATA" : "UNPROVEN"); }
    out.state = out.verdict = state;
    out.reason = reasons[0] || null;
    steps.forEach(function (x) { if (!x.reasons.length) delete x.reasons; });
    return out;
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
    cut(/\(v\. ?(\d[\w.]*)\)/g, function (a, x) { out.version = out.version || x; });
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
