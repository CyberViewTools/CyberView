// Reference implementations of the version schemes (match schema 12.3b), written apart from site/workbench-lib.js on
// purpose: each follows its scheme's own published algorithm as literally as practical, so a bug in the site's compact code
// shows up as a disagreement in tests/unit/match-versions.test.mjs. Test code only: nothing here is shipped.
// Every function returns -1, 0 or 1, or null when the input is not a valid version of that scheme.

const sign = (n) => (n < 0 ? -1 : n > 0 ? 1 : 0);
const isDigit = (c) => c >= "0" && c <= "9";
const isAlpha = (c) => (c >= "a" && c <= "z") || (c >= "A" && c <= "Z");

/* ---- rpm: a line-by-line port of rpmvercmp() (rpm-software-management/rpm, rpmio/rpmvercmp.cc) ---- */
export function rpmvercmp(a, b) {
  if (a === b) return 0;
  let one = 0, two = 0;
  const at = (s, i) => (i < s.length ? s[i] : "");
  while (at(a, one) || at(b, two)) {
    while (at(a, one) && !isDigit(at(a, one)) && !isAlpha(at(a, one)) && at(a, one) !== "~" && at(a, one) !== "^") one++;
    while (at(b, two) && !isDigit(at(b, two)) && !isAlpha(at(b, two)) && at(b, two) !== "~" && at(b, two) !== "^") two++;
    if (at(a, one) === "~" || at(b, two) === "~") {
      if (at(a, one) !== "~") return 1;
      if (at(b, two) !== "~") return -1;
      one++; two++; continue;
    }
    if (at(a, one) === "^" || at(b, two) === "^") {
      if (!at(a, one)) return -1;
      if (!at(b, two)) return 1;
      if (at(a, one) !== "^") return 1;
      if (at(b, two) !== "^") return -1;
      one++; two++; continue;
    }
    if (!(at(a, one) && at(b, two))) break;
    let s1 = one, s2 = two, isnum;
    if (isDigit(at(a, s1))) { while (isDigit(at(a, s1))) s1++; while (isDigit(at(b, s2))) s2++; isnum = true; }
    else { while (isAlpha(at(a, s1))) s1++; while (isAlpha(at(b, s2))) s2++; isnum = false; }
    if (one === s1) return -1;
    if (two === s2) return isnum ? 1 : -1;
    let x = a.slice(one, s1), y = b.slice(two, s2);
    if (isnum) {
      x = x.replace(/^0+/, ""); y = y.replace(/^0+/, "");
      if (x.length > y.length) return 1;
      if (y.length > x.length) return -1;
    }
    if (x !== y) return x < y ? -1 : 1;
    one = s1; two = s2;
  }
  if (!at(a, one) && !at(b, two)) return 0;
  return !at(a, one) ? -1 : 1;
}
// rpm EVR: epoch (missing = 0), then version, then release; a side without a release matches any release (rpmdsCompareEVR)
export function rpmEVR(a, b) {
  const p = (s) => { const m = /^(?:(\d+):)?(.*?)(?:-([^-]*))?$/.exec(s); return { e: m[1] ? +m[1] : 0, v: m[2], r: m[3] }; };
  const x = p(a), y = p(b);
  if (x.e !== y.e) return x.e < y.e ? -1 : 1;
  const v = rpmvercmp(x.v, y.v); if (v) return v;
  if (x.r === undefined || y.r === undefined) return 0;
  return rpmvercmp(x.r, y.r);
}

/* ---- deb: a port of dpkg's verrevcmp() and dpkg_version_compare() (lib/dpkg/version.c) ---- */
function order(s, i) {
  if (i >= s.length) return 0;
  const c = s[i];
  if (isDigit(c)) return 0;
  if (isAlpha(c)) return c.charCodeAt(0);
  if (c === "~") return -1;
  return c.charCodeAt(0) + 256;
}
function verrevcmp(a, b) {
  let i = 0, j = 0;
  while (i < a.length || j < b.length) {
    let firstDiff = 0;
    while ((i < a.length && !isDigit(a[i])) || (j < b.length && !isDigit(b[j]))) {
      const ac = order(a, i), bc = order(b, j);
      if (ac !== bc) return ac - bc;
      i++; j++;
    }
    while (a[i] === "0") i++;
    while (b[j] === "0") j++;
    while (isDigit(a[i] || "") && isDigit(b[j] || "")) {
      if (!firstDiff) firstDiff = a.charCodeAt(i) - b.charCodeAt(j);
      i++; j++;
    }
    if (isDigit(a[i] || "")) return 1;
    if (isDigit(b[j] || "")) return -1;
    if (firstDiff) return firstDiff;
  }
  return 0;
}
export function debcmp(a, b) {
  const p = (s) => {
    const c = s.indexOf(":"), epoch = c >= 0 ? s.slice(0, c) : "0", rest = c >= 0 ? s.slice(c + 1) : s, d = rest.lastIndexOf("-");
    const up = d >= 0 ? rest.slice(0, d) : rest, rev = d >= 0 ? rest.slice(d + 1) : "";
    if (!/^\d+$/.test(epoch) || !/^\d[A-Za-z0-9.+~:-]*$/.test(up) || !/^[A-Za-z0-9.+~]*$/.test(rev) || (d >= 0 && !rev)) return null;
    return { e: +epoch, up, rev };
  };
  const x = p(String(a).trim()), y = p(String(b).trim());
  if (!x || !y) return null;
  if (x.e !== y.e) return x.e < y.e ? -1 : 1;
  return sign(verrevcmp(x.up, y.up)) || sign(verrevcmp(x.rev, y.rev));
}

/* ---- python: PEP 440, with the regular expression from its Appendix B and the comparison key of `packaging` ---- */
const PEP440 = new RegExp("^\\s*v?(?:(?:(?<epoch>[0-9]+)!)?(?<release>[0-9]+(?:\\.[0-9]+)*)" +
  "(?<pre>[-_\\.]?(?<pre_l>(a|b|c|rc|alpha|beta|pre|preview))[-_\\.]?(?<pre_n>[0-9]+)?)?" +
  "(?<post>(?:-(?<post_n1>[0-9]+))|(?:[-_\\.]?(?<post_l>post|rev|r)[-_\\.]?(?<post_n2>[0-9]+)?))?" +
  "(?<dev>[-_\\.]?(?<dev_l>dev)[-_\\.]?(?<dev_n>[0-9]+)?)?)(?:\\+(?<local>[a-z0-9]+(?:[-_\\.][a-z0-9]+)*))?\\s*$", "i");
const INF = Infinity;
function pyKey(s) {
  const m = PEP440.exec(String(s)); if (!m) return null;
  const g = m.groups, rel = g.release.split(".").map(BigInt);
  while (rel.length > 1 && rel[rel.length - 1] === 0n) rel.pop();
  let pre = null;
  if (g.pre_l) { const l = g.pre_l.toLowerCase(); pre = [{ a: 0, alpha: 0, b: 1, beta: 1, c: 2, rc: 2, pre: 2, preview: 2 }[l], BigInt(g.pre_n || 0)]; }
  const post = g.post ? BigInt(g.post_n1 || g.post_n2 || 0) : null, dev = g.dev ? BigInt(g.dev_n || 0) : null;
  return {
    epoch: BigInt(g.epoch || 0), rel,
    pre: pre ? pre : post === null && dev !== null ? -INF : INF,   // a dev release of the final sorts before its pre-releases
    post: post === null ? -INF : post,
    dev: dev === null ? INF : dev,
  };
}
const cmpNum = (a, b) => (a === b ? 0 : a < b ? -1 : 1);
const cmpAny = (a, b) => {
  if (Array.isArray(a) && Array.isArray(b)) return cmpNum(a[0], b[0]) || cmpNum(a[1], b[1]);
  if (Array.isArray(a)) return b === INF ? -1 : 1;
  if (Array.isArray(b)) return a === INF ? 1 : -1;
  return cmpNum(a, b);
};
export function pycmp(a, b) {
  const x = pyKey(a), y = pyKey(b); if (!x || !y) return null;
  if (x.epoch !== y.epoch) return cmpNum(x.epoch, y.epoch);
  for (let i = 0; i < Math.max(x.rel.length, y.rel.length); i++) { const c = cmpNum(x.rel[i] ?? 0n, y.rel[i] ?? 0n); if (c) return c; }
  return cmpAny(x.pre, y.pre) || cmpAny(x.post, y.post) || cmpAny(x.dev, y.dev);   // the local label is ignored for ranges (schema 5.1)
}

/* ---- maven: a class-for-class port of org.apache.maven.artifact.versioning.ComparableVersion (Maven 3.9.x) ---- */
const QUALIFIERS = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
const ALIASES = { ga: "", final: "", release: "", cr: "rc" };
class IntItem { constructor(s) { this.v = BigInt(s); } type() { return "int"; } isNull() { return this.v === 0n; }
  compareTo(o) { if (!o) return this.v === 0n ? 0 : 1; if (o.type() === "int") return cmpNum(this.v, o.v); return 1; } }
const javaCmp = (a, b) => (a === b ? 0 : a < b ? -1 : 1);
const comparable = (q) => { const i = QUALIFIERS.indexOf(q); return i === -1 ? QUALIFIERS.length + "-" + q : String(i); };
class StringItem {
  constructor(v, followedByDigit) {
    if (followedByDigit && v.length === 1) v = { a: "alpha", b: "beta", m: "milestone" }[v] || v;
    this.v = Object.prototype.hasOwnProperty.call(ALIASES, v) ? ALIASES[v] : v;
  }
  type() { return "string"; } isNull() { return comparable(this.v) === "5"; }
  compareTo(o) { if (!o) return javaCmp(comparable(this.v), "5"); if (o.type() === "string") return javaCmp(comparable(this.v), comparable(o.v)); return -1; }
}
class ListItem extends Array {
  type() { return "list"; } isNull() { return this.length === 0; }
  normalize() { for (let i = this.length - 1; i >= 0; i--) { const it = this[i]; if (it.isNull()) this.splice(i, 1); else if (!(it instanceof ListItem)) break; } }
  compareTo(o) {
    if (!o) { for (const i of this) { const r = i.compareTo(null); if (r) return r; } return 0; }
    if (o.type() === "int") return -1;
    if (o.type() === "string") return 1;
    for (let i = 0; i < Math.max(this.length, o.length); i++) {
      const l = this[i], r = o[i];
      const res = l === undefined ? (r === undefined ? 0 : -1 * r.compareTo(null)) : l.compareTo(r === undefined ? null : r);
      if (res) return res;
    }
    return 0;
  }
}
function parseItem(isDig, buf) { return isDig ? new IntItem(buf.replace(/^0+(?=.)/, "") || "0") : new StringItem(buf, false); }
function mavenParse(version) {
  version = version.toLowerCase();
  const items = new ListItem(); let list = items; const stack = [list];
  let isDig = false, start = 0;
  const push = () => { const n = new ListItem(); list.push(n); list = n; stack.push(n); };
  for (let i = 0; i < version.length; i++) {
    const c = version[i];
    if (c === ".") { list.push(i === start ? new IntItem("0") : parseItem(isDig, version.slice(start, i))); start = i + 1; }
    else if (c === "-") { list.push(i === start ? new IntItem("0") : parseItem(isDig, version.slice(start, i))); start = i + 1; push(); }
    else if (isDigit(c)) {
      if (!isDig && i > start) { if (list.length) push(); list.push(new StringItem(version.slice(start, i), true)); start = i; push(); }
      isDig = true;
    } else {
      if (isDig && i > start) { list.push(parseItem(true, version.slice(start, i))); start = i; push(); }
      isDig = false;
    }
  }
  if (version.length > start) { if (!isDig && list.length) push(); list.push(parseItem(isDig, version.slice(start))); }
  while (stack.length) stack.pop().normalize();
  return items;
}
export function mavencmp(a, b) {
  if (!/^[\x21-\x7e]+$/.test(a) || !/^[\x21-\x7e]+$/.test(b)) return null;
  return sign(mavenParse(a).compareTo(mavenParse(b)));
}

/* ---- semver: SemVer 2.0.0 section 11, with node-semver's leading "v"/"=" and NuGet's optional fourth number ---- */
const SEMVER = /^[=v\s]*(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:\.(0|[1-9]\d*))?(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?\s*$/;
export function semvercmp(a, b) {
  const x = SEMVER.exec(a), y = SEMVER.exec(b); if (!x || !y) return null;
  for (let i = 1; i <= 4; i++) { const c = cmpNum(BigInt(x[i] || 0), BigInt(y[i] || 0)); if (c) return c; }
  if (!x[5] && !y[5]) return 0;
  if (!x[5]) return 1;
  if (!y[5]) return -1;
  const p = x[5].split("."), q = y[5].split(".");
  for (let i = 0; i < Math.max(p.length, q.length); i++) {
    if (p[i] === undefined) return -1;
    if (q[i] === undefined) return 1;
    const pn = /^\d+$/.test(p[i]), qn = /^\d+$/.test(q[i]);
    if (pn && qn) { const c = cmpNum(BigInt(p[i]), BigInt(q[i])); if (c) return c; }
    else if (pn) return -1;
    else if (qn) return 1;
    else if (p[i] !== q[i]) return p[i] < q[i] ? -1 : 1;
  }
  return 0;
}

/* ---- gem: Gem::Version#<=> with canonical_segments (rubygems lib/rubygems/version.rb) ---- */
const GEMRE = /^\s*([0-9]+(?:\.[0-9a-zA-Z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?)?\s*$/;
function gemSegs(s) {
  if (!GEMRE.test(s)) return null;
  const v = s.trim().replace(/-/g, ".pre.");
  const segs = (v.match(/[0-9]+|[a-z]+/gi) || []).map((t) => (/^\d+$/.test(t) ? BigInt(t) : t));
  const k = segs.findIndex((t) => typeof t === "string");
  const num = k < 0 ? segs : segs.slice(0, k), str = k < 0 ? [] : segs.slice(k);
  const trim = (arr) => { const r = arr.slice(); while (r.length && r[r.length - 1] === 0n) r.pop(); return r; };
  return trim(num).concat(trim(str));
}
export function gemcmp(a, b) {
  const l = gemSegs(a), r = gemSegs(b); if (!l || !r) return null;
  for (let i = 0; i < Math.max(l.length, r.length); i++) {
    const x = l[i] ?? 0n, y = r[i] ?? 0n;
    if (x === y) continue;
    if (typeof x === "string" && typeof y !== "string") return -1;
    if (typeof x !== "string" && typeof y === "string") return 1;
    return x < y ? -1 : 1;
  }
  return 0;
}

/* ---- date: ISO 8601 calendar dates or YYYYMMDD, compared as days ---- */
export function datecmp(a, b) {
  const d = (s) => {
    const m = /^(\d{4})-?(\d{2})-?(\d{2})$/.exec(String(s).trim()); if (!m) return null;
    const t = Date.UTC(+m[1], +m[2] - 1, +m[3]), x = new Date(t);
    return x.getUTCFullYear() === +m[1] && x.getUTCMonth() === +m[2] - 1 && x.getUTCDate() === +m[3] ? t : null;
  };
  const x = d(a), y = d(b); if (x === null || y === null) return null;
  return cmpNum(x, y);
}

export const REF = { rpm: rpmEVR, deb: debcmp, python: pycmp, maven: mavencmp, semver: semvercmp, gem: gemcmp, date: datecmp };
