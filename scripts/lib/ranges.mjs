// Range records from the sources that need no AI model (match schema 4.3 CSAF, 4.4 OSV, 4.5 CISA KEV; design section 4
// "Filling gaps without AI"). Pure code, no network: scripts/ranges.mjs fetches the documents on GitHub Actions (cve.yml)
// and hands them here. Every source is kept side by side with the CVE record's (`cna`, `adp`) and NVD's (`nvd`) ranges in
// the corpus, never merged: each stored line is one source document's statement about one CVE.
//
// Stored line (cache/cve/ranges/*.jsonl, docs/schema.md):
//   { cve, src: "csaf" | "osv" | "kev", ref (the document's URL), doc (its id), at (its own release or modified time),
//     e: [entry] }
//   entry: { vendor, product, pkg?, eco?, purl?, cpes? ["vendor:product"], part?, models?, ranges: [range] }
//   range: { status, scheme?, vtype?, intro?, intro_incl?, fixed?, last?, exact?, open?, all_versions?, text_parsed?,
//            distro?, requires? }   (the corpus convention: defaults left out; expandLine() writes the schema's records)
// Bounds are copied as the source states them; whether a bound can be ordered is the scheme's decision at match time.
import { cpeId, purlId, purlBase, osvPurl, csafProducts, W } from "./products.mjs";

const arr = (x) => (Array.isArray(x) ? x : []);
const CVE = /^CVE-\d{4}-\d{4,}$/;
const ctl = /[\u0000-\u001f\u007f]/g;
const txt = (s, n) => String(s == null ? "" : s).replace(ctl, " ").replace(/\s+/g, " ").trim().slice(0, n);
const vs = (s) => txt(s, 64);
const nameOf = (s, n = 160) => { const t = txt(s, n); return /^(n\/?a|unknown|unspecified|-)$/i.test(t) ? "" : t; };
const EXACT_CAP = 400;          // listed versions per range, as the corpus (scripts/lib/cve.mjs)
const ENTRY_CAP = 400;          // entries per line (a Red Hat kernel advisory lists hundreds of packages)

/* ---------- version schemes ---------- */

// a vers scheme, a purl type or an OSV ecosystem -> the match schema's scheme, or null (the product's default decides, else
// generic). "generic", "intdot", "all" and vendor-named vers schemes are not orderings we know: null, the vers scheme kept
// in vtype.
const KNOWN = { semver: "semver", npm: "semver", cargo: "semver", "crates.io": "semver", golang: "semver", go: "semver", nuget: "semver", hex: "semver", pub: "semver",
  composer: "semver", packagist: "semver", pypi: "python", python: "python", maven: "maven", gem: "gem", rubygems: "gem", rpm: "rpm", deb: "deb", debian: "deb", ubuntu: "deb" };
export function schemeFor(t) { return KNOWN[String(t == null ? "" : t).trim().toLowerCase()] || null; }

/* ---------- vers (the CSAF product_version_range grammar) ---------- */

/** "vers:<scheme>/<constraint>|<constraint>..." -> { scheme, ranges: [{intro?, intro_incl?, fixed?, last?, exact?, open?,
 *  all_versions?}] }, or null when it is not a vers string or uses what a range cannot hold ("!=", a bound out of order).
 *  Constraints are paired in the order written (the vers spec requires them sorted): a lower bound (>=, >) closes with the
 *  next upper bound (<, <=); a lower bound with no upper one is open; "=" (or a bare version) is an exact version; "*" is
 *  every version. */
export function parseVers(s) {
  const m = /^vers:([a-z0-9._-]{1,60})\/(.{1,400})$/i.exec(String(s == null ? "" : s).trim());
  if (!m) return null;
  const scheme = m[1], body = m[2].trim();
  if (body === "*") return { scheme, ranges: [{ all_versions: true }] };
  const out = [], exact = [];
  let low = null;
  for (const raw of body.split("|")) {
    const c = /^\s*(>=|<=|!=|<|>|=)?\s*(.+?)\s*$/.exec(raw); if (!c || !c[2]) return null;
    const op = c[1] || "=", v = (() => { try { return decodeURIComponent(c[2]); } catch { return c[2]; } })();
    if (v === "*" || v.length > 64) return null;
    if (op === "!=") return null;
    if (op === "=") { if (low) return null; exact.push(v); continue; }
    if (op === ">=" || op === ">") { if (low) out.push({ intro: low.v, intro_incl: low.incl, open: true }); low = { v, incl: op === ">=" }; continue; }
    const r = low ? { intro: low.v, intro_incl: low.incl } : {};
    if (op === "<") r.fixed = v; else r.last = v;
    out.push(r); low = null;
  }
  if (low) out.push({ intro: low.v, intro_incl: low.incl, open: true });
  if (exact.length) out.push({ exact });
  return out.length ? { scheme, ranges: out } : null;
}

/** A CSAF 2.0 "vls" (vers-like specifier: the vers constraints without the "vers:<scheme>/" prefix, ">=4.0|<4.1.0.3237",
 *  "<= 1.12.0.25") -> the same as parseVers with scheme "vls", or null when the string has no comparator or holds words
 *  ("V2.1 and prior" is free text, read only by textRange). */
export function parseVls(s) {
  const t = String(s == null ? "" : s).trim();
  if (!t || t.length > 400 || !/[<>=]/.test(t) || !/^[\s<>=!|*A-Za-z0-9._+~:()\/-]+$/.test(t) || /[A-Za-z]{2,}\s+[A-Za-z]{2,}/.test(t)) return null;
  return parseVers(`vers:vls/${t}`);
}

/** A product_version_range that is neither vers nor vls (CSAF allows free text there): only the text patterns of match
 *  schema 5.4 (W.parseVersionText, the browser's own code), flagged text_parsed; anything else -> null. */
function textRange(s) {
  const r = W.parseVersionText(s); if (!r) return null;
  const o = { text_parsed: true };
  if (r.all_versions) o.all_versions = true;
  if (r.intro) { o.intro = r.intro; o.intro_incl = r.intro_incl !== false; }
  if (r.fixed) o.fixed = r.fixed; if (r.last) o.last = r.last;
  return o;
}

/* ---------- CSAF 2.0 (match schema 4.3) ---------- */

const AFFECTED = ["known_affected", "first_affected", "last_affected"], FIXED = ["fixed", "first_fixed"], NOT_AFF = ["known_not_affected"];
const IGNORED = ["under_investigation", "recommended"];
const purlVersion = (p) => { const m = /^pkg:[^@?#]+@([^?#]+)(?:\?([^#]*))?/i.exec(String(p || "")); if (!m) return ""; let v; try { v = decodeURIComponent(m[1]); } catch { v = m[1]; } const ep = /(?:^|&)epoch=(\d+)/.exec(m[2] || ""); return vs(ep && ep[1] !== "0" ? `${ep[1]}:${v}` : v); };

/** The product tree's leaves: product_id -> {vendor, name, kind: "version"|"range"|null, value, cpe, purl, part, models}. */
function csafLeaves(tree) {
  const leaves = new Map();
  const helperOf = (p) => { const h = (p && p.product_identification_helper) || {}; const c = typeof h.cpe === "string" ? cpeId(h.cpe) : null; const pu = typeof h.purl === "string" ? purlBase(h.purl) : null;
    return { cpe: c, cpeRaw: typeof h.cpe === "string" ? txt(h.cpe, 200) : "", part: typeof h.cpe === "string" ? (/^cpe:2\.3:([aoh]):/i.exec(h.cpe) || /^cpe:\/([aoh]):/i.exec(h.cpe) || [])[1] || "" : "", purl: pu && purlId(pu) ? pu : null, purlFull: typeof h.purl === "string" ? h.purl : "",
      models: arr(h.model_numbers).filter((x) => typeof x === "string").map((x) => txt(x, 60)).slice(0, 10) }; };
  const walk = (list, ctx) => {
    for (const b of arr(list)) {
      if (!b || typeof b !== "object") continue;
      const c = { ...ctx };
      if (b.category === "vendor") c.vendor = nameOf(b.name, 80);
      else if (b.category === "product_family") c.family = nameOf(b.name);
      else if (b.category === "product_name") { c.name = nameOf(b.name); c.nameHelper = b.product ? helperOf(b.product) : null; }
      if (b.product && b.product.product_id) {
        const h = helperOf(b.product), up = c.nameHelper || {};
        const kind = b.category === "product_version" ? "version" : b.category === "product_version_range" ? "range" : null;
        let name = c.name || "", value = kind ? txt(b.name, 120) : "";
        const purl = h.purl || up.purl || null;
        // Red Hat lists its packages under architecture branches, outside any product_name: the purl names the package
        // and holds the version (the branch name is "openssh-0:8.7p1-38.el9_4.1.x86_64")
        if (!name && purl) { const id = purlId(purl); name = id ? id.slice(id.lastIndexOf("/") + 1).replace(/^[^:]*:/, "") : ""; if (kind === "version" && h.purlFull) value = purlVersion(h.purlFull) || value; }
        if (!name) name = c.family || nameOf(b.product.name);
        leaves.set(String(b.product.product_id), { vendor: c.vendor || "", name, kind, value, cpe: h.cpe || up.cpe || null, cpeRaw: h.cpe ? h.cpeRaw : up.cpeRaw || "", part: h.part || up.part || "", purl, models: h.models.length ? h.models : up.models || [] });
      }
      walk(b.branches, c);
    }
  };
  walk(tree && tree.branches, {});
  for (const f of arr(tree && tree.full_product_names)) if (f && f.product_id && !leaves.has(String(f.product_id))) { const h = helperOf(f); leaves.set(String(f.product_id), { vendor: "", name: nameOf(f.name), kind: null, value: "", cpe: h.cpe, cpeRaw: h.cpeRaw, part: h.part, purl: h.purl, models: h.models }); }
  return leaves;
}

/** A leaf's versions -> compact bounds (no status): [] when it names no version, null when its range cannot be read. */
function leafBounds(l) {
  if (!l.kind || !l.value) return [];
  if (l.kind === "version") return [{ exact: [l.value] }];
  const v = parseVers(l.value);
  if (v) { const sc = schemeFor(v.scheme); return v.ranges.map((r) => ({ vtype: `vers:${v.scheme}`, ...(sc ? { scheme: sc } : {}), ...r })); }
  const w = parseVls(l.value);
  if (w) return w.ranges.map((r) => ({ vtype: "vls", ...r }));
  const t = textRange(l.value);
  return t ? [t] : null;
}
const leafKey = (l) => `${l.vendor}|${l.name}`;
const isRhel = (l) => l && l.cpe && /^redhat:enterprise_linux/.test(l.cpe);
function requirement(rel, l) {
  const b = leafBounds(l), o = { rel, vendor: l.vendor, product: l.name };
  if (l.cpe) o.cpe = [l.cpe]; if (l.purl) o.purl = l.purl; if (l.models.length) o.models = l.models;
  if (!b || !b.length) o.all_versions = true; else Object.assign(o, b[0]);
  return o;
}

/** One CSAF 2.0 document -> { doc, at, url, products (csafProducts' shape, for the dictionary), lines, stats }.
 *  Rules (match schema 4.3; builder's calls marked in docs/schema.md):
 *   - a product is its vendor and product_name (else product_family, else the package its purl names), with any CPE or
 *     purl helper found on it; a relationship (component of, installed on) keeps the component as the product and the
 *     other side as `requires`, or as `distro` when it is Red Hat Enterprise Linux;
 *   - known_affected / first_affected / last_affected: a version -> exact / intro (open) / last; a vers or vls range ->
 *     that range; other text only through the 5.4 patterns (text_parsed), else counted `unparsed`; no version -> no
 *     range (counted: the source says which product, not which versions);
 *   - fixed / first_fixed: when the product has an affected statement in this vulnerability, each fixed version is an
 *     `unaffected` exact version (and closes a single open first_affected); when it has none (Red Hat), one fixed version
 *     is the bound `fixed` of an affected range, several (separate streams) only unaffected exact versions;
 *   - known_not_affected -> unaffected ranges (no version: every version); under_investigation and recommended ignored. */
export function csafRanges(doc, { url = "" } = {}) {
  const tr = (doc && doc.document && doc.document.tracking) || {}, id = txt(tr.id, 80), at = txt(tr.current_release_date || tr.initial_release_date, 40);
  const stats = { statements: 0, no_version: 0, unparsed: 0, fixed_multi: 0, ignored: 0, unknown_product: 0 };
  const out = { doc: id, at, url, products: csafProducts(doc), lines: [], stats };
  const tree = doc && doc.product_tree; if (!tree) return out;
  const leaves = csafLeaves(tree), rels = new Map();
  for (const r of arr(tree.relationships)) {
    const pid = r && r.full_product_name && r.full_product_name.product_id; if (!pid) continue;
    const a = leaves.get(String(r.product_reference)), b = leaves.get(String(r.relates_to_product_reference));
    if (a && b) rels.set(String(pid), { leaf: a, to: b, rel: txt(r.category, 40) });
  }
  for (const v of arr(doc.vulnerabilities)) {
    const cve = String((v && v.cve) || "").trim(); if (!CVE.test(cve)) continue;
    const ps = (v && v.product_status) || {}, groups = new Map();
    for (const cat of [...AFFECTED, ...FIXED, ...NOT_AFF]) for (const pid of arr(ps[cat])) {
      stats.statements++;
      const r = rels.get(String(pid)), leaf = r ? r.leaf : leaves.get(String(pid));
      if (!leaf || !leaf.name) { stats.unknown_product++; continue; }
      // the other side of a relationship that is the same product (firmware "installed on" its own product name) adds nothing
      const to = r && leafKey(r.to) !== leafKey(leaf) ? r.to : null;
      const gk = `${leafKey(leaf)}|${leaf.purl || ""}|${to ? leafKey(to) : ""}`;
      let g = groups.get(gk);
      if (!g) { g = { leaf, cpes: new Set(), part: "", models: new Set(), purl: leaf.purl, aff: [], fix: [], na: [] }; groups.set(gk, g); }
      if (leaf.cpe) { g.cpes.add(leaf.cpe); if (!g.part) g.part = leaf.part; }
      for (const m of leaf.models) g.models.add(m);
      const cond = {};
      if (to) { if (isRhel(to)) { const rel = rhelRelease(to); cond.distro = { name: "rhel", release: rel }; } else cond.requires = [requirement(r.rel, to)]; }
      (AFFECTED.includes(cat) ? g.aff : FIXED.includes(cat) ? g.fix : g.na).push({ cat, leaf, cond });
    }
    for (const cat of IGNORED) stats.ignored += arr(ps[cat]).length;
    const e = [];
    for (const g of groups.values()) {
      const ranges = [], exacts = new Map();
      const push = (r) => {
        if (r.exact) { const k = JSON.stringify({ ...r, exact: 0 }); let x = exacts.get(k); if (!x) { x = { ...r, exact: [] }; exacts.set(k, x); ranges.push(x); } for (const v of r.exact) if (!x.exact.includes(v) && x.exact.length < EXACT_CAP) x.exact.push(v); return; }
        const k = JSON.stringify(r); if (!ranges.some((y) => JSON.stringify(y) === k)) ranges.push(r);
      };
      const openFirst = [];
      for (const s of g.aff) {
        const b = leafBounds(s.leaf);
        if (b === null) { stats.unparsed++; continue; }
        if (!b.length) { stats.no_version++; continue; }
        for (const x of b) {
          let r = { status: "affected", ...x };
          if (x.exact && s.cat === "first_affected") { r = { status: "affected", intro: x.exact[0], intro_incl: true, open: true }; openFirst.push(r); }
          else if (x.exact && s.cat === "last_affected") r = { status: "affected", last: x.exact[0] };
          push({ ...r, ...s.cond });
        }
      }
      const fixedVers = [...new Set(g.fix.flatMap((s) => { const b = leafBounds(s.leaf); return b && b.length === 1 && b[0].exact ? b[0].exact : []; }))];
      if (g.aff.length) {
        if (openFirst.length === 1 && fixedVers.length === 1) { const r = openFirst[0]; delete r.open; r.fixed = fixedVers[0]; }
        for (const s of g.fix) { const b = leafBounds(s.leaf); if (b === null) { stats.unparsed++; continue; } if (!b.length) { stats.no_version++; continue; } for (const x of b) push({ status: "unaffected", ...x, ...s.cond }); }
      } else if (g.fix.length) {
        if (fixedVers.length === 1) {
          const s = g.fix[0], sc = schemeFor(s.leaf.purl ? s.leaf.purl.slice(4, s.leaf.purl.indexOf("/")) : "");
          push({ status: "affected", ...(sc ? { scheme: sc } : {}), fixed: fixedVers[0], ...s.cond });
        } else {
          if (fixedVers.length > 1) stats.fixed_multi++;
          for (const s of g.fix) { const b = leafBounds(s.leaf); if (b === null) { stats.unparsed++; continue; } if (!b.length) { stats.no_version++; continue; } for (const x of b) push({ status: "unaffected", ...x, ...s.cond }); }
        }
      }
      for (const s of g.na) { const b = leafBounds(s.leaf); if (b === null) { stats.unparsed++; continue; } if (!b.length) { push({ status: "unaffected", all_versions: true, ...s.cond }); continue; } for (const x of b) push({ status: "unaffected", ...x, ...s.cond }); }
      if (!ranges.length) continue;
      const ent = { vendor: g.leaf.vendor, product: g.leaf.name };
      if (g.purl) { ent.purl = g.purl; ent.pkg = g.leaf.name; }
      if (g.cpes.size) ent.cpes = [...g.cpes].slice(0, 10);
      if (g.part) ent.part = g.part;
      if (g.models.size) ent.models = [...g.models].slice(0, 10);
      // a range that names its own scheme keeps it; a package's other ranges take the scheme of its purl type
      const psc = g.purl ? schemeFor(g.purl.slice(4, g.purl.indexOf("/"))) : null;
      ent.ranges = ranges.map((r) => (psc && !r.scheme ? { ...r, scheme: psc } : r));
      e.push(ent);
      if (e.length >= ENTRY_CAP) break;
    }
    if (e.length) out.lines.push({ cve, src: "csaf", ref: url, doc: id, at, e });
  }
  return out;
}
function rhelRelease(l) {
  // the release from the product's CPE helper (cpe:/o:redhat:enterprise_linux:9::baseos -> "9"), else from its name
  // ("Red Hat Enterprise Linux BaseOS (v. 9)")
  const f = String(l.cpeRaw || "").split(/(?<!\\):/), v = /^cpe$/i.test(f[0] || "") ? (f[1] === "2.3" ? f[5] : f[4]) : "";
  const m = /^(\d+)/.exec(v || "") || /\(v\.\s*(\d+)/i.exec(l.name);
  return m ? m[1] : "";
}

/* ---------- OSV (match schema 4.4) ---------- */

// advisory bundles that name several CVEs at once; their per-CVE records exist in the same ecosystem (UBUNTU-CVE-*,
// DEBIAN-CVE-*), so a bundle is skipped rather than its fixed version being stated for every CVE it lists
export const OSV_BUNDLES = /^(USN|DSA|DLA|DTSA|RHSA|RHBA|RHEA|ALSA|ALBA|RLSA|SUSE-SU|openSUSE-SU)-/;
const DISTROS = { debian: "debian", ubuntu: "ubuntu", alpine: "alpine", almalinux: "almalinux", "rocky linux": "rocky", "red hat": "rhel", suse: "suse", opensuse: "opensuse", "mageia": "mageia", "wolfi": "wolfi", "chainguard": "chainguard" };
/** An OSV ecosystem -> {name, release} for a distribution's builds ("Ubuntu:22.04:LTS" -> ubuntu 22.04, "Debian:12" ->
 *  debian 12, "Alpine:v3.20" -> alpine 3.20), else null. */
export function distroOfEcosystem(eco) {
  const parts = String(eco || "").split(":"), name = DISTROS[parts[0].trim().toLowerCase()];
  if (!name) return null;
  const rel = parts.slice(1).map((x) => x.trim().replace(/^v(?=\d)/i, "")).find((x) => /^\d[\w.]*$/.test(x));
  return rel ? { name, release: rel.slice(0, 20) } : { name, release: "" };
}
/** The CVEs an OSV record speaks for: its id, its aliases, its upstream list, and a distribution's per-CVE id. */
export function osvCves(doc) {
  const out = new Set(), id = String((doc && doc.id) || "");
  const m = /(CVE-\d{4}-\d{4,})$/.exec(id); if (m) out.add(m[1]);
  for (const x of [...arr(doc && doc.aliases), ...arr(doc && doc.upstream)]) if (CVE.test(String(x))) out.add(String(x));
  return [...out].sort();
}
/** One OSV record -> { doc, at, url, packages (osvPackages' shape, for the dictionary), lines, stats }. Each affected
 *  package's SEMVER and ECOSYSTEM ranges: the events, in the order written, pair up (introduced, then fixed or
 *  last_affected; introduced "0" -> no lower bound; an introduced with nothing after it -> open); `limit` is ignored; GIT
 *  ranges are dropped (no version to compare). `versions[]` becomes an exact list only for a package with no usable
 *  range (otherwise it is OSV's enumeration of the same ranges). Distribution ecosystems set `distro`. Withdrawn records,
 *  records naming no CVE and advisory bundles give no lines. */
export function osvRanges(doc, { url = "" } = {}) {
  const id = txt(doc && doc.id, 80), at = txt(doc && doc.modified, 40);
  const stats = { packages: 0, git: 0, versions_dropped: 0, no_cve: 0, bundle: 0, withdrawn: 0, no_range: 0 };
  const out = { doc: id, at, url: url || (id ? `https://osv.dev/vulnerability/${encodeURIComponent(id)}` : ""), packages: [], lines: [], stats };
  if (!doc || typeof doc !== "object" || !id) return out;
  if (doc.withdrawn) { stats.withdrawn++; return out; }
  const cves = osvCves(doc), byKey = new Map();
  for (const a of arr(doc.affected)) {
    const p = a && a.package; if (!p || !p.name) continue;
    stats.packages++;
    const ecoRaw = txt(p.ecosystem, 60), eco = ecoRaw.split(":")[0], purl = osvPurl(p), distro = distroOfEcosystem(ecoRaw);
    const k = `${purl || eco + "|" + p.name}|${distro ? distro.name + distro.release : ""}`;
    let ent = byKey.get(k);
    if (!ent) { ent = { vendor: "", product: txt(p.name, 200), pkg: txt(p.name, 200), eco, ranges: [] }; if (purl) ent.purl = purl; byKey.set(k, ent); }
    const base = { status: "affected", ...(distro ? { distro } : {}) };
    let usable = 0;
    for (const r of arr(a.ranges)) {
      const type = String((r && r.type) || "").toUpperCase();
      if (type === "GIT") { stats.git++; continue; }
      if (type !== "SEMVER" && type !== "ECOSYSTEM") continue;
      const sc = type === "SEMVER" ? "semver" : schemeFor(eco), vt = type === "SEMVER" ? "SEMVER" : ecoRaw;
      const head = { ...base, ...(sc ? { scheme: sc } : {}), vtype: vt };
      let low;   // undefined: no introduced yet; null: introduced "0"
      const close = (o) => { const x = { ...head }; if (low) { x.intro = low; x.intro_incl = true; } Object.assign(x, o); ent.ranges.push(x); usable++; low = undefined; };
      for (const ev of arr(r.events)) {
        if (!ev || typeof ev !== "object") continue;
        if (ev.introduced != null) { if (low !== undefined) close({ open: true }); const v = vs(ev.introduced); low = v === "0" || !v ? null : v; }
        else if (ev.fixed != null) close({ fixed: vs(ev.fixed) });
        else if (ev.last_affected != null) close({ last: vs(ev.last_affected) });
      }
      if (low !== undefined) close({ open: true });
    }
    const vers = arr(a.versions).filter((x) => typeof x === "string" && x.trim()).map(vs);
    if (vers.length && !usable) {
      const x = ent.ranges.find((y) => y.exact && JSON.stringify({ ...y, exact: 0 }) === JSON.stringify({ ...base, exact: 0 }));
      if (x) { for (const v of vers) if (!x.exact.includes(v) && x.exact.length < EXACT_CAP) x.exact.push(v); }
      else { const sc = schemeFor(eco); ent.ranges.push({ ...base, ...(sc ? { scheme: sc } : {}), vtype: ecoRaw, exact: [...new Set(vers)].slice(0, EXACT_CAP) }); }
    } else if (vers.length) stats.versions_dropped += vers.length;
    if (!usable && !vers.length) stats.no_range++;
  }
  // the record is read in full first (so its counts say what it held), then kept only when it speaks for CVEs
  if (!cves.length) { stats.no_cve++; return out; }
  if (OSV_BUNDLES.test(id) && cves.length > 1) { stats.bundle++; return out; }
  const e = [...byKey.values()].filter((x) => x.ranges.length).slice(0, ENTRY_CAP);
  const seen = new Set();
  for (const x of byKey.values()) if (x.purl && purlId(x.purl) && !seen.has(x.purl)) { seen.add(x.purl); out.packages.push({ purl: x.purl, name: x.pkg, ecosystem: x.eco }); }
  if (e.length) for (const cve of cves) out.lines.push({ cve, src: "osv", ref: out.url, doc: id, at, e });
  return out;
}

/* ---------- CISA KEV (match schema 4.5) ---------- */

export const kevRef = (cve) => `https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search=${encodeURIComponent(cve)}`;
/** CISA's KEV catalog JSON -> [{cve, vendor, product, added, ransom}]. */
export function kevEntries(cat) {
  const out = [];
  for (const v of arr(cat && cat.vulnerabilities)) if (v && CVE.test(v.cveID || "")) out.push({ cve: v.cveID, vendor: nameOf(v.vendorProject, 80), product: nameOf(v.product), added: txt(v.dateAdded, 10), ransom: /^known$/i.test(v.knownRansomwareCampaignUse || "") });
  return out;
}
/** KEV entries -> one line per entry. A KEV entry adds no range: it marks every range of its CVE (markKev). Only when no
 *  range of the CVE, from any source, is for the KEV entry's product (same product id, else the same vendor and name
 *  keys) is one `all_versions` range with src "kev" added, so an item of that product is at least "check"
 *  (NO_VERSION_DATA), never silently clear.
 *  rangesFor(cve) -> the CVE's range records from every other source; idFor(product_ref) -> product id or null;
 *  keyFor(vendor, product) -> a normalised name key. */
export function kevLines(entries, { rangesFor, idFor, keyFor }) {
  const out = [];
  for (const k of arr(entries)) {
    if (!k || !CVE.test(k.cve || "") || !k.product) continue;
    const recs = arr(rangesFor(k.cve)).filter((r) => r && r.src !== "kev");
    const ref = { vendor: k.vendor || "", product: k.product }, kid = idFor(ref), kk = keyFor(ref.vendor, ref.product);
    let covered = null;
    if (kid && recs.some((r) => idFor(r.product_ref) === kid)) covered = "id";
    else if (recs.some((r) => r.product_ref && keyFor(r.product_ref.vendor, r.product_ref.product || r.product_ref.package) === kk)) covered = "name";
    out.push({ cve: k.cve, src: "kev", ref: kevRef(k.cve), doc: k.cve, at: k.added || "", vendor: ref.vendor, product: ref.product, ...(kid ? { product_id: kid } : {}), covered,
      sources: [...new Set(recs.map((r) => r.src))].sort(), e: covered ? [] : [{ vendor: ref.vendor, product: ref.product, ranges: [{ status: "affected", all_versions: true }] }] });
  }
  return out;
}
/** Every range record of a CVE on the KEV catalog carries kev: true (for ranking; match schema 4.5, 9). */
export function markKev(records, kevCves) {
  const s = kevCves instanceof Set ? kevCves : new Set(arr(kevCves));
  return arr(records).map((r) => (r && s.has(r.cve) ? { ...r, kev: true } : r));
}

/* ---------- stored lines -> the schema's range records ---------- */

const bounds = (r) => ({ intro: r.intro ?? null, intro_incl: r.intro == null ? true : r.intro_incl !== false, fixed: r.fixed ?? null, last: r.last ?? null, exact: r.exact || [] });
/** One stored line -> range records in the match schema's shape (section 4), with `product_ref` (what the dictionary
 *  resolves: names, package URL, CPE ids) and `vtype` (the source's own version type) as the corpus's rangeRecords. */
export function expandLine(line) {
  if (!line || !CVE.test(line.cve || "") || !["csaf", "osv", "kev"].includes(line.src)) return [];
  const out = [];
  for (const e of arr(line.e)) {
    const pr = { vendor: e.vendor || "", product: e.product || "", package: e.pkg || "", purl: e.purl || "", collection: "", repo: "", cpe: e.cpes || [], part: e.part || "",
      org: "", default_status: "", cut: false, unknown_rows: 0, ...(e.eco ? { eco: e.eco } : {}), ...(e.models ? { models: e.models } : {}) };
    for (const r of arr(e.ranges)) {
      const requires = arr(r.requires).map((q) => ({ grp: 0, id: (q.cpe && q.cpe[0]) || (q.purl && purlId(q.purl)) || null, part: "", ...bounds(q), all_versions: !!q.all_versions, update: null, editions: [], target_sw: null, target_hw: null,
        rel: q.rel || "", vendor: q.vendor || "", product: q.product || "", ...(q.models ? { models: q.models } : {}) }));
      out.push({ cve: line.cve, src: line.src, ref: line.ref || "", status: r.status, scheme: r.scheme || null, ...bounds(r), changes: [], open: !!r.open, all_versions: !!r.all_versions,
        platforms: [], editions: [], update: null, target_sw: null, target_hw: null, modules: [], requires, distro: r.distro || null, text_parsed: !!r.text_parsed,
        ...(r.vtype ? { vtype: r.vtype } : {}), product_ref: pr });
    }
  }
  return out;
}

/** Stored documents (one JSON object per line: {doc, at, url, lines, products|packages}) -> the newest copy of each
 *  document; a document seen in several files (a GHSA record is in every ecosystem it names) is kept once. */
export function newestDocs(docs) {
  const by = new Map();
  for (const d of arr(docs)) { if (!d || !d.doc) continue; const k = `${d.src || ""}|${d.doc}`, p = by.get(k); if (!p || String(d.at || "") > String(p.at || "")) by.set(k, d); }
  return [...by.values()];
}

/* ---------- source health (reliability rules: back off, alert, never drop silently) ---------- */

/** data/ranges/meta.json -> pipeline-check problems for range sources failing a day or more (pipeline-alert issues). */
export function rangeSourceProblems(meta, now = Date.now()) {
  const out = [];
  for (const [name, h] of Object.entries((meta && meta.sources) || {})) {
    if (!h || h.ok !== false || h.state !== "failing") continue;
    const since = Date.parse(h.failing_since || h.at || 0);
    if (!isFinite(since) || now - since < 864e5) continue;
    out.push({ id: `range-source-${String(name).replace(/[^a-z0-9-]/gi, "-").toLowerCase()}`, level: "warn", threshold_min: 24 * 60,
      text: `the ${name} range source (My software matching) has failed ${h.fails} runs in a row since ${String(h.failing_since).slice(0, 16).replace("T", " ")} UTC: ${h.error}; its last good ranges are kept` });
  }
  return out;
}

/* ---------- which CSAF documents to read ---------- */

// the ICS collector's sources whose `doc` is a CSAF 2.0 document (scripts/ics.mjs); the others link a page or a PDF
const ICS_CSAF = new Set(["cisa", "siemens", "schneider", "abb", "phoenix"]);
/** The CSAF documents CyberView's collectors already list (data/psirt/advisories.json `csaf`, data/ics/advisories.json
 *  `doc`): [{url, updated, vendor, src}], https only, one per URL (the newest `updated`), newest first. The hosts' robots.txt
 *  were checked by those collectors (scripts/psirt.mjs, scripts/ics.mjs); this reads the same documents again for their
 *  product trees. */
export function csafTargets(psirt, ics) {
  const by = new Map();
  const add = (url, updated, vendor, src) => {
    const u = String(url || "").trim(); if (!/^https:\/\/[^\s]{8,300}$/.test(u)) return;
    const p = by.get(u); if (!p || String(updated || "") > p.updated) by.set(u, { url: u, updated: txt(updated, 40), vendor: txt(vendor, 80), src });
  };
  for (const a of arr(psirt)) if (a && a.csaf) add(a.csaf, a.updated || a.published, a.vendor, `psirt:${a.vkey || ""}`);
  for (const a of arr(ics)) if (a && ICS_CSAF.has(a.source) && /\.json$/i.test(String(a.doc || ""))) add(a.doc, a.updated || a.published, a.vendor, `ics:${a.source}`);
  return [...by.values()].sort((a, b) => (a.updated < b.updated ? 1 : a.updated > b.updated ? -1 : a.url < b.url ? -1 : 1));
}

/* ---------- OSV incremental reading (after one bootstrap, only changed records) ---------- */

// OSV publishes, per ecosystem, modified_id.csv: one "<modified>,<id>" line per record, newest first. After the first read
// of an ecosystem (one all.zip, or this list plus one fetch per record), each run reads only the head of the list and fetches
// the records modified since its checkpoint; whole exports are never downloaded again.
/** An OSV time -> a key that sorts in time order as a string: the fraction padded to nine digits
 *  ("2026-11-28T22:00:06.656759644Z" and "2025-08-12T21:44:24Z" compare correctly; as written, "." sorts before "Z"). */
export function timeKey(t) {
  const m = /^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:\.(\d{1,9}))?Z?$/.exec(String(t || "").trim());
  return m ? `${m[1]}.${(m[2] || "").padEnd(9, "0")}Z` : String(t || "");
}
/** modified_id.csv text -> [{at, id}]; with partial, the last line (cut by a byte range) is left out. */
export function parseModifiedIds(text, { partial = false } = {}) {
  const lines = String(text || "").split("\n"); if (partial) lines.pop();
  const out = [];
  for (const l of lines) { const m = /^\s*(\d{4}-\d{2}-\d{2}T[0-9:.]+Z?)\s*,\s*([A-Za-z0-9._:\/-]{3,120})\s*$/.exec(l); if (m) out.push({ at: m[1], id: m[2].slice(m[2].lastIndexOf("/") + 1) }); }
  return out;
}
/** May this OSV id speak for a CVE? Malicious-package reports (MAL-) never do, and advisory bundles (USN-, DSA-, DLA-, ...)
 *  are covered by the per-CVE records (UBUNTU-CVE-*, DEBIAN-CVE-*) of the same ecosystem; both are never fetched. */
export function osvWanted(id) { const s = String(id || ""); return !!s && !/^MAL-/i.test(s) && !OSV_BUNDLES.test(s); }
/** The head of modified_id.csv -> {ids: wanted ids modified after `since` (each once), newest (the new checkpoint), done
 *  (the list reached `since`, so nothing older needs reading)}. */
export function osvChanged(entries, since) {
  const ids = [], seen = new Set(), sk = since ? timeKey(since) : ""; let newest = since || "", done = false;
  for (const e of arr(entries)) {
    if (!e || !e.at) continue;
    const k = timeKey(e.at);
    if (k > timeKey(newest)) newest = e.at;
    if (sk && k <= sk) { done = true; continue; }
    if (osvWanted(e.id) && !seen.has(e.id)) { seen.add(e.id); ids.push(e.id); }
  }
  return { ids, newest, done };
}
