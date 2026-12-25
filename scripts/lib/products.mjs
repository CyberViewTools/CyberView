// The product dictionary: one id per product, the names every source uses for it, and the names no rule could join.
// Match schema sections 3.1-3.6 and 12.3a, design section 3 (docs/superpowers/specs/2026-11-27-*). No AI model, no
// network here except fetchNvdProducts, which is given its fetch function. Built by scripts/products.mjs into
// data/products/; names are normalised by W.normName in site/workbench-lib.js, the same code the browser runs.
//
// Evidence, in this order; a later step never overrides an earlier, stronger alias (3.4):
//   1 NVD's product list (Products API, and the CPE vendor:product of NVD's ranges in the corpus)   A  basis cpe
//   2 CVE records giving both a name and a CPE (assigner or CISA ADP `cpes`)                           A  basis cpe
//   3 the Scanner's detection rules that carry a CPE (scanner/lib/fp-*.mjs)                            A  basis scanner
//   4 packages: packageName + collectionURL, OSV packages, CSAF purl helpers -> purl ids               A  basis package
//   5 CSAF product trees: by their CPE or purl helper (A), else by name through the rules (step 7)
//   6 CISA KEV vendor + product, joined to the CPE of the entry's CVE                                  B  basis cpe
//   7 every other vendor/product name: equal vendor and product keys (B), a product key unique across vendors and at
//     least 6 characters (C), a release of a known family (B, family set), else a new rule-made id (B with a vendor,
//     C without), listed in unresolved.json with its CVE count (3.6); before the C join and the new id, the name-shape rules
//     (scripts/lib/name-rules.mjs: order number, restated bracket, running on, tagline, list) join a name whose every
//     reading resolves under its vendor (B, basis rule, with the rule's name in `rule`)
// Step 8 (the AI alias desk) is not part of this file: this slice is rules only.
import { readFileSync, writeFileSync, mkdirSync, rmSync, existsSync, readdirSync, renameSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { pathToFileURL } from "node:url";
import vm from "node:vm";
import { applicability } from "./cve.mjs";
import { nameRulesConfig, ruleJoin } from "./name-rules.mjs";

const ROOT = join(import.meta.dirname, "..", "..");
/** The browser's matcher library, run here so the build and the page normalise names with the same code. */
export const W = (() => { const sb = { window: {} }; vm.runInNewContext(readFileSync(join(ROOT, "site", "workbench-lib.js"), "utf8"), sb); return sb.window.CVWorkbench; })();

export const V = 1;                                       // schema version of every file written to data/products/
export const ID_RE = /^[^\sA-Z:]{1,80}:[^\sA-Z]{1,200}$/; // vendor:product, lowercase, no spaces (purl ids keep '/' and '@'; a
                                                          // CPE product may hold an escaped ':', cisco:dna_spaces:_connector)
export const NVD_API = "https://services.nvd.nist.gov/rest/json/cpes/2.0";
export const NVD_STEMS = 3;                               // English title stems kept per NVD product
export const LIMITS = { file: 5e6, alias_shard: 2e6, product_shard: 2e6 };
export const C_MIN = 6;                                   // a product key alone joins (C) only at this length or more
const RANK = { A: 0, B: 1, AI: 2, C: 3 };              // AI: a join the alias desk proposed and a separate check approved (3.4 step 8)
const STEP_ORDER = { cpe: 0, scanner: 1, package: 2, rule: 3 };
const txt = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const nameOf = (s, n = 160) => { const t = txt(s, n); return /^(n\/a|na|unknown|unspecified|-)$/i.test(t) ? "" : t; };
const arr = (x) => (Array.isArray(x) ? x : []);
const plain = (x) => JSON.parse(JSON.stringify(x));      // values made inside the vm sandbox, as ordinary objects
const sortStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const iso = (ms) => new Date(ms).toISOString().replace(/\.\d+Z$/, "Z");

/* ---------- identifiers: CPE names and package URLs ---------- */

const unesc = (s) => String(s || "").replace(/\\(.)/g, "$1");
const cpeField = (s) => { const v = unesc(s).toLowerCase(); return v === "*" || v === "-" ? "" : v; };
/** A CPE 2.3 formatted string or a CPE 2.2 URI -> {part, vendor, product, version, update, target_sw, target_hw}, or null. */
export function parseCpe(s) {
  s = String(s || "").trim();
  let f;
  if (/^cpe:2\.3:/i.test(s)) f = s.split(/(?<!\\):/).slice(2);
  else if (/^cpe:\/[aoh]?:/i.test(s)) { f = s.slice(5).split(":").map((x) => { try { return decodeURIComponent(x); } catch { return x; } }); f = [f[0], f[1], f[2], f[3], f[4], "", "", "", "", "", ""]; }
  else return null;
  const part = String(f[0] || "").toLowerCase(), vendor = cpeField(f[1]), product = cpeField(f[2]);
  if (!/^[aoh]$/.test(part) || !vendor || !product || /[\s<>]/.test(vendor + product) || vendor.includes(":") || vendor.length > 80 || product.length > 160) return null;
  return { part, vendor, product, version: cpeField(f[3]), update: cpeField(f[4]), target_sw: cpeField(f[8]), target_hw: cpeField(f[9]) };
}
/** CPE string -> its product id ("vendor:product"), or null. */
export function cpeId(s) { const c = parseCpe(s); return c ? `${c.vendor}:${c.product}` : null; }

// package registries by host (CVE JSON 5 collectionURL); only registries, never a project's home page
const REGISTRIES = [
  [/^(www\.)?npmjs\.(com|org)$|^registry\.npmjs\.org$/, "npm"],
  [/^pypi\.(org|python\.org)$/, "pypi"],
  [/^(repo1?\.maven\.(apache\.)?org|search\.maven\.org|central\.sonatype\.com|mvnrepository\.com)$/, "maven"],
  [/^rubygems\.org$/, "gem"],
  [/^crates\.io$/, "cargo"],
  [/^(pkg\.go\.dev|proxy\.golang\.org|go\.dev)$/, "golang"],
  [/^(www\.)?nuget\.org$|^api\.nuget\.org$/, "nuget"],
  [/^packagist\.org$/, "composer"],
  [/^(repo\.)?hex\.pm$/, "hex"],
  [/^(www\.)?(meta)?cpan\.org$/, "cpan"],
  [/^pub\.dev$/, "pub"],
];
const OSV_TYPES = { npm: "npm", pypi: "pypi", maven: "maven", rubygems: "gem", "crates.io": "cargo", go: "golang", nuget: "nuget", packagist: "composer", hex: "hex", pub: "pub" };
function purlOf(type, name, ns = "") {
  name = txt(name, 200); if (!name) return null;
  if (type === "pypi") name = name.toLowerCase().replace(/[-_.]+/g, "-");
  else if (type === "npm" || type === "nuget" || type === "composer" || type === "gem" || type === "cargo") name = name.toLowerCase();
  if (type === "maven") { const m = /^([^:\s\/]+)[:\/]([^:\s\/]+)$/.exec(name); if (!m) return null; return `pkg:maven/${m[1].toLowerCase()}/${m[2].toLowerCase()}`; }
  if (type === "npm" && name.startsWith("@")) { const [scope, n] = name.slice(1).split("/"); return scope && n ? `pkg:npm/%40${scope}/${n}` : null; }
  if (/\s/.test(name)) return null;
  return `pkg:${type}/${ns ? ns + "/" : ""}${name}`;
}
/** packageName + collectionURL (CVE JSON 5) -> a package URL without version, or null when the URL is no known registry. */
export function purlFromPackage(name, url) {
  if (!txt(name, 200) || !url) return null;
  let u; try { u = new URL(String(url)); } catch { return null; }
  const host = u.hostname.toLowerCase();
  if (host === "access.redhat.com" && /package-browser/.test(u.pathname)) return purlOf("rpm", name.toLowerCase(), "redhat");
  for (const [re, type] of REGISTRIES) if (re.test(host)) return purlOf(type, name);
  return null;
}
/** Package URL -> product id ("npm:lodash", "maven:group/artifact"), or null. */
export function purlId(purl) {
  const m = /^pkg:([a-z][a-z0-9.+-]*)\/([^?#]+)/i.exec(String(purl || ""));
  if (!m) return null;
  let path = m[2]; const at = path.lastIndexOf("@"); if (at > 0) path = path.slice(0, at);
  try { path = decodeURIComponent(path); } catch { return null; }
  const id = `${m[1].toLowerCase()}:${path.toLowerCase()}`;
  return ID_RE.test(id) ? id : null;
}
/** A package URL without its version, qualifiers and subpath ("pkg:rpm/redhat/openssh@8.7p1?arch=x86_64" -> "pkg:rpm/redhat/openssh"). */
export const purlBase = (p) => { const m = /^pkg:[a-z][a-z0-9.+-]*\/[^?#]+/i.exec(String(p || "")); if (!m) return null; let b = m[0]; const at = b.lastIndexOf("@"); if (at > b.lastIndexOf("/")) b = b.slice(0, at); return b; };

/* ---------- sources -> entries ---------- */

/** One CVE JSON 5 record -> identity entries [{cve, src, vendor, product, packageName, collectionURL, cpes, platforms, ranged}]
 *  for the assigner's (cna) and CISA's (adp) affected lists. Rejected records give none. */
export function entriesFromRecord(rec) {
  const md = rec && rec.cveMetadata, id = md && md.cveId;
  if (!/^CVE-\d{4}-\d{4,}$/.test(id || "") || md.state === "REJECTED") return [];
  const c = rec.containers || {}, out = [];
  const take = (src, cont) => {
    // an entry the record pairs with an applicability CPE (applicability() in scripts/lib/cve.mjs) carries that CPE, as
    // the corpus row does
    const ap = applicability(cont || {}), pairs = ap.pairs, partOf = new Map(ap.all.map((m) => [m.id, m.part]));
    arr(cont && cont.affected).forEach((a, i) => { const e = entry(id, src, a); if (!e) return; for (const vp of pairs.get(i) || []) { const c = idCpe(vp, partOf.get(vp)); if (c && !e.cpes.some((x) => cpeId(x) === vp)) { e.cpes.push(c); (e.appl_cpes ||= []).push(c); } } out.push(e); });
    // CVE JSON 5.1 cpeApplicability (Microsoft and others state their CPEs there, not per affected entry): its vulnerable
    // CPE names are the assigner's own product codes, kept as one entry without a name
    const crit = new Set();
    const walk = (nodes) => { for (const n of arr(nodes)) { for (const m of arr(n && n.cpeMatch)) if (m && m.vulnerable !== false && typeof m.criteria === "string" && crit.size < 60) crit.add(m.criteria); walk(n && n.children); } };
    for (const a of arr(cont && cont.cpeApplicability)) walk(a && a.nodes);
    if (crit.size) out.push({ cve: id, src, vendor: "", product: "", packageName: "", collectionURL: "", cpes: [...crit], platforms: [], ranged: false, applicability: true });
  };
  take("cna", c.cna);
  for (const a of arr(c.adp)) take("adp", a);
  return out;
}
function entry(cve, src, a) {
  if (!a || typeof a !== "object") return null;
  const e = { cve, src, vendor: nameOf(a.vendor, 80), product: nameOf(a.product), packageName: nameOf(a.packageName, 200), collectionURL: txt(a.collectionURL, 300),
    cpes: arr(a.cpes).filter((x) => typeof x === "string").slice(0, 20), platforms: arr(a.platforms).filter((x) => typeof x === "string").map((x) => txt(x, 60)).slice(0, 12),
    ranged: Array.isArray(a.ranges) ? a.ranges.length > 0 : arr(a.versions).some((v) => v && !/^(n\/a|unspecified|unknown|)$/i.test(String(v.version || "").trim())) || a.defaultStatus === "affected" };
  return e.vendor || e.product || e.packageName || e.cpes.length ? e : null;
}
/** One corpus row (cache/cve/<year>.jsonl) -> identity entries. The corpus shape of scripts/lib/cve.mjs (CORPUS_VERSION 3,
 *  docs/schema.md): `rng`, every assigner and ADP affected entry ({src, org?, vendor, product, pkg?, coll?, repo?, cpes?
 *  as "vendor:product" ids, part?, platforms?, ranges}), and `nrng.e`, NVD's entries ({src: "nvd", vendor, product, part,
 *  cpes, ranges}); the same entries rangeRecords(row) turns into range records with this `product_ref`. A row from before
 *  version 3 gives its first vendor/product and NVD's `aff` instead. Rejected CVEs are left out (design, builder's call). */
const idCpe = (id, part) => { const i = String(id || "").indexOf(":"); return i > 0 ? `cpe:2.3:${/^[aoh]$/.test(part || "") ? part : "a"}:${id.slice(0, i)}:${id.slice(i + 1).replace(/:/g, "\\:")}` : null; };
export function corpusEntries(row) {
  if (!row || row.state === "R" || !/^CVE-\d{4}-\d{4,}$/.test(row.id || "")) return [];
  const out = [], nv = row.nrng && Array.isArray(row.nrng.e) ? row.nrng.e : [];
  for (const a of [...arr(row.rng), ...nv]) {
    if (!a || typeof a !== "object") continue;
    const e = entry(row.id, ["cna", "adp", "nvd"].includes(a.src) ? a.src : "cna", { vendor: a.vendor, product: a.product, packageName: a.pkg, collectionURL: a.coll,
      cpes: arr(a.cpes).map((c) => idCpe(c, a.part)).filter(Boolean), platforms: a.platforms, ranges: arr(a.ranges) });
    // the record's cpeApplicability CPEs (CORPUS_VERSION 4): the name-less entry seeds the products like NVD's (step 1);
    // an entry joined to them by applicability() in scripts/lib/cve.mjs teaches its name at strength A (step 2)
    if (e && a.appl && !e.vendor && !e.product && !e.packageName) e.applicability = true;
    if (e) out.push(e);
  }
  if (Array.isArray(row.rng) || row.nrng) return out;
  // before CORPUS_VERSION 3: the first vendor/product of the record and NVD's ranges (affectedFromNvd's shape)
  if (row.vendor || row.product) { const e = entry(row.id, "cna", { vendor: row.vendor, product: row.product }); if (e) out.push(e); }
  const seen = new Set();
  for (const r of arr(row.aff)) {
    if (!r || !r.vendor || !r.product) continue;
    const v = String(r.vendor).toLowerCase().replace(/ /g, "_"), p = String(r.product).toLowerCase().replace(/ /g, "_");
    if (seen.has(v + ":" + p)) continue; seen.add(v + ":" + p);
    out.push({ cve: row.id, src: "nvd", vendor: r.vendor, product: r.product, packageName: "", collectionURL: "", cpes: [idCpe(`${v}:${p}`, r.part)], platforms: [], ranged: true });
  }
  return out;
}
/** A range record's product_ref (rangeRecords in scripts/lib/cve.mjs, expandLine in scripts/lib/ranges.mjs) -> the
 *  dictionary's product id and how it was found: its CPE id (A), its package URL (A), else the rule join of its vendor and product name (B or C), else null. */
export function productIdFor(dict, ref) {
  if (!ref) return null;
  for (const c of arr(ref.cpe)) if (dict.products.has(c)) return { id: c, strength: "A", via: "cpe" };
  // a package URL the source states (OSV, CSAF helpers), else one built from packageName + collectionURL
  for (const purl of [ref.purl && purlBase(ref.purl), ref.package && purlFromPackage(ref.package, ref.collection)]) if (purl && dict.purl.has(purl)) return { id: dict.purl.get(purl), strength: "A", via: "package" };
  const name = ref.product || ref.package; if (!name) return null;
  const VT = dict.config && dict.config.vendors, vk = ref.vendor ? W.normVendor(ref.vendor, VT, name) : "";
  const j = dict.joins.get(`${vk}|${W.aliasKey(W.splitName(name, { vendor: ref.vendor || "", vendors: VT }))}`);
  return j && j.id ? { id: j.id, strength: j.strength, via: j.via } : null;
}
/** An OSV affected[].package -> its package URL without version: its own purl, else built from the ecosystem and name
 *  (language registries, and Debian, Ubuntu and Alpine builds), or null. */
export function osvPurl(p) {
  if (!p || typeof p !== "object") return null;
  const eco = String(p.ecosystem || "").split(":")[0], low = eco.toLowerCase();
  let purl = p.purl ? purlBase(p.purl) : null;
  if (!purl && OSV_TYPES[low]) purl = purlOf(OSV_TYPES[low], p.name);
  if (!purl && (low === "debian" || low === "ubuntu")) purl = purlOf("deb", p.name, low);
  if (!purl && low === "alpine") purl = purlOf("apk", p.name, "alpine");
  return purl && purlId(purl) ? purl : null;
}
/** OSV record -> [{cve, purl, name, ecosystem}], one per package. */
export function osvPackages(doc) {
  if (!doc || typeof doc !== "object") return [];
  const cve = [doc.id, ...arr(doc.aliases)].find((x) => /^CVE-\d{4}-\d{4,}$/.test(x || "")) || "", out = new Map();
  for (const a of arr(doc.affected)) {
    const p = a && a.package; if (!p) continue;
    const purl = osvPurl(p);
    if (purl && !out.has(purl)) out.set(purl, { cve, purl, name: txt(p.name, 200), ecosystem: txt(String(p.ecosystem || "").split(":")[0], 40) });
  }
  return [...out.values()];
}
/** CSAF advisory -> [{vendor, product, cpe, purl, cves}]: each product_name branch under its vendor (a product_family
 *  with no product_name under it counts as the product), with the first CPE or purl helper found under it. */
export function csafProducts(doc) {
  const tree = doc && doc.product_tree; if (!tree) return [];
  const cves = arr(doc.vulnerabilities).map((v) => v && v.cve).filter((x) => /^CVE-\d{4}-\d{4,}$/.test(x || ""));
  const out = new Map();
  const helper = (b) => { let h = { cpe: null, purl: null }; const walk = (x) => { if (!x || (h.cpe && h.purl)) return; const ph = x.product && x.product.product_identification_helper; if (ph) { if (!h.cpe && ph.cpe) h.cpe = cpeId(ph.cpe); if (!h.purl && ph.purl) h.purl = purlBase(ph.purl); } arr(x.branches).forEach(walk); }; walk(b); return h; };
  const hasName = (b) => arr(b.branches).some((x) => x && (x.category === "product_name" || hasName(x)));
  const walk = (list, vendor) => {
    for (const b of arr(list)) {
      if (!b || typeof b !== "object") continue;
      if (b.category === "vendor") { walk(b.branches, nameOf(b.name, 80)); continue; }
      if (b.category === "product_name" || (b.category === "product_family" && !hasName(b))) {
        const product = nameOf(b.name), h = helper(b);
        if (vendor && product && !out.has(vendor + "|" + product)) out.set(vendor + "|" + product, { vendor, product, cpe: h.cpe, purl: h.purl, cves });
        continue;
      }
      // a leaf outside any product_name branch (Red Hat lists its packages under architecture branches): its purl names it
      const ph = b.product && b.product.product_identification_helper, pu = ph && ph.purl && purlBase(ph.purl), pid = pu && purlId(pu);
      if (vendor && pid && !out.has("purl|" + pu)) out.set("purl|" + pu, { vendor, product: pid.slice(pid.lastIndexOf("/") + 1).replace(/^[^:]*:/, ""), cpe: null, purl: pu, cves });
      walk(b.branches, vendor);
    }
  };
  walk(tree.branches, "");
  return [...out.values()];
}
/** The Scanner's rule tables -> CPE seeds [{vp, vendor, product, label}] (rules whose cpe is a plain vendor:product). */
export function scannerSeeds(lists) {
  const out = new Map();
  for (const list of arr(lists)) for (const r of arr(list)) {
    const m = /^([a-z0-9_.\-]+):([a-z0-9_.\-+]+)$/i.exec(String(r && r.cpe || "").trim());
    if (!m) continue;
    const vp = `${m[1]}:${m[2]}`.toLowerCase(), s = { vp, vendor: nameOf(r.vendor, 80), product: nameOf(r.product), label: nameOf(r.label) };
    out.set(`${vp}|${s.vendor}|${s.product}|${s.label}`, s);
  }
  return [...out.values()].sort((a, b) => sortStr(a.vp + a.product + a.label, b.vp + b.product + b.label));
}
export const SCANNER_DIR = join(ROOT, "scanner", "lib");
/** Every RULES table in scanner/lib/fp-*.mjs (local files; the Scanner's own detection rules). */
export async function loadScannerRules(dir = SCANNER_DIR) {
  const out = [];
  for (const f of existsSync(dir) ? readdirSync(dir).filter((f) => /^fp-.*\.mjs$/.test(f)).sort() : []) {
    try { const m = await import(pathToFileURL(join(dir, f)).href); if (Array.isArray(m.RULES)) out.push(m.RULES); } catch { /* a rules file that does not load adds nothing */ }
  }
  return out;
}

/* ---------- NVD's product list (Products API 2.0) ---------- */

export const emptyNvdStore = () => ({ v: 1, since: null, next: null, started_at: null, products: {} });
/** One Products API page -> [{vp, part, stem, deprecated, by}]; the stem is the English title with the version cut off. */
export function nvdRows(page) {
  const out = [];
  for (const it of arr(page && page.products)) {
    const c = it && it.cpe, p = c && parseCpe(c.cpeName); if (!p) continue;
    const title = txt((arr(c.titles).find((t) => t && /^en/i.test(t.lang || "")) || {}).title, 200);
    let stem = title;
    if (title && p.version) {
      // cut the version off the title: where the CPE's version string starts, else at the first word that starts with the
      // version's leading number ("Cisco IOS 12.0.1 XE" for ios:12.0(1)xe is "Cisco IOS", not "Cisco IOS XE")
      const i = title.toLowerCase().indexOf(" " + p.version.toLowerCase()), lead = (/^\d+/.exec(p.version) || [""])[0];
      if (i > 0) stem = title.slice(0, i);
      else if (lead) { const w = title.split(" "), k = w.findIndex((x, n) => n > 0 && x.replace(/^v/i, "").startsWith(lead)); if (k > 0) stem = w.slice(0, k).join(" "); }
    }
    const vp = `${p.vendor}:${p.product}`;
    const by = [...new Set(arr(c.deprecatedBy).map((d) => cpeId(d && d.cpeName)).filter((x) => x && x !== vp))].sort();
    out.push({ vp, part: p.part, stem: txt(stem, 120), deprecated: c.deprecated === true, by });
  }
  return out;
}
/** Merge Products API rows into the compact store {products: {vp: {p, a, t, d}}}: part, any CPE name not deprecated (a),
 *  up to NVD_STEMS title stems (t), the vendor:product its deprecated names moved to (d). Idempotent. */
export function mergeNvd(store, rows) {
  for (const r of arr(rows)) {
    if (!r || !ID_RE.test(r.vp || "")) continue;
    const x = store.products[r.vp] || (store.products[r.vp] = { p: r.part || "a", a: 0, t: [], d: [] });
    if (!r.deprecated) x.a = 1;
    if (r.stem && !x.t.includes(r.stem) && x.t.length < NVD_STEMS) x.t.push(r.stem);
    for (const b of arr(r.by)) if (!x.d.includes(b) && x.d.length < 4) x.d.push(b);
  }
  return store;
}
/** Read NVD's product list into the store with the CVE step's paging and pauses (scripts/cve.mjs nvd): a full read the
 *  first time, resumed across runs at `next` when a page fails four times or the time budget runs out, then only what NVD
 *  changed since the last read, in windows of at most 120 days. fetchJson(url, headers) returns the parsed page or null. */
export async function fetchNvdProducts({ store, fetchJson, sleep, now = Date.now, key = "", pageSize = 10000, maxMinutes = Infinity, log = () => {} }) {
  const t0 = now(), full = !store.since, pause = key ? 700 : 6500, headers = key ? { apiKey: key } : {};
  if (full && store.next == null) store.started_at = iso(t0);
  const windows = [];
  if (full) windows.push("");
  else { let from = Date.parse(store.since) - 5 * 6e4; const to = t0; while (from < to) { const end = Math.min(to, from + 119 * 864e5); windows.push(`&lastModStartDate=${new Date(from).toISOString()}&lastModEndDate=${new Date(end).toISOString()}`); from = end; } }
  let pages = 0, rows = 0;
  for (const w of windows) {
    for (let start = full ? store.next || 0 : 0, total = Infinity; start < total; start += pageSize) {
      const url = `${NVD_API}?resultsPerPage=${pageSize}&startIndex=${start}${w}`;
      let j = null;
      // a refusal or a robots.txt rule (e.final) is asked once; anything else up to four times
      for (let t = 0; t < 4 && !j; t++) { let final = false; try { j = await fetchJson(url, headers); } catch (e) { j = null; final = !!(e && e.final); } if (final) break; if (!j && t < 3) await sleep(30000); }
      if (!j) { if (full) store.next = start; log(`NVD products: page at ${start} failed four times; the next run resumes there`); return { complete: false, pages, rows, full }; }
      total = Number(j.totalResults) || 0; pages++;
      const got = nvdRows(j); rows += got.length; mergeNvd(store, got);
      if (start + pageSize < total) {
        if ((now() - t0) / 6e4 >= maxMinutes) { if (full) store.next = start + pageSize; log(`NVD products: time budget reached at ${start + pageSize} of ${total}; the next run resumes there`); return { complete: false, pages, rows, full }; }
        await sleep(pause);
      }
    }
  }
  store.since = full ? store.started_at || iso(t0) : iso(t0); store.next = null; store.started_at = null;
  return { complete: true, pages, rows, full };
}

/* ---------- the build ---------- */

const DISTRO_TYPES = new Set(["rpm", "deb", "apk"]);
const KIND = { a: "application", o: "os", h: "hardware" };
const PURL_SCHEME = { npm: "semver", cargo: "semver", golang: "semver", nuget: "semver", composer: "semver", pypi: "python", maven: "maven", gem: "gem", rpm: "rpm", deb: "deb" };
const PLATFORM_WORDS = [[/arm64|aarch64/, "arm64"], [/x64|x86[-_ ]64|amd64|64-bit/, "x64"], [/32-bit|\bx86\b|i[36]86/, "x86"], [/\barm\b/, "arm"], [/windows/, "windows"], [/linux/, "linux"], [/\bmac ?os\b|\bos x\b|\bmac\b/, "macos"], [/android/, "android"], [/\bios\b|iphone|ipad/, "ios"]];
/** A source's platform string ("x64-based Systems", "32-bit Systems", "Linux") -> the 7.2 vocabulary word, or "". */
export function platformWord(s) { s = String(s || "").toLowerCase(); for (const [re, w] of PLATFORM_WORDS) if (re.test(s)) return w; return ""; }

/** Build the dictionary. inp: {nvd (store), entries, scanner (seeds), kev, csaf (docs), osv (docs), csafProducts and
 *  osvPackages (the range sources' stored products, csafProducts()/osvPackages() shape), config: {vendors,
 *  renames, schemes}, advisoryVendors}. With holdOut, step 2 (names taught by CVE records' own CPEs) is left out: the
 *  identity test (12.3a) resolves those names without them. */
export function buildDictionary(inp, { holdOut = false } = {}) {
  const cfg = inp.config || {}, VT = cfg.vendors || null;
  const products = new Map(), aliases = new Map(), purls = new Map(), cpes = new Map(), joins = new Map(), unresolved = [], learned = new Map(), unresolvedCves = new Set();
  const stats = { entries: 0, record_cpe_pairs: 0, multi_cpe: 0, bad_id: 0, rule_pairs: 0, joined_b: 0, joined_c: 0, joined_family: 0, joined_shape: {}, new_ids: 0, ambiguous: 0, packages: 0, kev_joined: 0, kev_rule: 0, csaf_names: 0, scanner: 0, nvd_products: 0 };
  const vkey = (v, p) => (v ? W.normVendor(v, VT, p) : "");
  const split = (p, v) => W.splitName(p, { vendor: v || "", vendors: VT });
  const display = new Map();   // id -> Map("name|vendor" -> [priority, count])
  // display name priority: 0 a vendor's own name from a record, KEV or CSAF; 1 the Scanner's label; 2 NVD's title; a name
  // given without a vendor drops to 3
  // (a vendor written as the CPE's own vendor code, "paloaltonetworks", is a code, not a display name: 2)
  const seeDisplay = (id, name, vendor, pri) => { if (!name) return; if (!txt(vendor, 80)) pri = 3; else if (String(vendor) === id.slice(0, id.indexOf(":"))) pri = Math.max(pri, 2); const m = display.get(id) || new Map(); display.set(id, m); const k = txt(name, 120) + "\u0000" + txt(vendor, 80), x = m.get(k) || [pri, 0]; x[0] = Math.min(x[0], pri); x[1]++; m.set(k, x); };
  const ensure = (id, o = {}) => {
    if (!ID_RE.test(id || "")) { stats.bad_id++; return null; }
    let p = products.get(id);
    if (!p) { p = { id, kind: o.kind || "application", cpe: new Set(), purl: new Set(), platforms: new Set(), basis: new Set(), family: null, successor: null }; products.set(id, p); }
    if (o.basis) p.basis.add(o.basis);
    if (o.cpe) { p.cpe.add(o.cpe); cpes.set(o.cpe, cpes.get(o.cpe) || id); }
    if (o.purl) { p.purl.add(o.purl); if (!purls.has(o.purl)) purls.set(o.purl, id); }
    if (o.kind && p.kind === "application" && o.kind !== "application") p.kind = o.kind;
    return p;
  };
  const addAlias = (key, id, vendor_key, strength, basis, extra = null) => {
    if (!key || !products.has(id)) return;
    const m = aliases.get(key) || new Map(); aliases.set(key, m);
    const was = m.get(id);
    if (!was || RANK[strength] < RANK[was.strength]) m.set(id, { id, vendor_key: was ? was.vendor_key : vendor_key, strength, basis, ...(extra || {}) });
  };
  const platformsTo = (id, list, name) => { const p = products.get(id); if (!p) return; for (const x of arr(list)) { const w = platformWord(x); if (w) p.platforms.add(w); } for (const w of arr(name && split(name).platforms)) p.platforms.add(String(w)); };
  const kindOf = (part, product) => (/_firmware$/.test(product) ? "firmware" : KIND[part] || "application");
  const cpeVendorDisplay = (vp, stem) => {   // "Palo Alto Networks PAN-OS" -> ["PAN-OS", "Palo Alto Networks"]
    const [v] = vp.split(":"), vk = W.normVendor(v, VT), w = stem.split(" ");
    for (let j = Math.min(5, w.length - 1); j >= 1; j--) if (W.normVendor(w.slice(0, j).join(" "), VT) === vk) return [w.slice(j).join(" "), w.slice(0, j).join(" ")];
    return [stem, ""];
  };
  const entries = arr(inp.entries);
  stats.entries = entries.length; stats.cves = new Set(entries.map((e) => e.cve)).size;

  // 1. NVD's product list, and NVD's own CPE vendor:product from the corpus ranges
  const nvd = (inp.nvd && inp.nvd.products) || {}, seeds = new Map();
  for (const [vp, x] of Object.entries(nvd)) seeds.set(vp, { part: x.p || "a", stems: arr(x.t), by: arr(x.d), active: x.a !== 0 });
  for (const e of entries) if (e.src === "nvd" || e.applicability) for (const c of e.cpes) { const p = parseCpe(c); if (p && !seeds.has(`${p.vendor}:${p.product}`)) seeds.set(`${p.vendor}:${p.product}`, { part: p.part, stems: [], by: [], active: true }); }
  for (const vp of [...seeds.keys()].sort()) {
    const s = seeds.get(vp), [v, p] = vp.split(":"), vk = W.normVendor(v, VT);
    if (!ensure(vp, { basis: "cpe", cpe: vp, kind: kindOf(s.part, p) })) continue;
    stats.nvd_products++;
    addAlias(W.aliasKey(split(p, v)), vp, vk, "A", "cpe");
    for (const stem of s.stems.slice().sort()) {
      addAlias(W.aliasKey(split(stem, v)), vp, vk, "A", "cpe");
      addAlias(W.aliasKey(split(stem)), vp, vk, "A", "cpe");
      const [n, vd] = cpeVendorDisplay(vp, stem); seeDisplay(vp, n, vd, 2);
    }
    if (!s.active && s.by.length === 1) { const to = s.by[0]; if (ensure(to, { basis: "cpe", cpe: to, kind: kindOf(s.part, to.split(":")[1]) })) products.get(vp).successor = to; }
  }

  // 2. CVE records giving both a name and a CPE
  const recordPairs = [];
  for (const e of entries) {
    if ((e.src !== "cna" && e.src !== "adp") || e.applicability || !e.cpes.length) continue;
    const parsed = e.cpes.map(parseCpe).filter(Boolean), vps = [...new Set(parsed.map((p) => `${p.vendor}:${p.product}`))];
    if (vps.length !== 1) { if (vps.length > 1) stats.multi_cpe++; if (!holdOut) for (const p of parsed) ensure(`${p.vendor}:${p.product}`, { basis: "cpe", cpe: `${p.vendor}:${p.product}`, kind: kindOf(p.part, p.product) }); continue; }
    const vp = vps[0], p = parsed[0];
    if (e.product) recordPairs.push({ e, vp });
    if (holdOut) continue;
    ensure(vp, { basis: "cpe", cpe: vp, kind: kindOf(p.part, p.product) });
    if (!e.product) continue;
    stats.record_cpe_pairs++;
    const vk = vkey(e.vendor, e.product) || W.normVendor(p.vendor, VT);
    addAlias(W.aliasKey(split(e.product, e.vendor)), vp, vk, "A", "cpe");
    seeDisplay(vp, stripVendor(e.product, e.vendor), e.vendor, 0);
    platformsTo(vp, e.platforms, e.product);
    const cvk = W.normVendor(p.vendor, VT);
    if (vk && vk !== cvk) { const m = learned.get(vk) || new Map(); learned.set(vk, m); m.set(cvk, (m.get(cvk) || 0) + 1); }
  }

  // 3. the Scanner's detection rules
  for (const s of arr(inp.scanner)) {
    const [v] = s.vp.split(":"), vk = s.vendor ? vkey(s.vendor, s.product) : W.normVendor(v, VT);
    if (!ensure(s.vp, { basis: "scanner", cpe: s.vp })) continue;
    stats.scanner++;
    if (s.product) addAlias(W.aliasKey(split(s.product, s.vendor)), s.vp, vk, "A", "scanner");
    if (s.label) addAlias(W.aliasKey(split(s.label, s.vendor)), s.vp, vk, "A", "scanner");
    seeDisplay(s.vp, s.product, s.vendor, 1);
  }

  // 4. packages: CVE records (packageName + collectionURL), OSV, CSAF purl helpers
  const pkg = (purl, name, vendor) => {
    const id = purlId(purl); if (!id) return;
    const type = id.split(":")[0];
    if (!ensure(id, { basis: "package", purl, kind: "package" })) return;
    stats.packages++;
    seeDisplay(id, name, vendor || type, 1);
    // a distribution's build of a package (rpm, deb, apk) is reached by its package line (purl) only: under its bare
    // name it would shadow the upstream product ("openssh" is OpenBSD's OpenSSH, not Red Hat's openssh package)
    if (DISTRO_TYPES.has(type)) return;
    const artifact = name.split(/[\/:]/).filter(Boolean).pop() || name, vk = vkey(vendor, name);
    addAlias(W.aliasKey(split(artifact)), id, vk, "A", "package");
    addAlias(W.aliasKey(split(name)), id, vk, "A", "package");
  };
  const rulePairs = [];
  for (const e of entries) {
    if (e.src === "nvd") continue;
    const purl = e.packageName && purlFromPackage(e.packageName, e.collectionURL);
    if (purl) pkg(purl, e.packageName, e.vendor);
    if (e.product) rulePairs.push({ cve: e.cve, src: e.src, vendor: e.vendor, product: e.product, platforms: e.platforms });
    else if (e.packageName && !purl && !e.cpes.length) rulePairs.push({ cve: e.cve, src: e.src, vendor: e.vendor, product: e.packageName, platforms: e.platforms });
  }
  // OSV records on file, and the packages the OSV range source stored (scripts/ranges.mjs: cache/cve/ranges/osv/)
  for (const p of [...arr(inp.osv).flatMap(osvPackages), ...arr(inp.osvPackages)]) if (p && p.purl) pkg(p.purl, p.name, "");

  // 5. CSAF product trees: by helper first, else to the rules
  // CSAF documents on file, and the products the CSAF range source stored (scripts/ranges.mjs: cache/cve/ranges/csaf.jsonl)
  for (const c of [...arr(inp.csaf).flatMap(csafProducts), ...arr(inp.csafProducts)]) {
    if (!c || !c.vendor || !c.product) continue;
    stats.csaf_names++;
    const vk = vkey(c.vendor, c.product), ak = W.aliasKey(split(c.product, c.vendor));
    if (c.cpe && ensure(c.cpe, { basis: "cpe", cpe: c.cpe })) { addAlias(ak, c.cpe, vk, "A", "cpe"); seeDisplay(c.cpe, stripVendor(c.product, c.vendor), c.vendor, 0); }
    else if (c.purl && purlId(c.purl)) { pkg(c.purl, c.product, c.vendor); }
    else for (const cve of arr(c.cves).length ? c.cves : [""]) rulePairs.push({ cve, src: "csaf", vendor: c.vendor, product: c.product, platforms: [] });
  }

  // 6. CISA KEV: joined to the CPE of the entry's CVE (B), else to the rules
  for (const k of arr(inp.kev)) {
    const vendor = nameOf(k.vendor || k.vendorProject, 80), product = nameOf(k.product), cve = k.cve || k.cveID || "";
    if (!product) continue;
    const vps = new Map();
    for (const r of arr(k.affected)) if (r && r.vendor && r.product) { const vp = `${String(r.vendor).toLowerCase().replace(/ /g, "_")}:${String(r.product).toLowerCase().replace(/ /g, "_")}`; if (!vps.has(vp)) vps.set(vp, r.part || "a"); }
    const soft = [...vps].filter(([, part]) => part !== "h").map(([vp]) => vp), pick = soft.length ? soft : [...vps.keys()];
    const vk = vkey(vendor, product), ak = W.aliasKey(split(product, vendor));
    // with several products on the CVE, the one whose own key is the KEV product's key
    const one = pick.length === 1 ? pick[0] : pick.filter((vp) => W.aliasKey(split(vp.split(":")[1], vp.split(":")[0])) === ak)[0];
    if (one && ensure(one, { basis: "cpe", cpe: one, kind: kindOf(vps.get(one), one.split(":")[1]) })) { addAlias(ak, one, vk, "B", "cpe"); seeDisplay(one, stripVendor(product, vendor), vendor, 0); stats.kev_joined++; }
    else { rulePairs.push({ cve, src: "kev", vendor, product, platforms: [] }); stats.kev_rule++; }
  }

  // 7. rule-made aliases for every other name, one decision per (vendor key, alias key), against steps 1-6 only
  const known = new Map([...aliases].map(([k, m]) => [k, [...m.values()]]));
  const vendorOfId = (id) => W.normVendor(id.split(":")[0], VT);
  const learnedTo = (vk) => { const m = learned.get(vk); if (!m) return ""; const tot = [...m.values()].reduce((a, b) => a + b, 0), [best, n] = [...m].sort((a, b) => b[1] - a[1] || sortStr(a[0], b[0]))[0]; return tot >= 2 && n / tot >= 0.8 ? best : ""; };
  const sameVendor = (t, vk) => vk && (t.vendor_key === vk || vendorOfId(t.id) === vk || (learnedTo(vk) && (t.vendor_key === learnedTo(vk) || vendorOfId(t.id) === learnedTo(vk))));
  const groups = new Map();
  for (const r of rulePairs) {
    const sp = split(r.product, r.vendor), ak = W.aliasKey(sp); if (!ak) continue;
    const vk = vkey(r.vendor, r.product), gk = `${vk}|${ak}`;
    const g = groups.get(gk) || { vk, ak, key: sp.key, release: sp.release, cves: new Set(), names: new Map(), srcs: new Set(), platforms: [] };
    groups.set(gk, g);
    if (r.cve) g.cves.add(r.cve); g.srcs.add(r.src);
    const nk = r.vendor + "\u0000" + r.product; g.names.set(nk, (g.names.get(nk) || 0) + 1);
    g.platforms.push(...arr(r.platforms));
    stats.rule_pairs++;
  }
  // ids known before this step whose own vendor and product keys are these keys (also ids made only as a rename target)
  const byKeys = new Map();
  for (const id of products.keys()) { const i = id.indexOf(":"), k = `${vendorOfId(id)}|${W.aliasKey(split(id.slice(i + 1), id.slice(0, i)))}`; if (!byKeys.has(k)) byKeys.set(k, []); byKeys.get(k).push(id); }
  // a renamed id and its successor under one key are one product: the current id
  const current = (ids) => { const live = ids.filter((id) => !(products.get(id).successor && ids.includes(products.get(id).successor))); return live.length ? live : ids; };
  const NR = nameRulesConfig(cfg.names);
  // the one product a key names under a vendor by steps a-a3 (equal keys, a trailing number, a trailing "software"), or null
  const keyJoin = (ak, vk) => {
    if (!ak || !vk) return null;
    const ids = byVendor(ak, vk);
    if (ids.length === 1) return ids[0];
    if (ids.length > 1) return preferOwn(ids, vk, ak);
    for (const re of [/^(.+?)(?:_\d+)+$/, /^(.+?)_software$/]) { const t = re.exec(ak); if (t) { const x = byVendor(t[1], vk); if (x.length === 1) return x[0]; } }
    return null;
  };
  const byVendor = (key, vk) => current([...new Set([...(known.get(key) || []).filter((t) => sameVendor(t, vk)).map((t) => t.id), ...(vk ? byKeys.get(`${vk}|${key}`) || [] : [])])].sort());
  for (const gk of [...groups.keys()].sort()) {
    // the name shown and listed: a vendor's own spelling before a CPE-style code ("Palo Alto Networks|PAN-OS" before
    // CISA's "paloaltonetworks|pan-os"), then the most used
    const code = (n) => { const v = n.split("\u0000")[0]; return v && v === v.toLowerCase() && !/\s/.test(v) ? 1 : 0; };
    const g = groups.get(gk), [[topName]] = [...g.names].sort((a, b) => code(a[0]) - code(b[0]) || b[1] - a[1] || sortStr(a[0], b[0])), [rv, rp] = topName.split("\u0000");
    const finish = (id, strength, via) => {
      joins.set(gk, { id, strength, via });
      for (const x of g.platforms) { const w = platformWord(x); if (w) products.get(id).platforms.add(w); }
      for (const w of arr(split(rp, rv).platforms)) products.get(id).platforms.add(String(w));
      seeDisplay(id, stripVendor(rp, rv), rv, 0);
    };
    // a: the same vendor key and product key as an id already known
    let ids = byVendor(g.ak, g.vk);
    if (ids.length === 1) { stats.joined_b++; finish(ids[0], "B", "keys"); continue; }
    if (ids.length > 1) { const own = preferOwn(ids, g.vk, g.ak); if (own) { stats.joined_b++; finish(own, "B", "keys"); continue; } }
    // a2: a trailing bare number is the release or version, not the name, when the name without it is a known product of
    // the same vendor ("SQL Server 2019" -> microsoft:sql_server); tried only after the full key, so "Windows 10" stays
    // microsoft:windows_10 and "Windows Server 2019" stays microsoft:windows_server_2019
    // a3: likewise a trailing "software" ("Cisco IOS XE Software" -> cisco:ios_xe)
    let fell = false;
    for (const [re, via] of [[/^(.+?)(?:_\d+)+$/, "trailing-number"], [/^(.+?)_software$/, "trailing-software"]]) {
      const trail = re.exec(g.ak);
      if (trail && g.vk) { const t = byVendor(trail[1], g.vk); if (t.length === 1) { addAlias(g.ak, t[0], g.vk, "B", "rule"); stats.joined_b++; finish(t[0], "B", via); fell = true; break; } }
    }
    if (fell) continue;
    // b0: the name-shape rules (scripts/lib/name-rules.mjs): a name whose every reading is a product this vendor already has
    if (g.vk) {
      const rj = ruleJoin(rp, g.vk, (name) => keyJoin(W.aliasKey(split(name, rv)), g.vk), NR, (v) => W.normVendor(v, VT));
      if (rj) {
        stats.joined_shape[rj.rule] = (stats.joined_shape[rj.rule] || 0) + 1;
        if (rj.ids) { for (const id of rj.ids) addAlias(g.ak, id, g.vk, "B", "rule", { rule: "list" }); joins.set(gk, { id: null, ids: rj.ids, strength: "B", via: "list" }); continue; }
        const extra = { rule: rj.rule }; if (rj.model) extra.model = rj.model; if (rj.platform) extra.platform = rj.platform;
        addAlias(g.ak, rj.id, g.vk, "B", "rule", extra); stats.joined_b++; finish(rj.id, "B", rj.rule); continue;
      }
    }
    // b: a release of a known family ("Windows 10 Version 21H2" -> microsoft:windows_10_21h2, family microsoft:windows_10)
    if (g.release && g.vk) {
      const base = byVendor(g.key, g.vk);
      if (base.length === 1) {
        const rid = `${base[0]}_${g.release}`, b = products.get(base[0]);
        if (ensure(rid, { basis: products.has(rid) ? undefined : "rule", kind: b.kind })) {
          if (!products.get(rid).family) products.get(rid).family = base[0];
          addAlias(g.ak, rid, g.vk, "B", "rule"); stats.joined_family++; finish(rid, "B", "family"); continue;
        }
      }
    }
    // c: the product key alone, unique across every vendor and long enough
    const any = current([...new Set((known.get(g.ak) || []).map((t) => t.id))].sort());
    if (any.length === 1 && g.ak.length >= C_MIN) { stats.joined_c++; finish(any[0], "C", "unique-key"); continue; }
    if (ids.length > 1) { stats.ambiguous++; joins.set(gk, { id: null, strength: null, via: "ambiguous", ids }); unresolved.push(unres(g, rv, rp, null, "ambiguous")); continue; }
    // d: a new rule-made id, listed for the owner (3.6)
    const id = `${g.vk || "unknown_vendor"}:${g.ak}`;
    if (!ensure(id, { basis: "rule" })) continue;
    addAlias(g.ak, id, g.vk, g.vk ? "B" : "C", "rule");
    stats.new_ids++; finish(id, g.vk ? "B" : "C", "new");
    for (const c of g.cves) unresolvedCves.add(c);
    unresolved.push(unres(g, rv, rp, id, any.length > 1 ? "product key used by other vendors" : any.length === 1 ? "product key too short to join alone" : "no product with these keys"));
  }

  stats.unresolved_cves_distinct = unresolvedCves.size;

  // 3.5 renames from the hand table; release families NVD itself splits (windows_10_22h2 in the family windows_10)
  for (const r of arr(cfg.renames && cfg.renames.renames)) {
    if (!r || !ID_RE.test(r.from || "") || !ID_RE.test(r.to || "")) continue;
    ensure(r.from, { basis: products.has(r.from) ? undefined : "rule" }); ensure(r.to, { basis: products.has(r.to) ? undefined : "rule" });
    products.get(r.from).successor = r.to;
  }
  for (const p of products.values()) {
    const m = /^([^:]+):(.+)_(\d{2}h[12])$/.exec(p.id);
    if (m && !p.family && products.has(`${m[1]}:${m[2]}`)) p.family = `${m[1]}:${m[2]}`;
  }

  // finish the records (3.1), in the schema's field order
  const schemes = (cfg.schemes && (cfg.schemes.schemes || cfg.schemes)) || {};
  const out = new Map();
  for (const id of [...products.keys()].sort()) {
    const p = products.get(id), [v, rest] = [id.slice(0, id.indexOf(":")), id.slice(id.indexOf(":") + 1)];
    const cands = [...(display.get(id) || new Map())].sort((a, b) => a[1][0] - b[1][0] || b[1][1] - a[1][1] || sortStr(a[0], b[0]));
    const [dn, dv] = cands.length ? cands[0][0].split("\u0000") : [pretty(rest), pretty(v)];
    out.set(id, { id, name: txt(dn || pretty(rest), 120), vendor: txt(dv || pretty(v), 80), kind: p.kind, cpe: [...p.cpe].sort(), purl: [...p.purl].sort(), scheme: schemeOf(id, p, schemes),
      platforms: [...p.platforms].sort(), editions: [], family: p.family, successor: p.successor, basis: [...p.basis].sort((a, b) => (STEP_ORDER[a] ?? 9) - (STEP_ORDER[b] ?? 9) || sortStr(a, b)) });
  }
  const al = new Map();
  for (const k of [...aliases.keys()].sort()) al.set(k, [...aliases.get(k).values()].sort((a, b) => RANK[a.strength] - RANK[b.strength] || sortStr(a.id, b.id)));
  unresolved.sort((a, b) => b.cves - a.cves || sortStr(a.vendor_key + "|" + a.key, b.vendor_key + "|" + b.key));
  const learnedOut = {}; for (const vk of [...learned.keys()].sort()) { const t = learnedTo(vk); if (t) learnedOut[vk] = t; }
  return { products: out, aliases: al, purl: new Map([...purls].sort((a, b) => sortStr(a[0], b[0]))), cpe: new Map([...cpes].sort((a, b) => sortStr(a[0], b[0]))), joins, unresolved, recordPairs,
    vendors: { aliases: (VT && VT.aliases) || {}, by_product: (VT && VT.by_product) || [], learned: learnedOut, advisory: advisoryVendors(inp.advisoryVendors, VT) }, stats, config: { vendors: VT } };
}
/** Several ids of one vendor under one key: the id whose vendor is written exactly as the vendor key, when only one is
 *  ("paloaltonetworks:pan-os" over a record's "palo_alto_networks:pan-os"), else the id equal to vendor_key:key. */
function preferOwn(ids, vk, key) {
  const exact = ids.filter((id) => id.slice(0, id.indexOf(":")) === vk);
  if (exact.length === 1) return exact[0];
  return ids.find((id) => id === `${vk}:${key}`) || null;
}
function unres(g, vendor, product, id, reason) {
  return { vendor, product, vendor_key: g.vk, key: g.ak, id, cves: g.cves.size, sources: [...g.srcs].sort(), reason };
}
function stripVendor(product, vendor) {
  const p = txt(product, 160), v = txt(vendor, 80);
  if (v && p.toLowerCase().startsWith(v.toLowerCase() + " ") && p.length > v.length + 1) return p.slice(v.length + 1);
  const first = W.normVendor(vendor || "", null), w = p.split(" ");
  if (first && w.length > 1 && w[0].toLowerCase().replace(/[^a-z0-9]/g, "") === first) return w.slice(1).join(" ");
  return p;
}
const pretty = (s) => String(s || "").replace(/_/g, " ");
function schemeOf(id, p, table) {
  if (typeof table[id] === "string") return table[id];
  if (p.purl.size) { const t = id.split(":")[0]; if (PURL_SCHEME[t]) return PURL_SCHEME[t]; }
  if (id === "openbsd:openssh") return "openssh";
  if (/^microsoft:windows(_|$)/.test(id)) return "windows_build";
  if (id === "cisco:ios" || id === "cisco:ios_xe") return "cisco_ios";
  return "generic";
}
/** Vendor names in PSIRT and ICS advisories (data/psirt, data/ics): each with its vendor key, for the owner and the browser. */
function advisoryVendors(list, VT) {
  const out = {};
  for (const v of arr(list)) { const n = nameOf(v, 80); if (n) out[n] = W.normVendor(n, VT); }
  return Object.fromEntries(Object.entries(out).sort((a, b) => sortStr(a[0], b[0])));
}

/** Resolve one name the way the alias index is meant to be used (6.3 steps 4 and 5): with a vendor, the alias whose vendor
 *  key matches (its own strength); without one, or when no vendor matches, a key that points at a single id (C); several
 *  ids -> {ambiguous}; a list name's aliases (rule "list") -> {ambiguous, list: true} (idsForName gives them all); nothing -> null. The release-keyed alias ("windows_10_22h2") is tried before the bare key. */
export function resolveName(dict, vendor, name) {
  const VT = dict.config && dict.config.vendors, sp = W.splitName(name, { vendor: vendor || "", vendors: VT }), vk = vendor ? W.normVendor(vendor, VT, name) : "";
  const learned = (dict.vendors && dict.vendors.learned) || {};
  for (const key of [...new Set([W.aliasKey(sp), sp.key])].filter(Boolean)) {
    const list = dict.aliases.get(key); if (!list || !list.length) continue;
    if (vk) {
      const m = list.filter((t) => t.vendor_key === vk || W.normVendor(t.id.split(":")[0], VT) === vk || (learned[vk] && (t.vendor_key === learned[vk] || W.normVendor(t.id.split(":")[0], VT) === learned[vk])));
      if (m.length === 1) return { id: m[0].id, strength: m[0].strength, basis: m[0].basis, key };
      // a list name ("SC9863A/SC9832E", "Acrobat and Reader") names every one of its products: never one of them alone
      if (m.length > 1 && m.every((t) => t.rule === "list")) return { ambiguous: m.map((t) => t.id), list: true, key };
      const own = m.length > 1 && preferOwn(m.map((t) => t.id), vk, key);
      if (own) { const t = m.find((x) => x.id === own); return { id: own, strength: t.strength, basis: t.basis, key }; }
      if (m.length > 1) return { ambiguous: m.map((t) => t.id), key };
    }
    let ids = [...new Set(list.map((t) => t.id))];
    if (dict.products && dict.products.size) { const live = ids.filter((id) => { const p = dict.products.get(id); return !(p && p.successor && ids.includes(p.successor)); }); if (live.length) ids = live; }
    if (ids.length === 1) return { id: ids[0], strength: "C", basis: (list.find((t) => t.id === ids[0]) || list[0]).basis, key };
    return { ambiguous: ids, key };
  }
  return null;
}

/** 12.3a: every distinct (vendor, name, CPE) pair from CVE records that give both; the CPE hidden (the dictionary built
 *  without step 2), the name resolved with the rules, the result compared. Per strength and per vendor (the CPE's vendor
 *  key). A vendor's B aliases may be decisive only with at least 99% on at least 300 held-out B pairs (trusted_b_vendors). */
export function identityTest(inp, { minPairs = 300, minPrecision = 0.99, extend = null } = {}) {
  const d = buildDictionary(inp, { holdOut: true }), VT = (inp.config || {}).vendors || null;
  // the alias desk's approved joins (strength "AI") are applied to the held-out dictionary too, so they face the same test
  if (typeof extend === "function") extend(d);
  const pairs = new Map();
  for (const e of arr(inp.entries)) {
    if ((e.src !== "cna" && e.src !== "adp") || !e.product || !e.cpes.length) continue;
    const vps = [...new Set(e.cpes.map(cpeId).filter(Boolean))]; if (vps.length !== 1) continue;
    const k = `${W.normVendor(e.vendor, VT, e.product)}|${W.aliasKey(W.splitName(e.product, { vendor: e.vendor, vendors: VT }))}|${vps[0]}`;
    if (!pairs.has(k)) pairs.set(k, { vendor: e.vendor, product: e.product, vp: vps[0] });
  }
  const r = { pairs: pairs.size, resolved: 0, correct: 0, none: 0, ambiguous: 0, related: 0, by_strength: { A: { n: 0, correct: 0 }, B: { n: 0, correct: 0 }, AI: { n: 0, correct: 0 }, C: { n: 0, correct: 0 } }, by_vendor: {}, trusted_b_vendors: [], ai_trusted: false, min_pairs: minPairs, min_precision: minPrecision };
  for (const p of [...pairs.values()].sort((a, b) => sortStr(a.vp + a.product, b.vp + b.product))) {
    const vk = W.normVendor(p.vp.split(":")[0], VT), v = r.by_vendor[vk] || (r.by_vendor[vk] = { pairs: 0, resolved: 0, correct: 0, b_n: 0, b_correct: 0 });
    v.pairs++;
    const x = resolveName(d, p.vendor, p.product);
    if (!x) { r.none++; continue; }
    if (x.ambiguous) { r.ambiguous++; continue; }
    r.resolved++; v.resolved++;
    const ok = x.id === p.vp, s = r.by_strength[x.strength];
    s.n++; if (ok) { s.correct++; r.correct++; v.correct++; }
    if (x.strength === "B") { v.b_n++; if (ok) v.b_correct++; }
    if (!ok) { const q = d.products.get(x.id), t = d.products.get(p.vp); if ((q && (q.family === p.vp || q.successor === p.vp)) || (t && (t.family === x.id || t.successor === x.id))) r.related++; }
  }
  for (const s of Object.values(r.by_strength)) s.precision = s.n ? Math.round((s.correct / s.n) * 1e4) / 1e4 : null;
  r.trusted_b_vendors = Object.keys(r.by_vendor).filter((k) => r.by_vendor[k].b_n >= minPairs && r.by_vendor[k].b_correct / r.by_vendor[k].b_n >= minPrecision).sort();
  // AI aliases are their own stratum: decisive only once they are right at least 99% of the time on at least 300 held-out pairs
  r.ai_trusted = r.by_strength.AI.n >= minPairs && r.by_strength.AI.correct / r.by_strength.AI.n >= minPrecision;
  return r;
}

/* ---------- files ---------- */

export const productHash = (id) => createHash("sha1").update(String(id)).digest("hex");
/** p/<shard>: the first two hex digits of the SHA-1 of the product id (match schema section 2). */
export const productShard = (id) => productHash(id).slice(0, 2);
/** alias/<k>: the first character of the normalised key, "0" for digits, "_" for anything else. */
export function aliasShard(key, len = 1) {
  const k = String(key || ""), c = k[0] || "";
  const first = /[a-z]/.test(c) ? c : /[0-9]/.test(c) ? "0" : "_";
  return len <= 1 ? first : first + k.slice(1, len).replace(/[^a-z0-9_]/g, "_");
}
/** Group items into shards named by keyOf(item, len); a shard whose JSON is over `limit` bytes is split one character
 *  further, until it fits (or the names stop growing). */
export function shardBy(items, keyOf, len, limit) {
  const out = new Map(), groups = new Map();
  for (const it of items) { const k = keyOf(it, len); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(it); }
  for (const [k, list] of groups) {
    if (JSON.stringify(list).length > limit && list.length > 1 && len < 40 && new Set(list.map((it) => keyOf(it, len + 1))).size > 1) for (const [k2, l2] of shardBy(list, keyOf, len + 1, limit)) out.set(k2, l2);
    else out.set(k, list);
  }
  return new Map([...out].sort((a, b) => sortStr(a[0], b[0])));
}
/** Plain, sorted, JSON-ready form of the dictionary (what the files hold). */
export function serialise(d) {
  return { products: [...d.products.values()], aliases: [...d.aliases].map(([k, to]) => ({ k, to })), purl: Object.fromEntries(d.purl), cpe: Object.fromEntries(d.cpe), unresolved: d.unresolved, vendors: d.vendors, stats: d.stats };
}
/** Write the dictionary to `dir` (data/products/): products/<hex>.json, aliases/<k>.json, unresolved/<k>.json,
 *  unresolved.json, vendors.json and meta.json. Every file is built first, then the directory is swapped in whole, so a
 *  failure leaves the last good files in place. Returns meta. Throws when a file would pass LIMITS.file. */
export function writeDictionary(dir, d, { builtAt, identity = null, sources = {} } = {}) {
  const s = serialise(d), at = builtAt || iso(Date.now()), files = new Map();
  const put = (path, obj) => { const body = JSON.stringify(obj); if (body.length > LIMITS.file) throw new Error(`${path} would be ${body.length} bytes, over the ${LIMITS.file} byte limit`); files.set(path, body + "\n"); };
  // shard files carry no build time, so a shard whose products did not change is byte for byte the same file (the data
  // branch keeps history: an unchanged file costs nothing)
  const pShards = shardBy(s.products, (p, len) => productHash(p.id).slice(0, Math.max(2, len)), 2, LIMITS.product_shard);
  for (const [k, list] of pShards) put(`products/${k}.json`, { v: V, products: list });
  const aShards = shardBy(s.aliases, (a, len) => aliasShard(a.k, len), 1, LIMITS.alias_shard);
  for (const [k, list] of aShards) put(`aliases/${k}.json`, { v: V, aliases: list });
  put("vendors.json", { v: V, ...s.vendors });
  // every unresolved name, sharded like the aliases by its vendor key; unresolved.json holds the totals, the vendors with
  // the most and the top names, for the owner to read first (3.6)
  const ucves = s.unresolved.reduce((a, u) => a + u.cves, 0), uShards = shardBy(s.unresolved, (u, len) => aliasShard(u.vendor_key || u.key, len), 1, LIMITS.alias_shard);
  for (const [k, list] of uShards) put(`unresolved/${k}.json`, { v: V, unresolved: list });
  const byV = new Map(); for (const u of s.unresolved) { const x = byV.get(u.vendor_key) || { vendor_key: u.vendor_key, vendor: u.vendor, names: 0, cves: 0 }; x.names++; x.cves += u.cves; byV.set(u.vendor_key, x); }
  put("unresolved.json", { v: V, built_at: at, names: s.unresolved.length, cves: ucves, cves_distinct: s.stats.unresolved_cves_distinct ?? null,
    note: "Vendor/product names the rules could not join to a known product (match schema 3.6). Each still has a rule-made id, so its CVEs match by name and show as check by hand. Add a vendor alias (config/match/vendors.json) or a rename (config/match/renames.json) to join one. Every name is in unresolved/<k>.json; this file lists the totals, the vendors with the most unresolved names and the top names by CVE count.",
    shards: [...uShards.keys()], by_vendor: [...byV.values()].sort((a, b) => b.cves - a.cves || sortStr(a.vendor_key, b.vendor_key)).slice(0, 300), top: s.unresolved.slice(0, 2000) });
  const count = (f) => { const m = {}; for (const x of f) m[x] = (m[x] || 0) + 1; return Object.fromEntries(Object.entries(m).sort((a, b) => sortStr(a[0], b[0]))); };
  const meta = { v: V, built_at: at,
    counts: { products: s.products.length, alias_keys: s.aliases.length, aliases: s.aliases.reduce((a, x) => a + x.to.length, 0), purls: Object.keys(s.purl).length, cpes: Object.keys(s.cpe).length, unresolved: s.unresolved.length, unresolved_cves: ucves, unresolved_cves_distinct: s.stats.unresolved_cves_distinct ?? null, cves: s.stats.cves ?? null,
      by_basis: count(s.products.flatMap((p) => p.basis)), by_kind: count(s.products.map((p) => p.kind)), by_scheme: count(s.products.map((p) => p.scheme)), alias_strength: count(s.aliases.flatMap((a) => a.to.map((t) => t.strength))),
      ambiguous_keys: s.aliases.filter((a) => new Set(a.to.map((t) => t.id)).size > 1).length, families: s.products.filter((p) => p.family).length, successors: s.products.filter((p) => p.successor).length },
    stats: s.stats, identity, sources, limits: LIMITS, product_shards: [...pShards.keys()], alias_shards: [...aShards.keys()], unresolved_shards: [...uShards.keys()],
    note: "The package-URL and CPE lookups the browser needs (match schema section 2: purl.json, cpe/<k>.json) are made from these records by the published-lookup step; here every product record carries its own cpe and purl lists." };
  put("meta.json", meta);
  const tmp = `${dir}.tmp-${process.pid}`, old = `${dir}.old-${process.pid}`;
  rmSync(tmp, { recursive: true, force: true });
  for (const [p, body] of files) { mkdirSync(join(tmp, p.split("/").slice(0, -1).join("/")), { recursive: true }); writeFileSync(join(tmp, p), body); }
  if (existsSync(dir)) renameSync(dir, old);
  renameSync(tmp, dir);
  rmSync(old, { recursive: true, force: true });
  return plain(meta);
}
