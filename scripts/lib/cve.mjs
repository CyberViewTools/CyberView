// Pure helpers for the CVE corpus: one compact row per CVE from the official CVE List (CVE JSON 5, including CISA's
// "vulnrichment" ADP container: CVSS, CWE, SSVC exploitation, KEV), plus FIRST EPSS scores. No network here.
import { parseAffected } from "./affected.mjs";

export const ID = /^CVE-\d{4}-\d{4,}$/;
const txt = (s, n) => String(s == null ? "" : s).replace(/\s+/g, " ").trim().slice(0, n);
const day = (s) => (/^\d{4}-\d{2}-\d{2}/.test(String(s || "")) ? String(s).slice(0, 10) : "");
const SEV = { CRITICAL: "C", HIGH: "H", MEDIUM: "M", LOW: "L", NONE: "N" };

/** Best CVSS from a metrics array: v4.0, then v3.1, v3.0, v2. -> {score, sev, ver} or null */
export function bestCvss(metrics) {
  for (const k of ["cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"])
    for (const m of metrics || []) {
      const c = m && m[k];
      if (c && typeof c.baseScore === "number") return { score: c.baseScore, sev: SEV[String(c.baseSeverity || "").toUpperCase()] || sevOf(c.baseScore), ver: k.replace("cvssV", "").replace("_", "."), vec: /^[A-Za-z0-9.:\/]{8,200}$/.test(c.vectorString || "") ? c.vectorString : "" };
    }
  return null;
}
const sevOf = (s) => (s >= 9 ? "C" : s >= 7 ? "H" : s >= 4 ? "M" : s > 0 ? "L" : "N");

/** CVE JSON 5 record -> compact row, or null if it is not a CVE record. */
export function compact(r) {
  const md = (r && r.cveMetadata) || {}, id = md.cveId;
  if (!ID.test(id || "")) return null;
  const cna = (r.containers && r.containers.cna) || {}, adp = (r.containers && r.containers.adp) || [];
  const rejected = md.state === "REJECTED";
  const desc = ((cna.descriptions || []).find((d) => /^en/i.test(d.lang || "")) || (cna.descriptions || [])[0] || (cna.rejectedReasons || [])[0] || {}).value || "";
  let cvss = bestCvss(cna.metrics);
  let exploitation = "", kev = "", cwe = "", automatable = "", impact = "";
  for (const a of adp) {
    if (!cvss) cvss = bestCvss(a.metrics);
    for (const m of a.metrics || []) {
      const o = m && m.other;
      if (o && o.type === "ssvc") for (const opt of (o.content && o.content.options) || []) {
        if (opt && opt.Exploitation) exploitation = String(opt.Exploitation).toLowerCase();
        if (opt && opt.Automatable) automatable = String(opt.Automatable).toLowerCase();
        if (opt && opt["Technical Impact"]) impact = String(opt["Technical Impact"]).toLowerCase();
      }
      if (o && o.type === "kev") kev = day(o.content && o.content.dateAdded) || "yes";
    }
  }
  for (const p of [cna, ...adp]) for (const pt of p.problemTypes || []) for (const d of pt.descriptions || []) if (!cwe && /^CWE-\d+$/.test(d.cweId || "")) cwe = d.cweId;
  const aff = (cna.affected || []).find((a) => a && (a.vendor || a.product)) || {};
  // the full affected data of the assigner and of every ADP container (match schema 4.1), kept in the corpus only: it is not a
  // lookup-file field (FIELDS), so the site's rows are unchanged until the match build publishes it; none for rejected CVEs
  const rng = rejected ? [] : affectedFromRecord(r);
  const row = {
    id, state: rejected ? "R" : "P",
    pub: day(md.datePublished), upd: day(md.dateUpdated) || day(md.datePublished),
    cvss: cvss ? cvss.score : null, sev: cvss ? cvss.sev : "", ver: cvss ? cvss.ver : "",
    cwe, vendor: txt(aff.vendor && aff.vendor !== "n/a" ? aff.vendor : "", 60), product: txt(aff.product && aff.product !== "n/a" ? aff.product : "", 80),
    title: txt(cna.title || "", 160), desc: txt(desc, 600), cna: txt(md.assignerShortName, 40),
    expl: ["none", "poc", "active"].includes(exploitation) ? exploitation : "", kev,
    auto: ["yes", "no"].includes(automatable) ? automatable : "", ti: ["total", "partial"].includes(impact) ? impact : "", vec: cvss ? cvss.vec : "",
  };
  if (rng.length) row.rng = rng;
  return row;
}

/** EPSS CSV (#comment line, header cve,epss,percentile) -> Map(id -> [epss, percentile]) */
export function parseEpss(csv) {
  const m = new Map();
  for (const line of String(csv).split("\n")) {
    const [id, e, p] = line.trim().split(",");
    if (ID.test(id || "") && e !== undefined) m.set(id, [Math.round(Number(e) * 1e5) / 1e5, Math.round(Number(p) * 1e4) / 1e4]);
  }
  return m;
}

/** Bucket a CVE id for the site's lookup files: CVE-2024-3400 -> "2024/3" (thousands). */
export function bucket(id) { const [, y, n] = String(id).split("-"); return `${y}/${Math.floor(Number(n) / 1000)}`; }

/** deltaLog.json -> [{id, url, at}] changed after `since` (ISO), newest kept per id. */
export function deltaSince(log, since) {
  const out = new Map();
  for (const run of Array.isArray(log) ? log : []) {
    if (!run || String(run.fetchTime || "") <= String(since || "")) continue;
    for (const k of ["new", "updated"]) for (const c of run[k] || [])
      if (c && ID.test(c.cveId || "") && /^https:\/\/raw\.githubusercontent\.com\/CVEProject\/cvelistV5\//.test(c.githubLink || "")) {
        const at = String(c.dateUpdated || run.fetchTime), prev = out.get(c.cveId);
        if (!prev || prev.at < at) out.set(c.cveId, { id: c.cveId, url: c.githubLink, at, isNew: k === "new" || (prev && prev.isNew) });
      }
  }
  return [...out.values()];
}

/** Is this row worth a research lead? Exploited (SSVC active or KEV) or critical, published recently. */
export function notable(row, sinceDay) {
  return !!row && row.state === "P" && row.pub >= sinceDay && (row.expl === "active" || !!row.kev || (row.cvss != null && row.cvss >= 9));
}

/** Row -> lead in the collectors' shape (data/leads/<date>.jsonl). */
export function toLead(row, seenAt) {
  const what = row.title || row.desc;
  return {
    seen_at: seenAt, source: "CVE List (CVE.org)", tier: "gov", via: "cvelist",
    title: txt(`${row.id}${row.cvss != null ? ` (CVSS ${row.cvss})` : ""}${row.vendor ? ` ${row.vendor} ${row.product}`.replace(/\s+$/, "") : ""}: ${what}`, 200),
    url: `https://www.cve.org/CVERecord?id=${row.id}`, published: row.pub ? row.pub + "T00:00:00Z" : seenAt,
    summary: txt(row.desc, 300), kind: row.expl === "active" || row.kev ? "exploited" : "cve",
  };
}

// Affected-version ranges from NVD's CPE match data (its "configurations"), in the SAME shape the browser matcher expects
// (CVWorkbench.match / the site's cleanRange: {vendor, product, from, from_incl, to, to_incl, exact}); the KEV/workbench path
// in site/data/workbench.json already carries this shape, so one matcher serves every CVE. `part` and `update` are dropped
// (the matcher does not use them), booleans are stored only when true, and the list is capped per CVE to keep the lookup files
// (served to browsers) small. parseAffected is pure, so this stays network-free.
export const RANGE_CAP = 16;
export function affectedFromNvd(nvdCve) {
  const all = [], seen = new Set();
  for (const r of parseAffected(nvdCve)) {            // [{vendor, product, part, from, from_incl, to, to_incl, exact}]
    if (!r.product) continue;
    const o = { vendor: r.vendor || "", product: r.product };
    if (r.from) { o.from = r.from; if (r.from_incl) o.from_incl = true; }
    if (r.to) { o.to = r.to; if (r.to_incl) o.to_incl = true; }
    if (r.exact) o.exact = r.exact;
    const k = JSON.stringify(o);
    // when a CVE lists more products than the cap holds (CVE-2024-6387 lists dozens of appliances before OpenSSH itself),
    // keep what a version can be matched against first: ranges with version bounds, and software before firmware and
    // systems (desktop engine-patches/0004)
    all.push({ o, dup: seen.has(k), w: (o.from || o.to || o.exact ? 2 : 0) + (r.part === "a" ? 1 : 0), i: all.length }); seen.add(k);
  }
  if (all.length <= RANGE_CAP) return all.map((x) => x.o);            // within the cap: exactly as NVD lists them
  return all.filter((x) => !x.dup).sort((x, y) => y.w - x.w || x.i - y.i).slice(0, RANGE_CAP).map((x) => x.o);
}

// ---------- the full affected data (website software matching design section 2; match schema sections 4.1, 4.2, 7.6) ----------
// Every affected entry of every source is kept side by side, never merged: `cna` (the assigner) and `adp` (CISA's
// vulnrichment and any other ADP container, provider kept in `org`) from the CVE record, in the corpus row's `rng`; `nvd` (its
// CPE configurations, with AND-configurations as `requires`) in `nrng`. Neither is a lookup-file field: the match build
// (Round 4) reads them from the corpus. Stored compactly (an entry's product fields once, defaults left out);
// `rangeRecords(row)` expands them to the schema's range records. Bounds are copied as the source states them; whether a
// bound can be ordered is the scheme's decision at match time (unorderable -> check), never this code's.
export const SRC_CAP = 60;            // ranges per source per CVE (as parseAffected's 60); over it, desktop 0004's priority
export const EXACT_CAP = 400;         // listed versions per range (Cisco lists hundreds); a cut list is marked, never "full"
const ENTRY_CAP = 2 * SRC_CAP;        // entries per source, including name-only ones
const ctl = /[\u0000-\u001f\u007f]/g;
const vs = (s) => (s == null ? "" : String(s).replace(ctl, " ").replace(/\s+/g, " ").trim().slice(0, 64));
const nm = (s, n = 120) => { const t = txt(String(s == null ? "" : s).replace(ctl, " "), n); return /^(n\/?a|unknown|-|\*)$/i.test(t) ? "" : t; };
const https = (s) => { const t = String(s || "").trim(); return /^https?:\/\/[^\s]{3,200}$/i.test(t) ? t : ""; };
const strs = (a, max, n) => { const out = []; for (const x of Array.isArray(a) ? a : []) { const t = nm(x, n); if (t && !out.includes(t)) out.push(t); if (out.length >= max) break; } return out; };

const SCHEMES = { semver: "semver", python: "python", pypi: "python", pep440: "python", maven: "maven", rpm: "rpm", deb: "deb", dpkg: "deb", debian: "deb", gem: "gem", rubygems: "gem", date: "date", git: "git" };
/** CVE JSON 5 versionType -> the match schema's scheme (section 5.1), or null: the product's default decides later, else generic. */
export function schemeOf(t) { return SCHEMES[String(t == null ? "" : t).trim().toLowerCase()] || null; }

const unesc = (s) => String(s || "").replace(/\\(.)/g, "$1");
const splitCpe = (c) => String(c || "").trim().split(/(?<!\\):/);
/** CPE 2.3 formatted string or CPE 2.2 URI -> "vendor:product" (lowercase, escapes removed), or "". */
export function cpeId(c) {
  const f = splitCpe(c); let v, p;
  if (/^cpe$/i.test(f[0]) && f[1] === "2.3") { v = f[3]; p = f[4]; }
  else if (/^cpe$/i.test(f[0]) && /^\/[aoh]$/i.test(f[1] || "")) { v = f[2]; p = f[3]; }
  else return "";
  v = unesc(v).toLowerCase(); p = unesc(p).toLowerCase();
  return v && p && v !== "*" && p !== "*" && v !== "-" && p !== "-" && v.length <= 80 && p.length <= 120 ? `${v}:${p}` : "";
}
const cpePart = (c) => { const f = splitCpe(c); const p = f[1] === "2.3" ? f[2] : String(f[1] || "").slice(1); return /^[aoh]$/i.test(p || "") ? p.toLowerCase() : ""; };

// a range start that names no version: the schema's "0" and "*", and the words assigners write there instead (counted in the
// CVE List, 2024-2026 plus samples: "n/a" 2,503 rows, "unspecified" 1,493, "N/A" 735, "*" 481, "-" 187, "?" 116, "earlier" 96,
// "all" 60, "All versions" 52, "previous versions" 22); a version row with one of the empty words and no bound states no version
const NO_START = /^(0|\*|-|\?|n\/a|unspecified|earlier|all|all versions|previous versions)$/i, NO_VERSION = /^(-|\?|n\/a|unspecified)$/i;
/** One CVE JSON 5 version row -> range or null (status unknown, no version). Bounds as stated; a start in NO_START -> none. */
function rowRange(v) {
  const status = v && v.status === "affected" ? "affected" : v && v.status === "unaffected" ? "unaffected" : "";
  const ver = vs(v && v.version);
  if (!status || !ver) return null;
  const lt0 = vs(v.lessThan), le0 = vs(v.lessThanOrEqual);
  if (!lt0 && !le0 && NO_VERSION.test(ver)) return null;
  const r = { status }, vt = vs(v.versionType).slice(0, 40), sc = schemeOf(v.versionType);
  if (vt) r.vtype = vt;
  if (sc) r.scheme = sc;
  const lt = vs(v.lessThan), le = vs(v.lessThanOrEqual);
  if (lt || le) {
    if (!NO_START.test(ver)) { r.intro = ver; r.intro_incl = true; }
    if (lt) { if (lt === "*") r.open = true; else r.fixed = lt; }
    else if (le === "*") r.open = true; else r.last = le;
    const ch = []; for (const c of Array.isArray(v.changes) ? v.changes : []) {
      const at = vs(c && c.at), st = c && (c.status === "affected" || c.status === "unaffected") ? c.status : "";
      if (at && st) ch.push({ at, status: st }); if (ch.length >= 40) break; }
    if (ch.length) r.changes = ch;
    return r;
  }
  r.exact = [ver];
  return r;
}

// CVE JSON 5.1 cpeApplicability: the assigner states its CPE names there instead of on each affected entry (Microsoft
// does, CVE-2024-38063). An entry is joined to an applicability CPE only when the record itself proves the pair:
//   1. the container has one named entry and its applicability one CPE vendor:product; or
//   2. the CPEs whose version bounds are exactly one of the entry's version rows (start = version, end = lessThan or
//      lessThanOrEqual; or the CPE's own version = a listed version) name one vendor:product; when they name several
//      (Windows 10 1809 and Windows Server 2019 share 10.0.17763.0 - 10.0.17763.6293), the one whose product, written
//      without separators and the word "version", starts the entry's product name (longest wins) when only one does.
// Anything else stays unjoined; every applicability CPE is also kept as one name-less entry per CPE part (`appl`), as
// entriesFromRecord in scripts/lib/products.mjs does for the dictionary.
const flatName = (s) => String(s || "").toLowerCase().replace(/\\/g, "").replace(/\bversion\b/g, "").replace(/[^a-z0-9]/g, "");
/** One container (cna or an adp) -> { all: [{id, part, start, end, ver}], pairs: Map(affected index -> [CPE ids]) }. */
export function applicability(cont) {
  const all = [];
  const walk = (nodes) => {
    for (const n of Array.isArray(nodes) ? nodes : []) {
      if (!n || typeof n !== "object" || n.negate) continue;
      for (const m of Array.isArray(n.cpeMatch) ? n.cpeMatch : []) {
        if (!m || m.vulnerable === false || typeof m.criteria !== "string" || all.length >= 200) continue;
        const id = cpeId(m.criteria); if (!id) continue;
        const f = splitCpe(m.criteria), ver = f[1] === "2.3" ? vs(unesc(f[5])) : "";
        all.push({ id, part: cpePart(m.criteria), start: vs(m.versionStartIncluding) || vs(m.versionStartExcluding), end: vs(m.versionEndExcluding) || vs(m.versionEndIncluding), ver: ver && ver !== "*" && ver !== "-" ? ver : "" });
      }
      walk(n.children);
    }
  };
  for (const a of Array.isArray(cont && cont.cpeApplicability) ? cont.cpeApplicability : []) walk(a && a.nodes);
  const pairs = new Map();
  if (!all.length) return { all, pairs };
  const named = (Array.isArray(cont.affected) ? cont.affected : []).map((a, i) => ({ a, i })).filter((x) => x.a && typeof x.a === "object" && (nm(x.a.vendor, 80) || nm(x.a.product)));
  const ids = [...new Set(all.map((x) => x.id))];
  if (named.length === 1 && ids.length === 1) { pairs.set(named[0].i, ids); return { all, pairs }; }
  for (const { a, i } of named) {
    const keys = new Set();
    for (const v of Array.isArray(a.versions) ? a.versions : []) {
      const ver = vs(v && v.version), end = vs(v && v.lessThan) || vs(v && v.lessThanOrEqual);
      if (end) keys.add(`${NO_START.test(ver) ? "" : ver}|${end}`); else if (ver && !NO_VERSION.test(ver)) keys.add(`=${ver}`);
    }
    let cand = [...new Set(all.filter((m) => keys.has(`${m.start}|${m.end}`) || (m.ver && keys.has(`=${m.ver}`))).map((m) => m.id))];
    if (cand.length > 1) {
      const n = flatName(a.product), pre = cand.map((id) => [id, flatName(id.slice(id.indexOf(":") + 1))]).filter(([, p]) => p && n.startsWith(p));
      const best = Math.max(0, ...pre.map(([, p]) => p.length));
      cand = pre.filter(([, p]) => p.length === best).map(([id]) => id);
    }
    if (cand.length === 1) pairs.set(i, cand);
  }
  return { all, pairs };
}

/** One CVE JSON 5 affected entry -> stored entry, or null when it names nothing (no vendor, product, package or CPE).
 *  appCpes: the CPEs ({id, part}) applicability() proved for this entry (marked `appl`). */
function entryOf(a, src, org, appCpes = []) {
  if (!a || typeof a !== "object") return null;
  const e = { src };
  if (org) e.org = org;
  e.vendor = nm(a.vendor, 80); e.product = nm(a.product, 120);
  const pkg = nm(a.packageName, 120), coll = https(a.collectionURL), repo = https(a.repo);
  if (pkg) e.pkg = pkg; if (coll) e.coll = coll; if (repo) e.repo = repo;
  const cpes = []; let part = "";
  for (const c of Array.isArray(a.cpes) ? a.cpes.slice(0, 50) : []) { const id = cpeId(c); if (id && !cpes.includes(id)) cpes.push(id); if (!part) part = cpePart(c); if (cpes.length >= 10) break; }
  for (const x of appCpes) if (!cpes.includes(x.id) && cpes.length < 10) { cpes.push(x.id); e.appl = true; if (!part) part = x.part; }
  if (cpes.length) e.cpes = cpes;
  if (!e.vendor && !e.product && !pkg && !cpes.length) return null;
  if (part) e.part = part;
  if (["affected", "unaffected", "unknown"].includes(a.defaultStatus)) e.default = a.defaultStatus;
  const plat = strs(a.platforms, 10, 60); if (plat.length) e.platforms = plat;
  const mods = strs([...(Array.isArray(a.modules) ? a.modules : []), ...(Array.isArray(a.programFiles) ? a.programFiles : [])], 20, 120); if (mods.length) e.modules = mods;
  const rows = Array.isArray(a.versions) ? a.versions : [];
  const ranges = [], exact = new Map(), seen = new Set(); let unk = 0, cut = false;
  for (const v of rows) {
    const r = rowRange(v); if (!r) { unk++; continue; }
    if (r.exact) {   // listed versions: one list per status and version type
      const k = `${r.status}|${r.vtype || ""}`; let x = exact.get(k);
      if (!x) { x = { ...r, exact: [] }; exact.set(k, x); ranges.push(x); }
      if (x.exact.includes(r.exact[0])) continue;
      if (x.exact.length >= EXACT_CAP) { cut = true; continue; }
      x.exact.push(r.exact[0]); continue;
    }
    const k = JSON.stringify(r); if (seen.has(k)) continue; seen.add(k); ranges.push(r);
  }
  // no version rows at all: the entry's defaultStatus is a statement about every version (design, builder's call; desktop 0004)
  if (!rows.length && (e.default === "affected" || e.default === "unaffected")) ranges.push({ status: e.default, all_versions: true });
  if (unk) e.unk = unk;
  if (cut) e.cut = true;
  e.ranges = ranges;
  return e;
}

/** Entries of one source -> deduplicated, at most SRC_CAP ranges and ENTRY_CAP entries. Over the cap, desktop 0004's order:
 *  ranges with version bounds first, applications before systems and hardware, then as listed; an entry that lost ranges is
 *  marked `cut` (its list is incomplete, so a version outside it is never "not affected"). */
function capSource(entries) {
  const out = [], seen = new Set();
  for (const e of entries) { if (!e) continue; const k = JSON.stringify(e); if (seen.has(k)) continue; seen.add(k); out.push(e); }
  const all = []; out.forEach((e, ei) => e.ranges.forEach((r, ri) => all.push({ ei, ri, w: (r.intro || r.fixed || r.last || r.exact ? 2 : 0) + (e.part === "a" ? 1 : 0), i: all.length })));
  if (all.length > SRC_CAP) {
    const keepSet = new Set(all.sort((x, y) => y.w - x.w || x.i - y.i).slice(0, SRC_CAP).map((x) => `${x.ei}/${x.ri}`));
    out.forEach((e, ei) => { const before = e.ranges.length; e.ranges = e.ranges.filter((_, ri) => keepSet.has(`${ei}/${ri}`)); if (e.ranges.length < before) e.cut = true; });
  }
  if (out.length > ENTRY_CAP) {   // entries that still hold ranges first, then name-only ones, each in the order listed
    const keepE = new Set([...out.filter((e) => e.ranges.length), ...out.filter((e) => !e.ranges.length)].slice(0, ENTRY_CAP));
    const kept = out.filter((e) => keepE.has(e)); kept[kept.length - 1].cut = true; return kept;
  }
  return out;
}

/** CVE JSON 5 record -> the assigner's and ADP containers' affected entries (stored as the corpus row's `rng`); [] when rejected. */
export function affectedFromRecord(r) {
  const md = (r && r.cveMetadata) || {};
  if (!ID.test(md.cveId || "") || md.state === "REJECTED") return [];
  const c = (r && r.containers) || {}, cna = c.cna || {};
  const take = (cont, src, org) => {
    const ap = applicability(cont), es = capSource((Array.isArray(cont && cont.affected) ? cont.affected : []).map((a, i) => entryOf(a, src, org, (ap.pairs.get(i) || []).map((id) => ({ id, part: (ap.all.find((m) => m.id === id) || {}).part || "" })))));
    // every applicability CPE, as one name-less entry per CPE part (no ranges: the entries above carry the versions)
    const byPart = new Map(); for (const m of ap.all) { const l = byPart.get(m.part) || []; if (!l.includes(m.id) && l.length < 60) l.push(m.id); byPart.set(m.part, l); }
    for (const [part, ids] of byPart) es.push({ src, ...(org ? { org } : {}), vendor: "", product: "", cpes: ids, ...(part ? { part } : {}), appl: true, ranges: [] });
    return es;
  };
  const out = take(cna, "cna", "");
  for (const adp of Array.isArray(c.adp) ? c.adp : []) out.push(...take(adp, "adp", nm(adp && adp.providerMetadata && adp.providerMetadata.shortName, 40)));
  return out;
}

/** One NVD cpeMatch -> {id, vendor, product, part, range} (range without status), or null. */
function nvdMatch(m) {
  if (!m || typeof m.criteria !== "string") return null;
  const f = splitCpe(m.criteria);
  if (f.length < 6 || !/^cpe$/i.test(f[0]) || f[1] !== "2.3") return null;
  const id = cpeId(m.criteria); if (!id) return null;
  // "*" = any value (left out); "-" = not applicable, i.e. the plain release / no edition / no target, which is narrower than
  // "*" and kept as "-" (NVD lists PAN-OS 10.2.9:- beside 10.2.9:h1, Ubuntu 22.10 sw_edition "-" beside 22.04 "lts")
  const field = (i) => { const t = vs(unesc(f[i])); return t && t !== "*" ? t : ""; };
  const r = {};
  const si = vs(m.versionStartIncluding), se = vs(m.versionStartExcluding), ee = vs(m.versionEndExcluding), ei = vs(m.versionEndIncluding);
  if (si || se) { r.intro = si || se; r.intro_incl = !!si; }
  if (ee) r.fixed = ee; else if (ei) r.last = ei;
  if (!si && !se && !ee && !ei) { const v = field(5); if (v && v !== "-") r.exact = [v]; else r.all_versions = true; }   // version "-": unversioned (firmware, hardware)
  const upd = field(6); if (upd) r.update = upd;
  const ed = [field(7), field(9)].filter(Boolean); if (ed.length) r.editions = [...new Set(ed)];
  const tsw = field(10), thw = field(11); if (tsw) r.target_sw = tsw; if (thw) r.target_hw = thw;
  return { id, vendor: unesc(f[3]).toLowerCase().slice(0, 80), product: unesc(f[4]).toLowerCase().slice(0, 120), part: /^[aoh]$/i.test(f[2]) ? f[2].toLowerCase() : "", r };
}

/** NVD API 2.0 cve object -> {e: entries (src "nvd", one per CPE vendor:product:part), req: requires groups per AND
 *  configuration}, or null when NVD has rejected it or lists nothing vulnerable. In an AND configuration (an application
 *  "running on" an OS, firmware "on" hardware) the vulnerable matches become ranges with `cfg` = index into `req`, and each
 *  node with no vulnerable match becomes one group of `requires`: products inside a group are alternatives, every group is
 *  needed (match schema 4.2, 7.6). Negated nodes are skipped. Exact versions with the same conditions share one list. */
export function nvdEntries(cve) {
  if (!cve || /^rejected$/i.test(cve.vulnStatus || "")) return null;
  const byKey = new Map(), req = [];
  const add = (mm, cfg) => {
    const ek = `${mm.id}|${mm.part}`; let e = byKey.get(ek);
    if (!e) { e = { src: "nvd", vendor: mm.vendor, product: mm.product, part: mm.part, cpes: [mm.id], ranges: [], _x: new Map(), _s: new Set() }; if (!e.part) delete e.part; byKey.set(ek, e); }
    const r = { status: "affected", ...mm.r }; if (cfg != null) r.cfg = cfg;
    if (r.exact) {
      const { exact, ...cond } = r, k = JSON.stringify(cond); let x = e._x.get(k);
      if (!x) { x = { ...cond, exact: [] }; e._x.set(k, x); e.ranges.push(x); }
      if (x.exact.includes(exact[0])) return;
      if (x.exact.length >= EXACT_CAP) { e.cut = true; return; }
      x.exact.push(exact[0]); return;
    }
    const k = JSON.stringify(r); if (e._s.has(k)) return; e._s.add(k); e.ranges.push(r);
  };
  const flat = (nodes, acc = []) => { for (const n of Array.isArray(nodes) ? nodes : []) { if (n && typeof n === "object") { acc.push(n); flat(n.children, acc); flat(n.nodes, acc); } } return acc; };
  for (const c of Array.isArray(cve.configurations) ? cve.configurations : []) {
    const nodes = flat(c && c.nodes).filter((n) => !n.negate);
    const matches = (n) => (Array.isArray(n.cpeMatch) ? n.cpeMatch : []);
    const isAnd = String((c && c.operator) || "").toUpperCase() === "AND" || nodes.some((n) => String(n.operator || "").toUpperCase() === "AND" && matches(n).some((m) => m && m.vulnerable === false) && matches(n).some((m) => m && m.vulnerable === true));
    const groups = [];
    if (isAnd) for (const n of nodes) {
      const ms = matches(n), vuln = ms.some((m) => m && m.vulnerable === true);
      const nodeAnd = String(n.operator || "").toUpperCase() === "AND";
      const reqs = ms.filter((m) => m && m.vulnerable === false).map(nvdMatch).filter(Boolean).map((x) => ({ id: x.id, ...(x.part ? { part: x.part } : {}), ...x.r }));
      if (!reqs.length || (vuln && !nodeAnd)) continue;     // a non-vulnerable CPE beside vulnerable ones in an OR node is NVD's "fixed build" note
      if (nodeAnd) for (const q of reqs.slice(0, 50)) groups.push([q]); else groups.push(reqs.slice(0, 50));
    }
    const cfg = groups.length ? req.length : null;
    if (groups.length) req.push(groups);
    for (const n of nodes) for (const m of matches(n)) { if (!m || m.vulnerable !== true) continue; const mm = nvdMatch(m); if (mm) add(mm, cfg); }
  }
  const e = capSource([...byKey.values()].map((x) => { delete x._x; delete x._s; return x; }));
  // requirements of AND configurations whose ranges were all cut are dropped, and the rest renumbered
  const used = [...new Set(e.flatMap((x) => x.ranges.map((r) => r.cfg)).filter((c) => c != null))].sort((a, b) => a - b), map = new Map(used.map((c, i) => [c, i]));
  for (const x of e) for (const r of x.ranges) if (r.cfg != null) r.cfg = map.get(r.cfg);
  return e.length ? { e, req: used.map((c) => req[c]) } : null;
}

const REF = { cna: (id) => `https://www.cve.org/CVERecord?id=${id}`, adp: (id) => `https://www.cve.org/CVERecord?id=${id}`, nvd: (id) => `https://nvd.nist.gov/vuln/detail/${id}` };
const bounds = (r) => ({ intro: r.intro ?? null, intro_incl: r.intro == null ? true : r.intro_incl !== false, fixed: r.fixed ?? null, last: r.last ?? null, exact: r.exact || [] });
/** Corpus row -> the match schema's range records (section 4), every source side by side. Each record also carries
 *  `product_ref` (the names, package, CPE ids and entry facts the product dictionary resolves to a product id) and `vtype`
 *  (the versionType as written). [] for a rejected CVE. */
export function rangeRecords(row) {
  if (!row || row.state === "R" || !ID.test(row.id || "")) return [];
  const out = [], nr = row.nrng && Array.isArray(row.nrng.e) ? row.nrng : { e: [], req: [] };
  for (const e of [...(Array.isArray(row.rng) ? row.rng : []), ...nr.e]) {
    const ref = (REF[e.src] || REF.cna)(row.id);
    const pr = { vendor: e.vendor || "", product: e.product || "", package: e.pkg || "", collection: e.coll || "", repo: e.repo || "", cpe: e.cpes || [], part: e.part || "",
      org: e.org || "", default_status: e.default || "", cut: !!e.cut, unknown_rows: e.unk || 0 };
    for (const r of e.ranges || []) {
      const groups = r.cfg != null && Array.isArray(nr.req[r.cfg]) ? nr.req[r.cfg] : [];
      const requires = []; groups.forEach((g, grp) => { for (const q of g) requires.push({ grp, id: q.id, part: q.part || "", ...bounds(q), all_versions: !!q.all_versions, update: q.update || null, editions: q.editions || [], target_sw: q.target_sw || null, target_hw: q.target_hw || null }); });
      out.push({ cve: row.id, src: e.src, ref, status: r.status, scheme: r.scheme || null, ...bounds(r), changes: r.changes || [], open: !!r.open, all_versions: !!r.all_versions,
        platforms: e.platforms || [], editions: r.editions || [], update: r.update || null, target_sw: r.target_sw || null, target_hw: r.target_hw || null, modules: e.modules || [],
        requires, distro: null, text_parsed: false, ...(r.vtype ? { vtype: r.vtype } : {}), product_ref: pr });
    }
  }
  return out;
}

// fields of the site's lookup files, in order (rows are arrays to keep the files small). `aff` is the affected-version
// ranges (affectedFromNvd), null when NVD has published none for the CVE yet.
export const FIELDS = ["id", "state", "pub", "upd", "cvss", "sev", "ver", "cwe", "vendor", "product", "title", "desc", "cna", "expl", "kev", "epss", "pct",
  "auto", "ti", "vec", "due", "ransom", "ncvss", "nsev", "nvec", "n3", "n3c", "aff"];

/** CISA KEV catalog JSON -> Map(id -> {added, due, ransom}) */
export function parseKevCatalog(j) {
  const m = new Map();
  for (const v of (j && j.vulnerabilities) || []) if (ID.test(v.cveID || "")) m.set(v.cveID, { added: day(v.dateAdded), due: day(v.dueDate), ransom: /^known$/i.test(v.knownRansomwareCampaignUse || "") });
  return m;
}
/** NVD API 2.0 vulnerability item -> {ncvss, nsev, nvec} from NVD's own (Primary) score, v4.0 then v3.1, v3.0, v2. */
export function nvdScore(item) {
  const m = (item && item.cve && item.cve.metrics) || {};
  // NVD's CVSS v3 ratings kept apart: NVD counts "critical" from v3 (n3: NVD's own Primary v3 rating; n3c: any v3 rating
  // NVD lists, its own or the assigner's, is Critical)
  const v3 = [...(m.cvssMetricV31 || []), ...(m.cvssMetricV30 || [])], p3 = v3.find((y) => y && y.type === "Primary");
  const sev3 = (x) => SEV[String((x && ((x.cvssData && x.cvssData.baseSeverity) || x.baseSeverity)) || "").toUpperCase()] || "";
  const extra = { n3: p3 ? sev3(p3) : "", n3c: v3.some((y) => sev3(y) === "C") };
  for (const k of ["cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]) {
    const list = m[k] || [], x = list.find((y) => y && y.type === "Primary") || list[0];
    const d = x && x.cvssData;
    if (d && typeof d.baseScore === "number") return { ...extra, ncvss: d.baseScore, nsev: SEV[String(d.baseSeverity || x.baseSeverity || "").toUpperCase()] || sevOf(d.baseScore), nvec: /^[A-Za-z0-9.:\/()]{8,200}$/.test(d.vectorString || "") ? d.vectorString : "" };
  }
  return v3.length ? { ...extra, ncvss: null, nsev: "", nvec: "" } : null;
}
export const toArr = (r) => FIELDS.map((k) => (r[k] === undefined ? null : r[k]));
