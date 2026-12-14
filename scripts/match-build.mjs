// The back-end build of My software matching (match schema 2, 10, 11, 12.3-12.6; design sections 5 and 6): every range of
// every source joined to its product, the lookup files the browser will read, and the measurements and gates that decide
// what may be shown as decisive. No AI model runs here and no visitor data is read: the inputs are the CVE corpus, the range
// sources, the product dictionary, the AI desks' approved public-data ranges and the gold and silver case files.
// Run: node scripts/match-build.mjs [build] [--out DIR] [--minutes N] [--no-status]   |   node scripts/match-build.mjs status
//   inputs   CVE_CORPUS/<year>.jsonl (rng, nrng), CVE_CORPUS/ranges/ (csaf.jsonl, osv/*.jsonl, kev.jsonl), data/products/
//            (MATCH_DICT), data/match/range/ (approved AI ranges, src "ai"), data/match/gold/*.json and data/match/silver/*.json
//   output   --out (default CVE_CORPUS/match/, the corpus cache: a back-end output until the page switches to it in Round 4):
//            meta.json, alias/<k>.json, cpe/<k>.json, purl.json, schemes.json, p/<shard>.json; swapped in whole, so a refused or
//            failed build leaves the last good files in place
//            data/match/meta.json: the same meta (coverage, decisive precision per stratum with sample sizes, the gates, the
//            ground-truth report) for the owner and the pipeline check; on a refused build only its last_failure changes
//   gates    1 a version order that disagrees with its reference implementation and 2 a failed gold case refuse the build
//            (exit 1); 3 unproven strata and 4 an unproven false-clear bar are published as "check" through the strata table
//            in meta.json; 5 a coverage drop of more than 2 points publishes and raises a pipeline-alert (scripts/pipecheck.mjs)
// Heartbeat: last_match_build_at and match_build_note in data/status.json (stage "verdict-build", scripts/lib/stages.mjs).
// Runs in .github/workflows/cve.yml after the range sources, time-boxed and optional.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, renameSync, rmSync, openSync, writeSync, closeSync, createReadStream, statSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, readJson, writeJson, nowIso, readStatus } from "./lib/store.mjs";
import { rangeRecords } from "./lib/cve.mjs";
import * as R from "./lib/ranges.mjs";
import * as P from "./lib/products.mjs";
import { openStore, rangeShardOf, aiRangeRecords } from "./lib/match-desk.mjs";
import { W } from "./lib/match-verdict.mjs";
import * as G from "./lib/match-gates.mjs";

export const V = 1;
export const LIMITS = { file: 5e6, alias_shard: 2e6, product_shard: 2e6 };
export const SAMPLE_CVES = 1000;            // the ground-truth test (section 11)
export const VERSIONS_PER_SCHEME = 50000;   // distinct corpus versions per scheme checked against its reference (12.3b)
export const SOURCE_TRUST_MIN = 300;        // 12.3c: cases before a source's agreement can downgrade it
const CORPUS = process.env.CVE_CORPUS || join(ROOT, "cache", "cve");
const arr = (x) => (Array.isArray(x) ? x : []);
const sha1 = (s) => createHash("sha1").update(String(s)).digest("hex");
const low = (s) => String(s == null ? "" : s).trim().toLowerCase();
const sortStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);
const r4 = (x) => Math.round(x * 1e4) / 1e4;

/* ---------- inputs ---------- */

async function* lines(file) {
  if (!existsSync(file)) return;
  const rl = createInterface({ input: createReadStream(file, "utf8"), crlfDelay: Infinity });
  for await (const l of rl) { if (!l) continue; try { yield JSON.parse(l); } catch { /* a broken line is skipped */ } }
}
const jsonFiles = (dir) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => ({ name: f, json: readJson(join(dir, f), null) })) : []);

/** The product dictionary as written by scripts/products.mjs (data/products/): products, CPE and package-URL lookups, the
 *  alias index, the identity test's trust (12.3a). Null when there is none. */
export function loadDict(dir) {
  if (!existsSync(join(dir, "products"))) return null;
  const d = { products: new Map(), cpe: new Map(), purl: new Map(), aliases: new Map(), vendors: readJson(join(dir, "vendors.json"), {}) || {}, config: { vendors: readJson(join(ROOT, "config", "match", "vendors.json"), null) },
    meta: readJson(join(dir, "meta.json"), {}) || {} };
  for (const f of readdirSync(join(dir, "products")).filter((f) => f.endsWith(".json")).sort()) for (const p of (readJson(join(dir, "products", f), {}) || {}).products || []) {
    d.products.set(p.id, p); for (const c of arr(p.cpe)) if (!d.cpe.has(c)) d.cpe.set(c, p.id); for (const u of arr(p.purl)) if (!d.purl.has(u)) d.purl.set(u, p.id);
  }
  if (existsSync(join(dir, "aliases"))) for (const f of readdirSync(join(dir, "aliases")).filter((f) => f.endsWith(".json")).sort()) for (const a of (readJson(join(dir, "aliases", f), {}) || {}).aliases || []) d.aliases.set(a.k, a.to || []);
  return d;
}
/** A range record's product_ref -> its product id: a CPE id, a package URL, else the alias index (an ambiguous name -> null). */
export function idForRef(dict, ref) {
  if (!dict || !ref) return null;
  for (const c of arr(ref.cpe)) { if (dict.products.has(c)) return c; if (dict.cpe.has(c)) return dict.cpe.get(c); }
  for (const pu of [ref.purl && P.purlBase(ref.purl), ref.package && P.purlFromPackage(ref.package, ref.collection)]) if (pu && dict.purl.has(pu)) return dict.purl.get(pu);
  const name = ref.product || ref.package; if (!name || !dict.aliases.size) return null;
  const x = P.resolveName(dict, ref.vendor || "", name); return x && x.id ? x.id : null;
}
/** Every product id a range record's product_ref names: idForRef's one id, or, for a list name the dictionary's name-shape
 *  rules joined ("SC9863A/SC9832E", "Acrobat and Reader", scripts/lib/name-rules.mjs), each product of the list. [] when none. */
export function idsForRef(dict, ref) {
  const id = idForRef(dict, ref); if (id) return [id];
  const name = ref && (ref.product || ref.package); if (!dict || !name || !dict.aliases.size) return [];
  const x = P.resolveName(dict, ref.vendor || "", name); return x && x.list ? [...x.ambiguous] : [];
}
/** The trust the identity test earned (12.3a): the vendors whose B aliases may decide, and whether AI aliases may. */
export function identityTrust(dictMeta) {
  const id = (dictMeta && dictMeta.identity) || {};
  return { b_vendors: arr(id.trusted_b_vendors), ai_trusted: id.ai_trusted === true };
}

/* ---------- compact range records (what p/<shard>.json holds) ---------- */

/** A range record -> its stored form: defaults left out (null, false, empty lists, intro_incl true); product_ref kept only for
 *  what the verdict reads (default_status, cut, org, vendor). */
export function compactRange(r) {
  const o = { cve: r.cve, src: r.src };
  if (r.ref) o.ref = r.ref;
  o.status = r.status;
  for (const k of ["scheme", "vtype", "intro", "fixed", "last", "update", "target_sw", "target_hw"]) if (r[k] != null && r[k] !== "") o[k] = r[k];
  if (r.intro != null && r.intro_incl === false) o.intro_incl = false;
  for (const k of ["exact", "changes", "platforms", "editions", "modules"]) if (arr(r[k]).length) o[k] = r[k];
  for (const k of ["open", "all_versions", "text_parsed", "kev"]) if (r[k] === true) o[k] = true;
  if (r.distro) o.distro = r.distro;
  if (arr(r.requires).length) o.requires = r.requires.map((q) => { const c = { grp: q.grp || 0, id: q.id || null }; for (const k of ["intro", "fixed", "last"]) if (q[k] != null) c[k] = q[k]; if (arr(q.exact).length) c.exact = q.exact; if (q.all_versions) c.all_versions = true; return c; });
  if (r.src === "ai") { o.may_clear = r.may_clear === true; if (r.evidence) o.evidence = String(r.evidence).slice(0, 160); }
  const pr = r.product_ref || {}, k = {};
  if (pr.default_status) k.default_status = pr.default_status; if (pr.cut) k.cut = true; if (pr.org) k.org = pr.org; if (pr.vendor) k.vendor = String(pr.vendor).slice(0, 80);
  if (Object.keys(k).length) o.product_ref = k;
  return o;
}

/* ---------- the build ---------- */

class Timeout extends Error { constructor() { super("time budget spent"); this.code = "timeout"; } }

/** Every range record of every source, streamed: corpus rows (cna, adp, nvd), CSAF, OSV, KEV and the approved AI ranges. */
async function* allRanges({ corpus, aiDir, aiProven }) {
  for (const f of existsSync(corpus) ? readdirSync(corpus).filter((f) => /^\d{4}\.jsonl$/.test(f)).sort() : []) for await (const row of lines(join(corpus, f))) if (row) yield* rangeRecords(row);
  const rdir = join(corpus, "ranges");
  for await (const d of lines(join(rdir, "csaf.jsonl"))) for (const l of arr(d.lines)) yield* R.expandLine(l);
  const seen = new Set();
  for (const f of existsSync(join(rdir, "osv")) ? readdirSync(join(rdir, "osv")).filter((f) => f.endsWith(".jsonl")).sort() : []) for await (const d of lines(join(rdir, "osv", f))) { if (!d || seen.has(d.doc)) continue; seen.add(d.doc); for (const l of arr(d.lines)) yield* R.expandLine(l); }
  for await (const l of lines(join(rdir, "kev.jsonl"))) yield* R.expandLine(l);
  if (aiDir && existsSync(aiDir)) yield* aiRangeRecords([...openStore(aiDir, rangeShardOf).items.values()], { proven: aiProven });
}

/** Run the whole build. Returns {ok, meta, reason}; writes nothing when `write` is false (tests read the result). */
export async function build(o = {}) {
  const t0 = Date.now(), deadline = t0 + (Number(o.minutes) || 20) * 6e4, now = o.now || nowIso();
  const corpus = o.corpus || CORPUS, dictDir = o.dict || process.env.MATCH_DICT || join(DATA, "products"), out = o.out || join(corpus, "match");
  const goldDir = o.gold || join(DATA, "match", "gold"), silverDir = o.silver || join(DATA, "match", "silver"), aiDir = o.ai === undefined ? join(DATA, "match", "range") : o.ai;
  const cfg = ((readJson(join(ROOT, "config", "pipeline.json"), {}) || {}).match) || {};
  const prev = o.prevMeta !== undefined ? o.prevMeta : readJson(join(DATA, "match", "meta.json"), null);
  const tick = () => { if (Date.now() > deadline) throw new Timeout(); };
  const dict = loadDict(dictDir), trust = identityTrust(dict && dict.meta);

  // the cases (12.4): their CVEs' ranges are kept in memory as they stream past
  const gold = G.readCases(jsonFiles(goldDir), "gold"), silver = G.readCases(jsonFiles(silverDir), "silver"), cases = [...gold.cases, ...silver.cases];
  const caseCves = new Set(cases.map((c) => c.cve)), byCaseCve = new Map();
  // the ground-truth sample (11): the SAMPLE_CVES candidates with the smallest hash, among CVEs with NVD and another source
  let sample = new Map(); const sampleCut = (force) => { if (sample.size > 2 * SAMPLE_CVES || (force && sample.size > SAMPLE_CVES)) sample = new Map([...sample].sort((a, b) => sortStr(a[1].h, b[1].h)).slice(0, SAMPLE_CVES)); };
  // coverage and the reference check's versions
  const cveSrc = new Map(), schemes = {}, versions = {}, refSchemes = new Set(Object.keys(o.ref || {}));
  const counts = { ranges: 0, resolved: 0, unresolved: 0, by_src: {} };
  const tmp = `${out}.tmp-${process.pid}`, shardTmp = join(tmp, ".lines"), fds = new Map();
  if (dict && o.write !== false) { rmSync(tmp, { recursive: true, force: true }); mkdirSync(shardTmp, { recursive: true }); }
  const put = (shard, line) => { let fd = fds.get(shard); if (fd === undefined) { fd = openSync(join(shardTmp, shard), "a"); fds.set(shard, fd); } writeSync(fd, line + "\n"); };
  let i = 0, cur = null, curList = []; const idMemo = new Map();   // one name is joined once, however many ranges carry it
  const flushCve = () => {
    if (!cur) return;
    const ids = new Map(); for (const r of curList) if (r.product_id) { const x = ids.get(r.product_id) || { nvd: 0, other: 0 }; if (r.src === "nvd") x.nvd++; else if (r.src !== "kev") x.other++; ids.set(r.product_id, x); }
    const both = [...ids].filter(([, x]) => x.nvd && x.other).map(([id]) => id);
    if (both.length) { sample.set(cur, { h: sha1(cur), ids: both, ranges: curList.filter((r) => both.includes(r.product_id)) }); sampleCut(); }
    cur = null; curList = [];
  };
  try {
    for await (const r of allRanges({ corpus, aiDir, aiProven: cfg.ai_source_proven === true })) {
      if ((++i & 1023) === 1) tick();
      counts.ranges++; counts.by_src[r.src] = (counts.by_src[r.src] || 0) + 1;
      const bit = { cna: 1, adp: 2, nvd: 4, csaf: 8, osv: 16, kev: 32, ai: 64 }[r.src] || 0; cveSrc.set(r.cve, (cveSrc.get(r.cve) || 0) | bit);
      const sc = W.schemeOf(r.scheme || r.vtype || ""); schemes[sc] = (schemes[sc] || 0) + 1;
      if (r.scheme && refSchemes.has(r.scheme)) { const l = versions[r.scheme] || (versions[r.scheme] = new Set()); if (l.size < VERSIONS_PER_SCHEME) for (const v of [r.intro, r.fixed, r.last, ...arr(r.exact).slice(0, 20)]) { const n = v && W.normVersion(v, r.scheme); if (n && !n.wild) l.add(v); } }
      // a list name joins one range to each product it names (idsForRef); the first is the record's product_id
      let ids = [];
      if (dict) { const pr = r.product_ref || {}, k = JSON.stringify([pr.cpe, pr.purl, pr.package, pr.collection, pr.vendor, pr.product]); if (idMemo.has(k)) ids = idMemo.get(k); else { ids = idsForRef(dict, pr); if (idMemo.size < 500000) idMemo.set(k, ids); } }
      const id = ids[0] || null;
      if (dict) { if (id) counts.resolved++; else counts.unresolved++; }
      const rec = id ? { ...r, product_id: id } : r;
      if (caseCves.has(r.cve)) { const l = byCaseCve.get(r.cve) || []; l.push(rec); for (const x of ids.slice(1)) l.push({ ...r, product_id: x }); byCaseCve.set(r.cve, l); }
      if (o.write !== false) for (const x of ids) put(P.productShard(x), JSON.stringify([x, compactRange(r)]));
      // corpus rows arrive one CVE at a time (their cna, adp and nvd ranges together): the ground-truth sample is drawn there
      if (r.src === "cna" || r.src === "adp" || r.src === "nvd") { if (r.cve !== cur) { flushCve(); cur = r.cve; } curList.push(rec); continue; }
      if (cur) { flushCve(); sampleCut(true); }
      if (sample.has(r.cve) && id && sample.get(r.cve).ids.includes(id)) sample.get(r.cve).ranges.push(rec);
    }
    flushCve(); sampleCut(true);
  } catch (e) {
    for (const fd of fds.values()) closeSync(fd);
    rmSync(tmp, { recursive: true, force: true });
    if (e instanceof Timeout) return { ok: false, reason: "timeout", meta: null };
    throw e;
  }
  for (const fd of fds.values()) closeSync(fd);

  // gate 1: the version orders against their reference implementations (12.3b)
  const reference = G.referenceCheck((a, b, s) => W.vcmp(a, b, s), { vectors: o.vectors || [], ref: o.ref || {}, versions: Object.fromEntries(Object.entries(versions).map(([k, v]) => [k, [...v]])) });
  // 11: the ground truth (NVD's verdict against the other sources'), and 12.3c: per source, agreement with NVD
  const gt = [], perSource = {};
  for (const [cve, s] of [...sample].sort((a, b) => sortStr(a[1].h, b[1].h)).slice(0, SAMPLE_CVES)) for (const id of s.ids) {
    const rs = s.ranges.filter((r) => r.product_id === id), scheme = dict && dict.products.get(id) ? dict.products.get(id).scheme : null;
    gt.push(...G.groundTruth(cve, id, rs, { scheme }));
    for (const src of new Set(rs.filter((r) => r.src !== "nvd" && r.src !== "kev").map((r) => r.src))) {
      const mine = rs.filter((r) => r.src === "nvd" || r.src === src), who = `${src}:${low((rs.find((r) => r.src === src).product_ref || {}).org || (rs.find((r) => r.src === src).product_ref || {}).vendor)}`;
      for (const x of G.groundTruth(cve, id, mine, { scheme })) { if (!["affected", "not_affected", "fixed_in_build"].includes(x.truth) || !["affected", "not_affected", "fixed_in_build"].includes(x.got)) continue; const t = perSource[who] || (perSource[who] = { n: 0, agree: 0 }); t.n++; if (x.got === x.truth) t.agree++; }
    }
  }
  const sourceTrust = Object.fromEntries(Object.entries(perSource).sort((a, b) => sortStr(a[0], b[0])).map(([k, t]) => [k, { ...t, agreement: r4(t.agree / t.n), downgraded: t.n >= SOURCE_TRUST_MIN && t.agree / t.n < G.PRECISION }]));
  const noClear = Object.keys(sourceTrust).filter((k) => sourceTrust[k].downgraded);
  const fullTrust = { ...trust, no_clear: noClear };
  // 12.4: the gold and silver cases, re-run on today's ranges (their frozen ranges only when the build has none for the CVE)
  // only ranges joined to a product are handed over (the engine keeps those of the case's own product ids)
  const results = G.evaluateCases(cases, { trust: fullTrust, rangesFor: (c) => (byCaseCve.has(c.cve) ? byCaseCve.get(c.cve).filter((r) => r.product_id) : arr(c.ranges)) });
  const gtResults = gt.map((x) => ({ verdict: x.got, published: x.got, reasons: x.reasons }));
  const pre = G.applyGates({ reference, results });
  const strataPub = G.publishedStrata(pre.strata);
  // what a visitor would be shown: the same verdicts with gates 3 and 4 applied
  const published = cases.map((c, k) => { const r = results[k]; let p = r.verdict; if (["affected", "not_affected", "fixed_in_build"].includes(p) && !(strataPub[r.stratum] && strataPub[r.stratum].proven)) p = "check"; if (p === "not_affected" && !pre.clear_ok) p = "check"; return { verdict: r.verdict, published: p, reasons: p === "check" && r.verdict !== "check" ? ["UNPROVEN"] : r.reasons }; });
  const cves = cveSrc.size, bySrcCves = {}; for (const [b, name] of [[1, "cna"], [2, "adp"], [4, "nvd"], [8, "csaf"], [16, "osv"], [32, "kev"], [64, "ai"]]) { let n = 0; for (const m of cveSrc.values()) if (m & b) n++; bySrcCves[name] = n; }
  const coverage = {
    cases: G.coverageOf(published), ground_truth: G.coverageOf(gtResults.map((x) => ({ ...x, published: x.verdict }))),
    cves_with_ranges: cves, cves_with_version_ranges_pct: null,
    by_source_pct: Object.fromEntries(Object.entries(bySrcCves).map(([k, n]) => [k + "_pct", cves ? Math.round((n / cves) * 1e4) / 100 : null])),
    ranges_resolved_pct: dict && counts.ranges ? Math.round((counts.resolved / counts.ranges) * 1e4) / 100 : null,
    names: dict && dict.meta.counts ? { products: dict.meta.counts.products, unresolved: dict.meta.counts.unresolved, alias_strength: dict.meta.counts.alias_strength || {} } : null,
    schemes: Object.fromEntries(Object.entries(schemes).sort((a, b) => b[1] - a[1])),
  };
  delete coverage.cves_with_version_ranges_pct;
  const gates = G.applyGates({ reference, results, prevCoverage: prev && prev.coverage, coverage });
  const meta = {
    v: V, built_at: now, ok: gates.ok, published: gates.ok && !!dict,
    note: "My software matching, back end (match schema 2, 11, 12): coverage and decisive precision per stratum (verdict|scheme|identity strength|source) measured on the gold set, the gates, and the ground-truth test. A decisive verdict is shown only from a proven stratum; everything else is check. No AI model and no visitor data take part in this build.",
    counts: { ...counts, cves, products: dict ? dict.products.size : 0, gold_cases: gold.cases.length, silver_cases: silver.cases.length, case_problems: [...gold.problems, ...silver.problems].length },
    sources: { dictionary_built_at: dict ? dict.meta.built_at || null : null, corpus: existsSync(join(corpus, "state.json")) ? (readJson(join(corpus, "state.json"), {}) || {}).delta_since || null : null, ranges: (readJson(join(DATA, "ranges", "meta.json"), {}) || {}).updated_at || null },
    trust: { identity: trust, sources: sourceTrust, no_clear: noClear },
    coverage, strata: gates.strata, published_strata: strataPub, clear_ok: gates.clear_ok, false_clear: gates.gates[3],
    gates: gates.gates.map((g) => ({ ...g })), alerts: gates.alerts, ground_truth: G.groundTruthReport(gt),
    case_problems: [...gold.problems, ...silver.problems].slice(0, 100), case_failures: gates.gates[1].failures,
    limits: LIMITS, schema: "docs/schema.md, data/match/meta.json", last_failure: null,
  };
  if (!gates.ok) {
    rmSync(tmp, { recursive: true, force: true });
    const failed = gates.gates.filter((g) => !g.ok && g.gate <= 2).map((g) => `gate ${g.gate}: ${g.name} (${g.count})`);
    return { ok: false, reason: "gates", meta, failed };
  }
  if (!dict || o.write === false) { rmSync(tmp, { recursive: true, force: true }); return { ok: true, meta, reason: dict ? null : "no-dictionary" }; }
  tick();
  try { meta.files = writeLookup(tmp, shardTmp, dict, meta); }
  catch (e) { rmSync(tmp, { recursive: true, force: true }); if (e && e.code === "too_large") return { ok: false, reason: "too_large", meta, failed: [String(e.message)] }; throw e; }
  rmSync(shardTmp, { recursive: true, force: true });
  writeFileSync(join(tmp, "meta.json"), JSON.stringify(meta) + "\n");
  const old = `${out}.old-${process.pid}`;
  if (existsSync(out)) renameSync(out, old);
  renameSync(tmp, out); rmSync(old, { recursive: true, force: true });
  return { ok: true, meta };
}

/** Group items into shards named by keyOf(item, len); a shard over `limit` bytes is split one character further. */
function shardBy(items, keyOf, len, limit, size) {
  const groups = new Map(), out = new Map();
  for (const it of items) { const k = keyOf(it, len); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(it); }
  for (const [k, list] of groups) {
    if (size(list) > limit && list.length > 1 && len < 40 && new Set(list.map((it) => keyOf(it, len + 1))).size > 1) for (const [k2, l2] of shardBy(list, keyOf, len + 1, limit, size)) out.set(k2, l2);
    else out.set(k, list);
  }
  return out;
}
/** The shard a CPE `vendor:product` lives in: the first `len` (at least 2) hex digits of its SHA-1, the rule product shards
 *  use. Not the vendor: one vendor's CPEs can fill a shard alone, and a shared prefix could never be split. */
export const cpeShard = (cpe, len = 2) => P.productHash(String(cpe)).slice(0, Math.max(2, len));
/** The CPE lookup as shards cpe/<k>.json, each under `limit` bytes (cpe.json reached 11 MB on 2026-11-29). -> Map<k, {v, cpe}> */
export function cpeShardFiles(cpeMap, limit = LIMITS.alias_shard) {
  const items = [...cpeMap].sort((a, b) => sortStr(a[0], b[0])), out = new Map();
  for (const [k, list] of shardBy(items, (it, len) => cpeShard(it[0], len), 2, limit, (l) => JSON.stringify(Object.fromEntries(l)).length + 16)) out.set(k, { v: V, cpe: Object.fromEntries(list) });
  return out;
}
/** p/<shard>.json, alias/<k>.json, cpe/<k>.json, purl.json and schemes.json into `dir`; throws when a file is over its limit. */
function writeLookup(dir, linesDir, dict, meta) {
  const files = { product_shards: [], alias_shards: [], cpe_shards: [], parts: 0 }, bytes = {};
  const write = (rel, obj, limit = LIMITS.file) => { const body = JSON.stringify(obj); if (body.length > limit) throw Object.assign(new Error(`${rel} would be ${body.length} bytes, over its ${limit} byte limit`), { code: "too_large" }); mkdirSync(join(dir, rel, ".."), { recursive: true }); writeFileSync(join(dir, rel), body + "\n"); bytes[rel] = body.length + 1; };
  for (const f of readdirSync(linesDir).sort()) {
    const by = new Map();
    for (const l of readFileSync(join(linesDir, f), "utf8").split("\n")) { if (!l) continue; const [id, r] = JSON.parse(l); if (!by.has(id)) by.set(id, []); by.get(id).push(r); }
    const prods = [...by].sort((a, b) => sortStr(a[0], b[0])).map(([id, ranges]) => { const p = dict.products.get(id) || { id }; return { id, name: p.name || "", vendor: p.vendor || "", scheme: p.scheme || "generic", ...(p.family ? { family: p.family } : {}), ...(p.successor ? { successor: p.successor } : {}), ranges }; });
    const size = (l) => JSON.stringify(l).length;
    for (const [k, list] of shardBy(prods, (p, len) => P.productHash(p.id).slice(0, Math.max(2, len)), 2, LIMITS.product_shard, size)) {
      // one product larger than a shard on its own: its ranges in parts p/<shard>~<n>.json, each under the shard limit
      if (list.length === 1 && size(list) > LIMITS.product_shard) {
        const p = list[0], parts = []; let cur = [], n = 0;
        for (const r of p.ranges) { cur.push(r); if (JSON.stringify(cur).length > LIMITS.product_shard * 0.95) { parts.push(cur); cur = []; } }
        if (cur.length) parts.push(cur);
        for (const part of parts) { const rel = `p/${k}~${n++}.json`; write(rel, { v: V, products: [{ ...p, ranges: part, part: n, parts: parts.length }] }, LIMITS.product_shard); files.product_shards.push(rel.slice(2, -5)); files.parts++; }
        continue;
      }
      write(`p/${k}.json`, { v: V, products: list }, LIMITS.product_shard); files.product_shards.push(k);
    }
  }
  const al = [...dict.aliases].map(([k, to]) => ({ k, to })).sort((a, b) => sortStr(a.k, b.k));
  for (const [k, list] of shardBy(al, (a, len) => P.aliasShard(a.k, len), 1, LIMITS.alias_shard, (l) => JSON.stringify(l).length)) { write(`alias/${k}.json`, { v: V, aliases: list }, LIMITS.alias_shard); files.alias_shards.push(k); }
  write("purl.json", { v: V, purl: Object.fromEntries([...dict.purl].sort((a, b) => sortStr(a[0], b[0]))) });
  for (const [k, obj] of cpeShardFiles(dict.cpe, LIMITS.alias_shard)) { write(`cpe/${k}.json`, obj, LIMITS.alias_shard); files.cpe_shards.push(k); }
  const sch = {}; for (const p of dict.products.values()) if ((p.scheme && p.scheme !== "generic") || arr(p.platforms).length || arr(p.editions).length) sch[p.id] = { scheme: p.scheme || "generic", platforms: arr(p.platforms), editions: arr(p.editions) };
  write("schemes.json", { v: V, products: Object.fromEntries(Object.entries(sch).sort((a, b) => sortStr(a[0], b[0]))) });
  files.product_shards.sort(); files.alias_shards.sort(); files.cpe_shards.sort();
  files.bytes_total = Object.values(bytes).reduce((a, b) => a + b, 0); files.largest = Object.entries(bytes).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([f, b]) => ({ file: f, bytes: b }));
  return files;
}

/* ---------- command line ---------- */

const arg = (n, d) => { const i = process.argv.indexOf("--" + n); return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--") ? process.argv[i + 1] : d; };
/** The committed vectors of each scheme's own tool (tests/fixtures/versions) and the independent reference implementations
 *  (tests/unit/match-versions-ref.mjs): the version reference tests of Round 1, run again on every build (gate 1). */
export async function referenceInputs() {
  const dir = join(ROOT, "tests", "fixtures", "versions");
  const vectors = existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => readJson(join(dir, f), null)).filter((j) => j && j.scheme && Array.isArray(j.pairs)) : [];
  let ref = {}; try { ref = (await import(pathToFileURL(join(ROOT, "tests", "unit", "match-versions-ref.mjs")).href)).REF || {}; } catch { ref = {}; }
  return { vectors, ref };
}

async function main() {
  const cmd = process.argv[2] && !process.argv[2].startsWith("--") ? process.argv[2] : "build";
  const metaFile = join(DATA, "match", "meta.json");
  if (cmd === "status") { const m = readJson(metaFile, null); if (!m) { console.log("no match build yet (data/match/meta.json)"); return; } console.log(JSON.stringify({ built_at: m.built_at, published: m.published, counts: m.counts, coverage: m.coverage, gates: (m.gates || []).map((g) => ({ gate: g.gate, ok: g.ok, count: g.count })), proven_strata: Object.keys(m.published_strata || {}).filter((k) => m.published_strata[k].proven), clear_ok: m.clear_ok, last_failure: m.last_failure }, null, 2)); return; }
  if (cmd !== "build") { console.error("usage: match-build.mjs [build] [--out DIR] [--minutes N] [--no-status] | status"); process.exit(1); }
  const { vectors, ref } = await referenceInputs();
  const r = await build({ out: arg("out", undefined), minutes: Number(arg("minutes", 20)) || 20, vectors, ref });
  const status = !process.argv.includes("--no-status"), at = nowIso();
  if (!r.ok) {
    const prev = readJson(metaFile, null) || { v: V, built_at: null };
    prev.last_failure = { at, reason: r.reason, failed: r.failed || [], gates: r.meta ? r.meta.gates.filter((g) => !g.ok) : [] };
    writeJson(metaFile, prev);
    if (status) { const s = readStatus(); s.match_build_note = `refused ${at}: ${(r.failed || [r.reason]).join("; ")}; the last good lookup is kept`; writeJson(join(DATA, "status.json"), s); }
    console.log(`MATCH BUILD: refused (${(r.failed || [r.reason]).join("; ")}); the last good lookup is kept.`);
    process.exitCode = 1; return;
  }
  writeJson(metaFile, r.meta);
  const m = r.meta, proven = Object.keys(m.published_strata).filter((k) => m.published_strata[k].proven).length, gt = m.ground_truth;
  const line = `${m.counts.ranges} ranges (${m.counts.resolved} joined to a product) for ${m.counts.cves} CVEs; ${m.counts.gold_cases} gold and ${m.counts.silver_cases} silver cases, ${proven} of ${Object.keys(m.strata).length} strata proven; clears ${m.clear_ok ? "allowed" : "held as check"}; ground truth ${gt.agree}/${gt.compared - gt.check} agree, ${gt.false_not_affected} false clear(s)${m.alerts.length ? "; ALERT " + m.alerts.map((a) => a.text).join("; ") : ""}`;
  if (status) { const s = readStatus(); s.last_match_build_at = at; s.match_build_note = line; writeJson(join(DATA, "status.json"), s); }
  console.log(`MATCH BUILD: ${r.reason === "no-dictionary" ? "no product dictionary yet, lookup not written; " : ""}${line}.`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
