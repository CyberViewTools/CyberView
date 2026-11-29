// The proof of 99% for My software matching (match schema 12.4, 12.5 and 13), the parts of the gold desk that need no AI
// model. The labelling is scripts/match-desk.mjs run match-gold; the owner's packet is scripts/match-review.mjs; the logic is
// in scripts/lib/match-gold.mjs. What the cases prove (strata, the false-clear bar, coverage, the ground-truth test of schema
// 11) is measured by the match build (scripts/match-build.mjs -> data/match/meta.json); this file never repeats it. Public CVE
// data only (the corpus, the CSAF and OSV range lines, the dictionary): never a visitor's list.
// Run (normally in .github/workflows/match-desk.yml, job match-gold; behind a proxy add NODE_USE_ENV_PROXY=1):
//   node scripts/match-gold.mjs sizes                 the sample sizes the owner's bars need, computed (299 / 473 / 628; 2,995)
//   node scripts/match-gold.mjs silver [--daily]      the silver set: versions where the assigner, NVD and the vendor's CSAF or
//                                                     OSV agree -> data/match/silver/<year>.json (rebuilt each run; --daily:
//                                                     only when the set on file is 20 hours old or more)
//   node scripts/match-gold.mjs sample [--max N] [--if-empty]
//                                                     new gold cases, stratified, queued for the labellers -> data/match/gold/
//                                                     (--if-empty: only when no case waits to be labelled); clearing strata
//                                                     are topped up while gold and silver fall short of the false-clear bar
//   node scripts/match-gold.mjs proof                 the gold desk's own figures -> data/match/proof.json: the labellers'
//                                                     accuracy on the owner's sample, cases by state, the false-clear bar's
//                                                     progress, the sizes
//   node scripts/match-gold.mjs report [--date D]     the owner's report, readable on a phone -> data/match/report.md (and
//                                                     printed): coverage, proven strata, the false-clear bar, the packets,
//                                                     from data/match/meta.json (the match build) and proof.json
//   node scripts/match-gold.mjs cost [--cases N | --strata S] [--per-call K] [--pages <file>...]
//                                                     the API cost of labelling, from token counts x PRICES (no call)
//   node scripts/match-gold.mjs status                cases by state and stratum, the labellers' accuracy
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, readJson, writeJson, nowIso } from "./lib/store.mjs";
import { rangeRecords } from "./lib/cve.mjs";
import * as R from "./lib/ranges.mjs";
import * as M from "./lib/match-desk.mjs";
import * as G from "./lib/match-gold.mjs";
import * as RV from "./lib/match-review.mjs";
import * as PR from "./lib/match-prompts.mjs";
import * as MV from "./lib/match-verdict.mjs";
import { loadDictionary, idForRef, readDocs, CSAF_FILE, osvFiles } from "./ranges.mjs";
import { PRICES, estimateCost, readUsage } from "./lib/usage.mjs";

export const GOLD_DIR = join(DATA, "match", "gold"), SILVER_DIR = join(DATA, "match", "silver"), PROOF_FILE = join(DATA, "match", "proof.json");
export const META_FILE = join(DATA, "match", "meta.json"), REPORT_FILE = join(DATA, "match", "report.md"), REVIEW_DIR = join(DATA, "match", "review");
const CORPUS = process.env.CVE_CORPUS || join(ROOT, "cache", "cve"), DICT = process.env.MATCH_DICT || join(DATA, "products"), RANGE_DIR = join(DATA, "match", "range");
const arg = (k, d = null) => { const i = process.argv.indexOf("--" + k); return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--") ? process.argv[i + 1] : d; };
const ASIDE = ["set-aside", "cant-tell", "gave-up"];

/** config/pipeline.json match.gold with the computed defaults (sample sizes from the bars, never written down). */
export function goldConfig(file = join(ROOT, "config", "pipeline.json")) {
  const g = ((readJson(file, {}) || {}).match || {}).gold || {}, out = { precision: 0.99, confidence: 0.95, false_clear: 0.001, per_cve: 2, sample_max: 2000, versions_per_product: 16, sample_pct: 5, min_checked: 20, silver_max: 20000, ...g };
  const bars = { precision: out.precision, confidence: out.confidence };
  out.per_stratum = Number(g.per_stratum) > 0 ? Number(g.per_stratum) : G.samplesNeeded(0, bars);
  out.silver_per_stratum = Number(g.silver_per_stratum) > 0 ? Number(g.silver_per_stratum) : G.samplesNeeded(0, { precision: 1 - out.false_clear, confidence: out.confidence });
  return out;
}
const goldStore = (cfg = goldConfig()) => G.openCaseStore(GOLD_DIR, "gold", { minChecked: cfg.min_checked, precision: cfg.precision });
const silverStore = () => G.openCaseStore(SILVER_DIR, "silver");

/* ---------- the CVEs' range records from every source ---------- */
/** Every CSAF and OSV range line on file, by CVE, kept as JSON text (parsed per CVE when it is read). want: Set of CVEs or null. */
async function vendorLines(want = null) {
  const by = new Map(), add = (l) => { if (!l || (want && !want.has(l.cve))) return; (by.get(l.cve) || by.set(l.cve, []).get(l.cve)).push(JSON.stringify(l)); };
  for await (const d of readDocs(CSAF_FILE)) for (const l of d.lines || []) add(l);
  const seen = new Set();
  for (const f of osvFiles()) for await (const d of readDocs(f)) { if (seen.has(d.doc)) continue; seen.add(d.doc); for (const l of d.lines || []) add(l); }
  return by;
}
/** The approved AI ranges (src "ai") by CVE, may_clear as the owner set match.ai_source_proven. */
function aiLines() {
  const proven = (((readJson(join(ROOT, "config", "pipeline.json"), {}) || {}).match) || {}).ai_source_proven === true, by = new Map();
  for (const r of M.aiRangeRecords([...M.openStore(RANGE_DIR, M.rangeShardOf).items.values()], { proven })) (by.get(r.cve) || by.set(r.cve, []).get(r.cve)).push(r);
  return by;
}
/** Every published corpus row with its range records from every source: [{cve, records}], streamed. */
async function* cveRecords(want = null) {
  const vl = await vendorLines(want), ai = aiLines();
  for (const row of M.corpusRows(CORPUS)) {
    if (!row || row.state === "R" || (want && !want.has(row.id))) continue;
    const records = [...rangeRecords(row), ...(vl.get(row.id) || []).flatMap((s) => R.expandLine(JSON.parse(s))), ...(ai.get(row.id) || [])];
    if (records.length) yield { cve: row.id, records };
  }
}
/* ---------- commands ---------- */
async function silverCmd() {
  const cfg = goldConfig(), store = silverStore();
  if (process.argv.includes("--daily")) {
    const at = existsSync(SILVER_DIR) ? readdirSync(SILVER_DIR).filter((f) => f.endsWith(".json")).map((f) => Date.parse((readJson(join(SILVER_DIR, f), {}) || {}).made_at || "")).filter(Number.isFinite) : [];
    if (at.length && Date.now() - Math.max(...at) < 20 * 36e5) return console.log("match-gold silver: the silver set on file is less than 20 hours old; not rebuilt");
  }
  const dict = loadDictionary(DICT), idFor = (ref) => idForRef(dict, ref), at = nowIso(), trust = G.identityTrustOf(readJson(META_FILE, null));
  const keep = G.reservoir(cfg.silver_per_stratum * 2, "silver"), n = { cves: 0, groups: 0, versions: 0, check: 0 };
  for await (const { cve, records } of cveRecords()) {
    const srcs = new Set(records.map((r) => r.src)); if (!srcs.has("cna") || !srcs.has("nvd") || !(srcs.has("csaf") || srcs.has("osv"))) continue;
    n.cves++;
    for (const g of G.groupByProduct(records, idFor)) {
      const name = g.names[0]; if (!name) continue;
      const sv = G.silverVersions(g.ranges, { max: cfg.versions_per_product }); if (!sv.length) continue;
      n.groups++;
      for (const s of sv) {
        n.versions++;
        const c = { case_id: G.caseId(cve, g.id, s.version), cve, vendor: name.vendor, product: name.product, product_id: g.id, strength: g.strength, via: g.via, version: s.version, verdict_expected: s.expected, sources: s.answers,
          refs: Object.fromEntries(Object.keys(s.answers).map((src) => [src, (g.ranges.find((r) => r.src === src) || {}).ref || ""])) };
        const v = G.verdictOf(MV, c, g.ranges, trust);
        if (v.verdict === "check") { n.check++; continue; }
        keep.add({ ...c, verdict_under_test: v.verdict, stratum: v.stratum, built_at: at });
      }
    }
  }
  const picked = G.pickStratified(keep.list(), { perStratum: cfg.silver_per_stratum, perCve: 4, max: cfg.silver_max, seed: "silver" });
  store.replace(picked); const shards = store.save({ made_at: at });
  console.log(`match-gold silver: ${n.cves} CVE(s) with all three sources, ${n.groups} product(s) and ${n.versions} version(s) where they agree (${n.check} of them a check verdict, not counted); kept ${picked.length} case(s) in ${shards} shard(s)`);
}

async function sampleCmd() {
  const cfg = goldConfig(), dict = loadDictionary(DICT), idFor = (ref) => idForRef(dict, ref), at = nowIso(), meta = readJson(META_FILE, null) || {}, trust = G.identityTrustOf(meta);
  const store = goldStore(cfg), have = new Map(), taken = new Set(store.items.keys());
  if (process.argv.includes("--if-empty")) { const c = G.goldQueue(store.items).counts; if (c.queued + c.retry + c.waiting > 0) return console.log(`match-gold sample: ${c.queued + c.retry + c.waiting} case(s) still wait to be labelled; nothing sampled`); }
  // a case set aside, both labellers unable to tell, or given up after its retries is replaced by the next one of its stratum
  for (const c of store.items.values()) if (!ASIDE.includes(c.status)) have.set(c.stratum, (have.get(c.stratum) || 0) + 1);
  const bars = { precision: cfg.precision, confidence: cfg.confidence }, fcBar = { precision: 1 - cfg.false_clear, confidence: cfg.confidence };
  const fcNeed = G.samplesNeeded(((meta.false_clear || {}).errors) || 0, fcBar);
  // each stratum keeps enough candidates for its own target and for its share of the false-clear top-up
  const keep = G.reservoir(Math.max(G.samplesNeeded(2, bars) * 4, fcNeed), "gold"); let n = 0;
  for await (const { cve, records } of cveRecords()) for (const g of G.groupByProduct(records, idFor)) for (const c of G.goldCandidates(cve, g, MV, { max: cfg.versions_per_product, trust })) { n++; if (!taken.has(c.case_id)) keep.add(c); }
  const max = Number(arg("max", cfg.sample_max)) || 0;
  // a stratum the last match build found errors in needs more cases to be proven (473 with one, 628 with two): its target grows
  const strata = meta.strata || {}, base = (s) => Math.max(cfg.per_stratum, G.samplesNeeded(((strata[s] || {}).gold_errors) || 0, bars));
  // the false-clear bar (12.4: gold and silver combined): when the silver clears on file fall short, the clearing strata are
  // topped up with more not-affected gold, each from its own candidates
  const silverClears = [...silverStore().items.values()].filter((c) => G.CLEARING.has(c.verdict_under_test) && c.verdict_expected === "not_affected").length;
  const heldClears = [...store.items.values()].filter((c) => G.CLEARING.has(c.verdict_under_test) && !ASIDE.includes(c.status)).length;
  const cands = keep.list(), top = G.topUpTargets({ base, cands, have, need: Math.max(0, fcNeed - silverClears), held: heldClears });
  const picked = G.pickStratified(cands, { perStratum: top.target, perCve: cfg.per_cve, have, taken, max, seed: "gold" });
  for (const c of picked) store.put(c.case_id, G.newGoldCase(c, at, { samplePct: cfg.sample_pct }));
  store.save();
  const ss = new Set([...store.items.values()].map((c) => c.stratum));
  console.log(`match-gold sample: ${n} decisive candidate(s); ${picked.length} new case(s) queued (at least ${cfg.per_stratum} per stratum, ${cfg.per_cve} per CVE in a stratum); ${store.items.size} case(s) in ${ss.size} strat${ss.size === 1 ? "um" : "a"} on file; false-clear bar: ${fcNeed} not-affected cases needed, ${silverClears} silver, ${heldClears} gold held, ${top.gap ? `${top.gap} more than the candidates can give` : "the rest planned in gold"}`);
}

/** The gold desk's own figures (never the proof: that is the match build's meta.json). */
export function proofOf({ gold, silver, meta, cfg }) {
  const by = {}; for (const c of gold) by[c.status] = (by[c.status] || 0) + 1;
  const fcNeed = G.samplesNeeded(((meta && meta.false_clear) || {}).errors || 0, { precision: 1 - cfg.false_clear, confidence: cfg.confidence });
  return { v: G.V, built_at: nowIso(), sizes: G.sampleSizes({ precision: cfg.precision, confidence: cfg.confidence, falseClear: cfg.false_clear }),
    labellers: G.labellerAccuracy(gold, { minChecked: cfg.min_checked, precision: cfg.precision }), gold: { cases: gold.length, by_status: by, waiting_for_owner: gold.filter(G.needsOwner).length },
    silver: { cases: silver.length, clears: silver.filter((c) => G.CLEARING.has(c.verdict_under_test) && c.verdict_expected === "not_affected").length },
    false_clear: { needed: fcNeed, gold_clears_held: gold.filter((c) => G.CLEARING.has(c.verdict_under_test) && !ASIDE.includes(c.status)).length, counted_by_build: meta && meta.false_clear ? { n: meta.false_clear.n, errors: meta.false_clear.errors, proven: meta.false_clear.proven } : null },
    note: "The gold desk's own figures. What the cases prove (each stratum at 99%, the 0.1% false-clear bar, coverage, the ground-truth test) is measured by the match build in data/match/meta.json." };
}
function proofCmd() {
  const cfg = goldConfig(), out = proofOf({ gold: [...goldStore(cfg).items.values()], silver: [...silverStore().items.values()], meta: readJson(META_FILE, null), cfg });
  writeJson(PROOF_FILE, out);
  console.log(`match-gold proof: ${out.gold.cases} gold case(s), ${out.gold.waiting_for_owner} waiting for the owner; AI labels ${out.labellers.ai_ok ? "count" : "do not count"} (${out.labellers.why})`);
}
function reportCmd() {
  const date = arg("date", nowIso().slice(0, 10)), packets = existsSync(REVIEW_DIR) ? readdirSync(REVIEW_DIR).filter((f) => /^\d{4}-\d{2}-\d{2}\.csv$/.test(f)).sort() : [];
  const md = RV.ownerReport({ meta: readJson(META_FILE, null), proof: readJson(PROOF_FILE, null), packets, date });
  mkdirSync(join(DATA, "match"), { recursive: true }); writeFileSync(REPORT_FILE, md); console.log(md);
}

/** The fixed per-call input and the output of one-turn calls, measured from the usage ledger (this month and last): the
 *  labellers' own lines when there are any, else the Library's no-tools lines (the same CLI call; the auditor's short JSON
 *  verdicts for the output). */
export function measuredTokens(lines) {
  const one = (l) => l && l.ok && l.served === "api" && /^(library-|match-)/.test(l.role || "");
  const inOf = (l) => (Number(l.in) || 0) + (Number(l.cache_write) || 0) + (Number(l.cache_read) || 0);
  const all = (lines || []).filter(one), gold = all.filter((l) => l.job === "match-gold"), outs = (gold.length ? gold : all.filter((l) => l.role === "library-auditor")).map((l) => Number(l.out) || 0).sort((a, b) => a - b);
  const overhead = all.length ? Math.min(...all.map(inOf)) : null;
  return { overhead, out: outs.length ? outs[Math.floor((outs.length - 1) / 2)] : null, lines: all.length, from: gold.length ? "match-gold lines" : "library no-tools lines (auditor for output)" };
}
async function costCmd() {
  const cfg = goldConfig(), perCall = Number(arg("per-call", 2)) || 2, store = goldStore(cfg);
  const cases = Number(arg("cases")) || (Number(arg("strata")) ? Number(arg("strata")) * cfg.per_stratum : store.items.size);
  const now = Date.now(), lines = readUsage(Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth() - 1, 1), now), t = measuredTokens(lines);
  if (t.overhead == null || t.out == null) { console.log("match-gold cost: no one-turn API calls in the usage ledger to measure tokens from"); return; }
  const files = process.argv.slice(process.argv.indexOf("--pages") + 1).filter((x) => process.argv.includes("--pages") && !x.startsWith("--"));
  // what a labeller is given of each page: the stored `sent` (since 2026-11-29), else the page's length up to the excerpt cap
  let pages = files.map((f) => PR.pageForModel(M.pageText(readFileSync(f, "utf8"), /\.html?$/i.test(f) ? "text/html" : "text/plain")).length), from = `${files.length} page file(s)`;
  if (!pages.length) { pages = [...M.openStore(RANGE_DIR, M.rangeShardOf).items.values(), ...store.items.values()].map((x) => x.page && (x.page.sent ?? Math.min(x.page.chars, M.EXCERPT_MAX))).filter((x) => x > 0); from = `${pages.length} advisory page(s) the desks read`; }
  if (!pages.length) { pages = [M.EXCERPT_MAX]; from = "no page measured: the excerpt cap (12,000 characters), the most a labeller is given"; }
  const versions = Array.from({ length: perCall }, (_, i) => `1.2.${i}`), promptChars = Math.max(...PR.GOLD_ROLES.map((role) => PR.goldLabellerPrompt(role, { cve: "CVE-2026-12345", vendor: "Example Vendor", product: "Example Product", versions, url: "https://example.com/advisory", text: "" }).length));
  const est = G.costEstimate({ cases, perCall, overheadTokens: t.overhead, promptChars, pageChars: pages, outTokens: t.out, models: { 1: "sonnet", 2: "opus" }, estimateCost: (l) => estimateCost(l, PRICES), pageCut: M.EXCERPT_MAX });
  console.log(JSON.stringify({ ...est, measured: { ...t, pages_from: from }, prices: { sonnet: PRICES.sonnet, opus: PRICES.opus } }, null, 2));
}

function statusCmd() {
  const cfg = goldConfig(), gold = [...goldStore(cfg).items.values()], silver = silverStore().items.size;
  const by = {}, strata = {}; for (const c of gold) { by[c.status] = (by[c.status] || 0) + 1; strata[c.stratum] = (strata[c.stratum] || 0) + 1; }
  console.log(`gold: ${gold.length} case(s) ${JSON.stringify(by)}; ${gold.filter(G.needsOwner).length} waiting for the owner; silver: ${silver} case(s)`);
  console.log(`strata (target ${cfg.per_stratum} each): ${JSON.stringify(strata)}`);
  console.log(`labellers: ${JSON.stringify(G.labellerAccuracy(gold, { minChecked: cfg.min_checked, precision: cfg.precision }))}`);
  const m = readJson(META_FILE, null); if (m) console.log(`match build ${m.built_at}: ${Object.values(m.strata || {}).filter((x) => x.proven).length} of ${Object.keys(m.strata || {}).length} strata proven; clears ${m.clear_ok ? "allowed" : "held as check"}`);
}

async function main() {
  const cmd = process.argv[2];
  if (cmd === "sizes") { const c = goldConfig(); return console.log(JSON.stringify(G.sampleSizes({ precision: c.precision, confidence: c.confidence, falseClear: c.false_clear }), null, 2)); }
  if (cmd === "silver") return silverCmd();
  if (cmd === "sample") return sampleCmd();
  if (cmd === "proof") return proofCmd();
  if (cmd === "report") return reportCmd();
  if (cmd === "cost") return costCmd();
  if (cmd === "status") return statusCmd();
  console.error("usage: match-gold.mjs sizes | silver [--daily] | sample [--max N] [--if-empty] | proof | report [--date YYYY-MM-DD] | cost [--cases N | --strata S] [--per-call K] [--pages <file>...] | status"); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
