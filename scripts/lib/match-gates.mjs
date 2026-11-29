// Measurement and gates of My software matching (match schema 11, 12.1-12.6): the proof that a verdict may be shown as
// decisive. Pure: no file, no network, no model. scripts/match-build.mjs reads the files and writes the results.
//   gold and silver cases (data/match/gold/*.json, data/match/silver/*.json; shape in docs/schema.md)
//     -> evaluateCases: each case's raw verdict (W.matchVerdict without the stratum gate) against its label
//     -> strataTable: per stratum (verdict x scheme x identity strength x source) the gold cases, errors, precision, whether
//        99% is proven at 95% confidence, and the silver figures beside them (silver calibrates, it never proves)
//   gates (12.5): 1 any reference-implementation disagreement fails the build; 2 any gold failure fails the build; 3 a
//     stratum not proven publishes as "check" UNPROVEN; 4 not_affected without the 0.1% false-clear bar proven (gold and
//     three-source silver) publishes as "check"; 5 coverage down more than 2 points from the last build publishes and alerts.
import { matchVerdict, stratumOf, DECISIVE } from "./match-verdict.mjs";

export const V = 1;
export const PRECISION = 0.99, FALSE_CLEAR = 0.001, CONFIDENCE = 0.95, COVERAGE_DROP_PTS = 2;
export const EXPECT = ["affected", "not_affected", "fixed_in_build", "cant_tell"];
export const SET_ASIDE = ["source_wrong"];
const CVE = /^CVE-\d{4}-\d{4,}$/;
const arr = (x) => (Array.isArray(x) ? x : []);
const r4 = (x) => Math.round(x * 1e4) / 1e4;
const sortStr = (a, b) => (a < b ? -1 : a > b ? 1 : 0);

/* ---------- the proof: exact binomial, one-sided ---------- */

/** P(X <= e) for X ~ Binomial(n, p), summed in log space (n up to millions). */
export function binomCdf(n, e, p) {
  if (e >= n) return 1;
  if (p <= 0) return 1;
  if (p >= 1) return e >= n ? 1 : 0;
  let lt = n * Math.log1p(-p), sum = Math.exp(lt);   // k = 0
  for (let k = 1; k <= e; k++) { lt += Math.log((n - k + 1) / k) + Math.log(p) - Math.log1p(-p); sum += Math.exp(lt); }
  return Math.min(1, sum);
}
/** Proven that the error rate is at most `rate` at `confidence`: seeing at most `errors` errors in `n` cases would happen with
 *  probability at most 1 - confidence if the true rate were `rate`. 299 cases with no error, 473 with one and 628 with two
 *  prove 99% (schema 12.4); about 3,000 with no error prove a 0.1% false-clear rate. */
export function proven(n, errors, rate = 1 - PRECISION, confidence = CONFIDENCE) {
  return n > 0 && errors >= 0 && binomCdf(n, errors, rate) <= 1 - confidence + 1e-12;
}
/** The fewest cases that prove `rate` with `errors` errors. */
export function casesNeeded(errors, rate = 1 - PRECISION, confidence = CONFIDENCE) {
  let n = errors + 1; while (!proven(n, errors, rate, confidence)) n++; return n;
}

/* ---------- gold and silver case files ---------- */

const str = (x, n) => (typeof x === "string" && x.length <= n ? x : null);
/** One case -> its problems ([] when usable). */
export function caseProblems(c, kind = "gold") {
  const p = [];
  if (!c || typeof c !== "object") return ["not an object"];
  if (!str(c.id, 80) || !c.id) p.push("id");
  if (!CVE.test(c.cve || "")) p.push("cve");
  if (!c.item || typeof c.item !== "object" || !str(c.item.name || "", 200)) p.push("item");
  else if (c.item.version != null && !str(String(c.item.version), 100)) p.push("item.version");
  if (!c.product || typeof c.product !== "object" || !str(c.product.id, 300) || !["A", "B", "C", "AI", "fuzzy"].includes(c.product.strength)) p.push("product");
  if (!EXPECT.includes(c.expect)) p.push("expect");
  if (c.set_aside != null && (typeof c.set_aside !== "object" || !SET_ASIDE.includes(c.set_aside.reason) || !/^https:\/\/\S{3,500}$/.test(c.set_aside.ref || ""))) p.push("set_aside (reason source_wrong and the source's https page)");
  if (c.ranges != null && !Array.isArray(c.ranges)) p.push("ranges");
  if (kind === "silver" && (!Array.isArray(c.agree) || new Set(c.agree).size < 2)) p.push("agree (the sources that agree)");
  return p;
}
/** Case files ([{name, json}]) -> {cases (with kind and file), problems: [{file, id, problems}]}. A file's `kind` must be the
 *  folder's; duplicate ids keep the first. */
export function readCases(files, kind) {
  const cases = [], problems = [], seen = new Set();
  for (const f of arr(files)) {
    const j = f && f.json;
    if (!j || typeof j !== "object" || j.v !== V || !Array.isArray(j.cases)) { problems.push({ file: f && f.name, id: null, problems: ["not a case file (v 1, cases[])"] }); continue; }
    if (j.kind && j.kind !== kind) { problems.push({ file: f.name, id: null, problems: [`kind ${j.kind} in the ${kind} folder`] }); continue; }
    for (const c of j.cases) {
      const pr = caseProblems(c, kind);
      if (pr.length) { problems.push({ file: f.name, id: c && c.id, problems: pr }); continue; }
      const key = `${kind}:${c.id}`; if (seen.has(key)) { problems.push({ file: f.name, id: c.id, problems: ["duplicate id"] }); continue; }
      seen.add(key); cases.push({ ...c, kind, file: f.name });
    }
  }
  return { cases, problems };
}

/* ---------- evaluating cases ---------- */

/** The ctx a case is judged with: its own product resolution, the build's trust (12.3a, 12.3c), no stratum gate. */
export function caseCtx(c, trust = {}) {
  const p = c.product || {};
  return { product: { id: p.id, ids: arr(p.ids).length ? p.ids : [p.id], strength: p.strength, via: p.via || "", how: p.how || "", exact: p.exact, scheme: p.scheme || null,
    vendor_key: p.vendor_key || String(p.id).split(":")[0], ambiguous: p.ambiguous, release_unknown: p.release_unknown }, list: c.list, trust };
}
/** A verdict is right against its label when they match, or when both say "not affected" in different words: a fixed
 * build (fixed_in_build) is not affected, so fixed_in_build and not_affected answer each other. */
export function sameAnswer(verdict, expect) {
  if (verdict === expect) return true;
  const clear = (s) => s === "not_affected" || s === "fixed_in_build";
  return clear(verdict) && clear(expect);
}

/** Cases -> one result each: {id, kind, cve, expect, verdict (raw), stratum, ok (null when not decisive or labelled
 *  cant_tell or set aside), set_aside, reasons}. rangesFor(case) -> the range records the build has for the case (its
 *  frozen `ranges` when the build has none). */
export function evaluateCases(cases, { rangesFor = (c) => c.ranges || [], trust = {} } = {}) {
  const out = [];
  for (const c of arr(cases)) {
    const ranges = arr(rangesFor(c)), v = matchVerdict(c.item, c.cve, ranges, caseCtx(c, trust)), raw = v.raw_state || v.state;
    const decisive = DECISIVE.includes(raw), labelled = c.expect !== "cant_tell", aside = !!c.set_aside;
    out.push({ id: c.id, kind: c.kind, cve: c.cve, product: c.product.id, expect: c.expect, verdict: raw, published: v.state, stratum: decisive ? stratumOf(v, c.item, ranges) : null,
      ok: decisive && labelled && !aside ? sameAnswer(raw, c.expect) : null, set_aside: aside, reasons: v.reasons, no_ranges: !ranges.length, agree: arr(c.agree).length });
  }
  return out;
}

/** Results -> per stratum {gold_n, gold_errors, precision, proven, need, silver_n, silver_errors}. */
export function strataTable(results) {
  const t = {};
  for (const r of arr(results)) {
    if (!r.stratum || r.ok === null) continue;
    const s = t[r.stratum] || (t[r.stratum] = { gold_n: 0, gold_errors: 0, silver_n: 0, silver_errors: 0 });
    if (r.kind === "gold") { s.gold_n++; if (!r.ok) s.gold_errors++; } else { s.silver_n++; if (!r.ok) s.silver_errors++; }
  }
  for (const s of Object.values(t)) {
    s.precision = s.gold_n ? r4((s.gold_n - s.gold_errors) / s.gold_n) : null;
    s.proven = proven(s.gold_n, s.gold_errors);
    s.need = s.proven ? 0 : Math.max(0, casesNeeded(s.gold_errors) - s.gold_n);
    s.silver_precision = s.silver_n ? r4((s.silver_n - s.silver_errors) / s.silver_n) : null;
  }
  return Object.fromEntries(Object.entries(t).sort((a, b) => sortStr(a[0], b[0])));
}
/** 12.1 false clears: not_affected verdicts on gold cases and on silver cases where three sources agree. */
export function falseClear(results) {
  let n = 0, errors = 0;
  for (const r of arr(results)) {
    if (r.verdict !== "not_affected" || r.ok === null) continue;
    if (r.kind === "silver" && r.agree < 3) continue;
    n++; if (r.expect === "affected") errors++;
  }
  return { n, errors, rate: n ? r4(errors / n) : null, proven: proven(n, errors, FALSE_CLEAR), need: proven(n, errors, FALSE_CLEAR) ? 0 : Math.max(0, casesNeeded(errors, FALSE_CLEAR) - n) };
}

/* ---------- gate 1: the version schemes against their reference implementations (12.3b) ---------- */

/** vcmp(a, b, scheme) vs each reference: the committed vectors of each scheme's own tool ([{scheme, pairs: [[a, b, want]]}])
 *  and, for every scheme with a reference function, the corpus's own distinct versions sorted by the reference and compared
 *  with their neighbours. -> {pairs, disagreements: [{scheme, a, b, want, got, from}]} */
export function referenceCheck(vcmp, { vectors = [], ref = {}, versions = {} } = {}) {
  const bad = []; let pairs = 0;
  for (const f of arr(vectors)) for (const [a, b, want] of arr(f && f.pairs)) { pairs++; const got = vcmp(a, b, f.scheme); if (got !== want) bad.push({ scheme: f.scheme, a, b, want, got, from: "tool" }); }
  for (const [s, list] of Object.entries(versions || {})) {
    const fn = ref[s]; if (typeof fn !== "function") continue;
    const ok = [...new Set(arr(list))].filter((x) => typeof x === "string" && x.trim() && fn(x, x) === 0);
    ok.sort((a, b) => fn(a, b) || sortStr(a, b));
    for (let i = 0; i + 1 < ok.length; i++) { pairs++; const a = ok[i], b = ok[i + 1], want = fn(a, b), got = vcmp(a, b, s); if (got !== want) bad.push({ scheme: s, a, b, want, got, from: "corpus" }); }
  }
  return { pairs, disagreements: bad };
}

/* ---------- 11: the ground truth test (NVD's verdict against the other sources') ---------- */

/** The versions to test around a range's bounds: each bound, and one step below and above it (the last number -1 / +1). */
export function boundVersions(ranges, max = 12) {
  const out = new Set();
  const step = (v, d) => { const m = /^(.*?)(\d+)(\D*)$/.exec(v); if (!m) return null; const n = Number(m[2]) + d; return n < 0 ? null : `${m[1]}${n}${m[3]}`; };
  for (const r of arr(ranges)) for (const b of [r.intro, r.fixed, r.last, ...arr(r.exact).slice(0, 3)]) {
    if (!b || typeof b !== "string" || b.length > 40) continue;
    out.add(b); for (const d of [-1, 1]) { const s = step(b, d); if (s) out.add(s); }
    if (out.size >= max) break;
  }
  return [...out].slice(0, max);
}
/** One CVE's ranges for one product -> comparisons of NVD's verdict (truth) with the verdict from every other source. */
export function groundTruth(cve, productId, ranges, { scheme = null } = {}) {
  const nvd = arr(ranges).filter((r) => r.src === "nvd"), other = arr(ranges).filter((r) => r.src !== "nvd" && r.src !== "kev");
  if (!nvd.length || !other.length) return [];
  const ctx = { product: { id: productId, strength: "A", exact: true, via: "cpe", scheme } };
  return boundVersions(nvd).map((v) => {
    const item = { name: productId, version: v }, t = matchVerdict(item, cve, nvd, ctx), o = matchVerdict(item, cve, other, ctx);
    return { cve, product: productId, version: v, truth: t.raw_state || t.state, got: o.raw_state || o.state, reasons: o.state === "check" ? o.reasons : [] };
  });
}
/** Ground-truth comparisons -> the report of section 11. */
export function groundTruthReport(rows) {
  const r = { cves: new Set(), versions: 0, compared: 0, agree: 0, false_not_affected: 0, false_affected: 0, check: 0, check_by_reason: {}, examples: [] };
  for (const x of arr(rows)) {
    r.cves.add(x.cve); r.versions++;
    if (!DECISIVE.includes(x.truth)) continue;
    r.compared++;
    if (x.got === "check") { r.check++; for (const c of arr(x.reasons)) r.check_by_reason[c] = (r.check_by_reason[c] || 0) + 1; continue; }
    if (x.got === x.truth) r.agree++;
    else if (x.got === "not_affected" && x.truth === "affected") { r.false_not_affected++; if (r.examples.length < 20) r.examples.push(x); }
    else if (x.got === "affected" && x.truth === "not_affected") r.false_affected++;
  }
  const decided = r.compared - r.check;
  return { cves: r.cves.size, versions: r.versions, compared: r.compared, agree: r.agree, agree_pct: decided ? r4(r.agree / decided) : null, false_not_affected: r.false_not_affected,
    false_affected: r.false_affected, check: r.check, check_pct: r.compared ? r4(r.check / r.compared) : null, check_by_reason: Object.fromEntries(Object.entries(r.check_by_reason).sort((a, b) => b[1] - a[1])), false_clear_examples: r.examples };
}

/* ---------- coverage (11, 12.1) ---------- */

/** Verdict results ({verdict (raw), published, reasons}) -> decisive shares before and after the gates, checks by reason. */
export function coverageOf(results) {
  let n = 0, raw = 0, pub = 0; const by = {};
  for (const r of arr(results)) {
    n++; if (DECISIVE.includes(r.verdict)) raw++; if (DECISIVE.includes(r.published)) pub++;
    if (r.published === "check") for (const c of arr(r.reasons)) by[c] = (by[c] || 0) + 1;
  }
  return { verdicts: n, raw_decisive_pct: n ? Math.round((raw / n) * 1e4) / 100 : null, published_decisive_pct: n ? Math.round((pub / n) * 1e4) / 100 : null, check_by_reason: Object.fromEntries(Object.entries(by).sort((a, b) => b[1] - a[1])) };
}
/** Gate 5: tracked coverage figures (percent) that fell by more than COVERAGE_DROP_PTS points since the last build. */
export function coverageDrops(prev, cur, pts = COVERAGE_DROP_PTS) {
  const out = [];
  const flat = (o, pre = "", acc = {}) => { for (const [k, v] of Object.entries(o || {})) { if (typeof v === "number" && /_pct$/.test(k)) acc[pre + k] = v; else if (v && typeof v === "object" && !Array.isArray(v)) flat(v, `${pre}${k}.`, acc); } return acc; };
  const a = flat(prev), b = flat(cur);
  for (const [k, v] of Object.entries(b)) if (typeof a[k] === "number" && a[k] - v > pts) out.push({ figure: k, was: a[k], now: v, fell: r4(a[k] - v) });
  return out;
}

/* ---------- the gates ---------- */

/** Everything measured -> the gates of 12.5 and what may be published:
 *  {ok (publish), gates: [{gate, ok, ...}], strata (the published table: proven strata only decide), clear_ok, alerts}. */
export function applyGates({ reference = { pairs: 0, disagreements: [] }, results = [], prevCoverage = null, coverage = {} } = {}) {
  const gold = arr(results).filter((r) => r.kind === "gold");
  const failures = gold.filter((r) => r.ok === false);
  const strata = strataTable(results), fc = falseClear(results), drops = coverageDrops(prevCoverage, coverage);
  const g = [
    { gate: 1, name: "reference implementations agree (12.3b)", ok: reference.disagreements.length === 0, pairs: reference.pairs, disagreements: reference.disagreements.slice(0, 50), count: reference.disagreements.length },
    { gate: 2, name: "no gold case fails (12.4)", ok: failures.length === 0, gold_cases: gold.length, failures: failures.slice(0, 50).map((r) => ({ id: r.id, cve: r.cve, product: r.product, expect: r.expect, verdict: r.verdict, stratum: r.stratum })), count: failures.length },
    { gate: 3, name: "each stratum proven at 99% with 95% confidence, else check UNPROVEN", ok: true, proven: Object.keys(strata).filter((k) => strata[k].proven), unproven: Object.keys(strata).filter((k) => !strata[k].proven) },
    { gate: 4, name: "false clears proven at most 0.1%, else every not_affected is check", ok: true, clear_ok: fc.proven, ...fc },
    { gate: 5, name: "coverage not down more than 2 points since the last build (publishes, alerts)", ok: drops.length === 0, drops },
  ];
  return { ok: g[0].ok && g[1].ok, gates: g, strata, clear_ok: fc.proven, alerts: drops.length ? [{ id: "match-coverage", text: `coverage fell more than ${COVERAGE_DROP_PTS} points: ${drops.map((d) => `${d.figure} ${d.was} -> ${d.now}`).join("; ")}` }] : [] };
}
/** The strata table the verdict function reads (ctx.strata): proven strata with their precision and sample size (12.6). */
export function publishedStrata(strata) {
  const out = {};
  for (const [k, s] of Object.entries(strata || {})) out[k] = { proven: !!s.proven, precision: s.precision, n: s.gold_n };
  return out;
}

/* ---------- the pipeline check (scripts/pipecheck.mjs) ---------- */

/** data/match/meta.json -> pipeline-check problems: a refused build (gate 1 or 2) and a coverage drop (gate 5). */
export function matchBuildProblems(meta) {
  const out = [];
  if (!meta || typeof meta !== "object") return out;
  const f = meta.last_failure;
  if (f && f.at && (!meta.built_at || f.at > meta.built_at)) out.push({ id: "match-gates", level: "warn", threshold_min: 0,
    text: `the My software match build was refused at ${String(f.at).slice(0, 16).replace("T", " ")} UTC (${arr(f.failed).join("; ") || f.error || "error"}); the last good lookup is kept` });
  for (const a of arr(meta.alerts)) out.push({ id: a.id || "match-coverage", level: "warn", threshold_min: 0, text: `My software matching: ${a.text}` });
  return out;
}
