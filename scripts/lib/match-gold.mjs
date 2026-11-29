// The proof of 99% for My software matching (match schema 11, 12.4 and 13): the silver set, the gold set, the sample-size
// arithmetic and the gold gate. Pure logic, no model call, no network and no file access here: scripts/match-gold.mjs reads
// the corpus and writes the files, scripts/match-desk.mjs runs the two labellers (job match-gold), scripts/match-review.mjs
// writes and reads the owner's review packet (scripts/lib/match-review.mjs).
//   silver  a verdict where three independent sources agree: the CVE record's assigner (cna), NVD (nvd) and the vendor's
//           own CSAF advisory or OSV (csaf, osv). No AI. Used to calibrate and for the 0.1% false-clear bar, never to prove a
//           stratum on its own (12.4: agreement cases are the easy ones).
//   gold    a stratified sample of CyberView's decisive verdicts, each labelled from the vendor's own advisory by two
//           independent model runs (different prompts, one Sonnet and one Opus) that are never shown the verdict under test;
//           agreement is the label; disagreements and a fixed 5% sample of agreed cases go to the owner, whose answer wins
//           and measures the labellers. Public CVE data and advisories only, never a visitor's list.
// The verdict engine (W.matchVerdict and stratumOf, re-exported by scripts/lib/match-verdict.mjs) is passed in by the
// caller as `mv = { matchVerdict, stratumOf }`; itemFor and ctxFor are the one place that builds its input.
import { createHash } from "node:crypto";
import { W } from "./products.mjs";
import { quoteOnPage, normQuote, QUOTE_MAX } from "./match-desk.mjs";

export const V = 1;
export const DECISIVE = ["affected", "not_affected", "fixed_in_build"];
export const ANSWERS = ["affected", "not_affected", "cant_tell"];
export const LABELLED = new Set(["agreed", "disputed", "checked"]);
const txt = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const sha = (s) => createHash("sha256").update(String(s)).digest("hex");
const arr = (a) => (Array.isArray(a) ? a : []);

/* ================= sample sizes (12.1, 12.4) ================= */
// Lanczos approximation of ln Γ(x) (g = 7, n = 9), accurate to about 15 digits for x > 0.
const LZ = [0.99999999999980993, 676.5203681218851, -1259.1392167224028, 771.32342877765313, -176.61502916214059, 12.507343278686905, -0.13857109526572012, 9.9843695780195716e-6, 1.5056327351493116e-7];
export function lgamma(x) {
  if (x < 0.5) return Math.log(Math.PI / Math.sin(Math.PI * x)) - lgamma(1 - x);
  x -= 1; let a = LZ[0]; const t = x + 7.5;
  for (let i = 1; i < 9; i++) a += LZ[i] / (x + i);
  return 0.5 * Math.log(2 * Math.PI) + (x + 0.5) * Math.log(t) - t + Math.log(a);
}
const lchoose = (n, k) => lgamma(n + 1) - lgamma(k + 1) - lgamma(n - k + 1);
/** Pure: P(X <= k) for X ~ Binomial(n, p), summed in log space (n in the tens of thousands is fine). */
export function binomCdf(k, n, p) {
  if (k < 0) return 0;
  if (k >= n || p <= 0) return 1;
  if (p >= 1) return 0;
  let s = 0; const lp = Math.log(p), lq = Math.log1p(-p);
  for (let i = 0; i <= k; i++) s += Math.exp(lchoose(n, i) + i * lp + (n - i) * lq);
  return Math.min(1, s);
}
/** Pure: the smallest number of checked cases that proves an error rate of at most 1 - precision at the given confidence when
 *  at most `errors` of them are wrong (exact binomial, the one-sided Clopper-Pearson bound): the n with
 *  P(X <= errors | n, 1 - precision) <= 1 - confidence. 99% at 95%: 299 with no error, 473 with one, 628 with two; the 0.1%
 *  false-clear bar (precision 0.999): 2,995 with no error. */
export function samplesNeeded(errors = 0, { precision = 0.99, confidence = 0.95 } = {}) {
  const p = 1 - precision, alpha = 1 - confidence, e = Math.max(0, Math.floor(Number(errors) || 0));
  if (!(p > 0 && p < 1) || !(alpha > 0 && alpha < 1)) throw new Error("samplesNeeded: precision and confidence must be between 0 and 1");
  let lo = e + 1, hi = lo;
  while (binomCdf(e, hi, p) > alpha) { lo = hi; hi *= 2; if (hi > 1e8) throw new Error("samplesNeeded: no n up to 1e8"); }
  if (binomCdf(e, lo, p) <= alpha) return lo;
  while (hi - lo > 1) { const mid = Math.floor((lo + hi) / 2); if (binomCdf(e, mid, p) <= alpha) hi = mid; else lo = mid; }
  return hi;
}
/** Pure: the one-sided upper confidence bound on the error rate after `errors` wrong in `n` checked (Clopper-Pearson), by
 *  bisection: the p with P(X <= errors | n, p) = 1 - confidence. 1 when nothing was checked. */
export function errorUpper(n, errors, confidence = 0.95) {
  n = Math.floor(Number(n) || 0); errors = Math.floor(Number(errors) || 0);
  if (n <= 0 || errors >= n) return 1;
  const alpha = 1 - confidence; let lo = 0, hi = 1;
  for (let i = 0; i < 200 && hi - lo > 1e-12; i++) { const mid = (lo + hi) / 2; if (binomCdf(errors, n, mid) > alpha) lo = mid; else hi = mid; }
  return hi;
}
/** Pure: is a precision of at least `precision` proven at `confidence` by n checked cases with `errors` wrong? */
export function proven(n, errors, { precision = 0.99, confidence = 0.95 } = {}) { return n > 0 && errorUpper(n, errors, confidence) <= 1 - precision + 1e-12; }
/** Pure: the sizes the schema states, computed (12.4). */
export function sampleSizes({ precision = 0.99, confidence = 0.95, falseClear = 0.001 } = {}) {
  return { per_verdict: [0, 1, 2].map((e) => ({ errors: e, cases: samplesNeeded(e, { precision, confidence }) })), false_clear: { errors: 0, cases: samplesNeeded(0, { precision: 1 - falseClear, confidence }) }, precision, confidence, false_clear_rate: falseClear };
}

/* ================= cases ================= */
/** Pure: a case id: the CVE, then 10 hex of the SHA-1 of the product id and the version under test. */
export const caseId = (cve, productId, version) => `${cve}/${createHash("sha1").update(`${productId}|${version}`).digest("hex").slice(0, 10)}`;
/** Pure: the shard a case is stored in (the CVE's year): data/match/{gold,silver}/<year>.json. */
export const caseShard = (id) => { const y = String(id || "").split("-")[1] || ""; return /^\d{4}$/.test(y) ? y : "_"; };
/** Pure: is a case in the fixed 5% random sample of agreed cases the owner checks? Decided by the hash of its id, so it never
 *  changes and cannot be chosen. */
export function inSample(id, pct = 5) { return parseInt(sha(`match-gold-sample|${id}`).slice(0, 8), 16) % 10000 < Math.round(Number(pct) * 100); }

/* ================= versions under test (11: just below, at and just above every bound) ================= */
const VERSIONISH = /^[A-Za-z0-9][A-Za-z0-9._+~:^-]{0,63}$/;
/** Pure: a version with its last run of digits moved by d, or null (no digits, below zero). A zero-padded run keeps its
 *  width ("09" - 1 = "08", Cisco's "02.01.00"); any other run is written plainly ("10" - 1 = "9": semver refuses "09"). */
export function bumpVersion(v, d) {
  const s = String(v == null ? "" : v), m = /(\d+)(?!.*\d)/.exec(s);
  if (!m || m[1].length > 15) return null;
  const x = Number(m[1]) + d;
  if (x < 0 || !Number.isSafeInteger(x)) return null;
  const t = m[1].length > 1 && m[1][0] === "0" ? String(x).padStart(m[1].length, "0") : String(x);
  return s.slice(0, m.index) + t + s.slice(m.index + m[1].length);
}
/** Pure: every bound the ranges state (first affected, first fixed, last affected, listed versions), in order, once each;
 *  only strings that are a version (no spaces, no words such as "Prior to V6.3 SP1"). */
export function boundsOf(ranges) {
  const out = [];
  for (const r of arr(ranges)) for (const b of [r && r.intro, r && r.fixed, r && r.last, ...arr(r && r.exact)]) { const s = String(b == null ? "" : b).trim(); if (s && VERSIONISH.test(s) && !out.includes(s)) out.push(s); }
  return out;
}
/** Pure: the versions under test for a set of ranges: each bound, the version just below it and just above it. */
export function probeVersions(ranges, max = 12) {
  const out = [];
  for (const b of boundsOf(ranges)) for (const v of [bumpVersion(b, -1), b, bumpVersion(b, 1)]) if (v && VERSIONISH.test(v) && !out.includes(v)) out.push(v);
  return out.slice(0, Math.max(0, max));
}

/* ================= silver (three sources agree; no AI) ================= */
export const SILVER_SOURCES = ["cna", "nvd", "csaf", "osv"];
// a range with a condition a bare version cannot meet (platform, edition, update, target, module, required product,
// distribution build), an open or all-versions range, a text-parsed range, backports inside it, or an incomplete source
const conditional = (r) => arr(r.platforms).length || arr(r.editions).length || r.update || r.target_sw || r.target_hw || arr(r.modules).length || arr(r.requires).length || r.distro
  || r.text_parsed || r.open || r.all_versions || arr(r.changes).length || (r.product_ref && (r.product_ref.cut || r.product_ref.unknown_rows > 0));
/** Pure: one source's answer for one version from its ranges for one product: "in" (inside a stated affected range), "out"
 *  (outside every stated affected range, or inside a stated unaffected one) or null when the source cannot say it plainly
 *  (no ranges, a condition, an open or all-versions range, a text pattern, an unorderable or unknown-scheme comparison, a
 *  listed-versions-only source mixed with ranges (8.2 step 4), an incomplete list, or its own affected and unaffected
 *  statements both covering the version). Stricter than the verdict code on purpose: silver is only what three sources state
 *  plainly. Uses the browser's own W.evalRange and W.inRange. */
export function sourceAnswer(ranges, version) {
  const rs = arr(ranges).filter((r) => r && (r.status === "affected" || r.status === "unaffected"));
  if (!rs.length || rs.some(conditional)) return null;
  for (const r of rs) for (const e of arr(r.exact)) if (!VERSIONISH.test(String(e))) return null;
  const aff = rs.filter((r) => r.status === "affected"), una = rs.filter((r) => r.status === "unaffected");
  const bounded = aff.some((r) => r.intro || r.fixed || r.last);
  let inAff = false, inUna = false;
  for (const r of aff) {
    const e = W.evalRange(version, r);
    if (!e || e.result === null || e.reasons.length || e.result === "fixed_in_build") return null;
    const listOnly = !r.intro && !r.fixed && !r.last && arr(r.exact).length;
    if (e.result === "out" && listOnly && bounded) return null;   // a listed version among ranges: not equal says nothing (8.2 step 4)
    if (e.result === "in") inAff = true;
  }
  for (const r of una) { const m = W.inRange(version, r); if (m === null) return null; if (m) inUna = true; }
  if (inAff && inUna) return null;
  if (inAff) return "in";
  if (aff.length || inUna) return "out";
  return null;
}
/** Pure: the silver answers for one product's ranges: [{version, expected, answers: {cna, nvd, csaf?, osv?}}] for every
 *  version under test where the assigner, NVD and the vendor's own source (each of CSAF and OSV that has ranges) all answer,
 *  and all the same. "in" -> expected "affected", "out" -> "not_affected". */
export function silverVersions(ranges, { max = 12 } = {}) {
  const by = {}; for (const r of arr(ranges)) if (r && SILVER_SOURCES.includes(r.src)) (by[r.src] ||= []).push(r);
  const vendor = ["csaf", "osv"].filter((s) => by[s] && by[s].length);
  if (!by.cna || !by.nvd || !vendor.length) return [];
  const used = ["cna", "nvd", ...vendor], out = [];
  for (const v of probeVersions(used.flatMap((s) => by[s]), max)) {
    const answers = {}; for (const s of used) answers[s] = sourceAnswer(by[s], v);
    const vals = Object.values(answers);
    if (vals.some((x) => x === null) || new Set(vals).size !== 1) continue;
    out.push({ version: v, expected: vals[0] === "in" ? "affected" : "not_affected", answers });
  }
  return out;
}

/* ================= products and the verdict engine ================= */
const RANK = { A: 0, B: 1, AI: 2, C: 3 };
/** Pure: a CVE's range records grouped by the product they resolve to. idFor(product_ref) -> {id, strength} | null (the
 *  dictionary's resolution). Each group: {id, strength (the strongest), ranges, names: [{vendor, product}] as the CVE
 *  record's assigner, then CISA, write them}. Records that resolve to nothing are left out. */
export function groupByProduct(records, idFor) {
  const by = new Map();
  for (const r of arr(records)) {
    const x = r && idFor(r.product_ref); if (!x || !x.id) continue;
    let g = by.get(x.id); if (!g) { g = { id: x.id, strength: x.strength || "C", ranges: [], names: [] }; by.set(x.id, g); }
    if ((RANK[x.strength] ?? 9) < (RANK[g.strength] ?? 9)) g.strength = x.strength;
    g.ranges.push(r);
    const pr = r.product_ref || {};
    if ((r.src === "cna" || r.src === "adp") && (pr.vendor || pr.product)) { const n = { vendor: txt(pr.vendor, 80), product: txt(pr.product || pr.package, 120), src: r.src }; if (!g.names.some((y) => y.vendor === n.vendor && y.product === n.product)) g.names.push(n); }
  }
  for (const g of by.values()) g.names.sort((a, b) => (a.src === b.src ? 0 : a.src === "cna" ? -1 : 1));
  return [...by.values()];
}
/** Pure: the item the verdict engine is asked about (schema 6.1's item record), built from a case: the product as the CVE
 *  record writes it, already resolved to `product_id` with `strength` (a list line would be resolved the same way). */
export function itemFor(c) {
  return { line: 0, raw: txt(`${c.vendor || ""} ${c.product || ""} ${c.version || ""}`, 300), vendor: c.vendor || "", name: c.product || "", version: c.version || "", purl: null, cpe: null, ecosystem: null,
    arch: null, platform: null, edition: null, distro: null, count: 1, product: { id: c.product_id, strength: c.strength || "C" } };
}
/** Pure: the context the verdict engine is given for a case (the resolved product, 6.3). */
export const ctxFor = (c) => ({ product: { id: c.product_id, strength: c.strength || "C", how: "gold/silver case" }, products: [c.product_id] });
/** The verdict and stratum for a case from the engine: { verdict, stratum, confidence, reasons }. Never throws: an engine
 *  error is the verdict "check" with the reason ENGINE_ERROR (a case that cannot be judged proves nothing). */
export function verdictOf(mv, c, ranges) {
  try {
    const v = mv.matchVerdict(itemFor(c), c.cve, ranges, ctxFor(c)) || {};
    const state = DECISIVE.includes(v.state) ? v.state : "check";
    return { verdict: state, stratum: state === "check" ? null : String(mv.stratumOf(v, itemFor(c), ranges) || ""), confidence: v.confidence || null, reasons: arr(v.reason ? [v.reason] : v.reasons).slice(0, 8) };
  } catch { return { verdict: "check", stratum: null, confidence: null, reasons: ["ENGINE_ERROR"] }; }
}
/** Pure: is CyberView's verdict right against the expected one? A fixed build and "not affected" both mean the version is
 *  not vulnerable. null when the verdict is not decisive (check proves nothing either way). */
export function rightVerdict(verdict, expected) {
  if (!DECISIVE.includes(verdict)) return null;
  if (expected === "affected") return verdict === "affected";
  if (expected === "not_affected") return verdict === "not_affected" || verdict === "fixed_in_build";
  return null;
}

/* ================= sampling ================= */
/** Pure: the gold candidates for one product of one CVE: every version under test whose verdict is decisive, with its
 *  stratum. group: groupByProduct's group; it needs a name as the record writes it (the case shows it to the owner). */
export function goldCandidates(cve, group, mv, { max = 12 } = {}) {
  const name = arr(group && group.names)[0]; if (!name) return [];
  const out = [];
  for (const version of probeVersions(group.ranges, max)) {
    const c = { cve, vendor: name.vendor, product: name.product, product_id: group.id, strength: group.strength, version };
    const v = verdictOf(mv, c, group.ranges);
    if (v.verdict === "check" || !v.stratum) continue;
    out.push({ ...c, case_id: caseId(cve, group.id, version), verdict: v.verdict, stratum: v.stratum });
  }
  return out;
}
/** Pure: a stratified sample: per stratum, candidates in the order of the hash of their id (with `seed`), at most
 *  `perStratum` per stratum (a number, or a function of the stratum: a stratum with errors needs more, samplesNeeded) counting
 *  the cases already held (`have`: Map stratum -> count) and at most `perCve` per CVE in a stratum, never a case already taken. -> the chosen candidates, strata with the fewest held first. */
export function pickStratified(cands, { perStratum = samplesNeeded(0), perCve = 2, have = new Map(), taken = new Set(), seed = "gold", max = Infinity } = {}) {
  const by = new Map();
  for (const c of arr(cands)) { if (!c || !c.stratum || taken.has(c.case_id)) continue; (by.get(c.stratum) || by.set(c.stratum, []).get(c.stratum)).push(c); }
  const out = [], strata = [...by.keys()].sort((a, b) => (have.get(a) || 0) - (have.get(b) || 0) || (a < b ? -1 : a > b ? 1 : 0));
  for (const s of strata) {
    const list = by.get(s).map((c) => ({ c, h: sha(`${seed}|${c.case_id}`) })).sort((a, b) => (a.h < b.h ? -1 : 1)), perC = new Map(), seen = new Set();
    let n = have.get(s) || 0; const cap = typeof perStratum === "function" ? perStratum(s) : perStratum;
    for (const { c } of list) {
      if (n >= cap || out.length >= max) break;
      if (seen.has(c.case_id) || (perC.get(c.cve) || 0) >= perCve) continue;
      seen.add(c.case_id); perC.set(c.cve, (perC.get(c.cve) || 0) + 1); out.push(c); n++;
    }
  }
  return out;
}
/** Pure: a bounded keeper of candidates for a corpus-wide scan: per stratum only the `k` with the smallest hash of
 *  `${seed}|case_id` (the same order pickStratified uses), so a scan of every CVE holds a few thousand candidates, not
 *  millions. -> { add(c), list() } */
export function reservoir(k, seed = "gold") {
  const by = new Map();
  return {
    add(c) {
      if (!c || !c.stratum) return;
      const h = sha(`${seed}|${c.case_id}`); let l = by.get(c.stratum); if (!l) { l = []; by.set(c.stratum, l); }
      if (l.length >= k && h >= l[l.length - 1].h) return;
      if (l.some((x) => x.c.case_id === c.case_id)) return;
      let i = l.length; while (i > 0 && l[i - 1].h > h) i--;
      l.splice(i, 0, { h, c }); if (l.length > k) l.pop();
    },
    list() { return [...by.values()].flatMap((l) => l.map((x) => x.c)); },
  };
}
/** Pure: a new gold case from a candidate (status queued). The verdict under test is kept for the gate and never shown to a
 *  labeller or put in the owner's packet. */
export function newGoldCase(c, at, { samplePct = 5 } = {}) {
  return { v: V, case_id: c.case_id, cve: c.cve, vendor: txt(c.vendor, 80), product: txt(c.product, 120), product_id: c.product_id, strength: c.strength || "C", version: txt(c.version, 64),
    verdict_under_test: c.verdict, stratum: c.stratum, sampled_at: at, status: "queued", advisory: null, page: null, labels: [], label: null, verdict_expected: null,
    sample: inSample(c.case_id, samplePct), why: null, packet: null, owner: null, source_page: null, tries: 0, next_at: null, code: null };
}

/* ================= the labellers' answers ================= */
/** Pure: check one labeller's reply against the page it was given (the cut text). Shape {"answers":[{"n","answer","quote"}]},
 *  one answer for every version. A decisive answer needs a quote of at most 160 characters found word for word on the page;
 *  without one it becomes "cant_tell" with a code (a labeller that cannot show the deciding line cannot decide).
 *  -> { bad: code | null, labels: [{n, answer, quote, code}] } */
export function checkLabels(reply, { versions, page }) {
  const list = reply && Array.isArray(reply.answers) ? reply.answers : null, n = arr(versions).length;
  if (!list) return { bad: "shape", labels: [] };
  const by = new Map();
  for (const a of list) {
    if (!a || !Number.isInteger(a.n) || a.n < 0 || a.n >= n || by.has(a.n)) return { bad: "indexes", labels: [] };
    const answer = ANSWERS.includes(a.answer) ? a.answer : null, quote = txt(a.quote, 400);
    if (!answer) { by.set(a.n, { n: a.n, answer: "cant_tell", quote: "", code: "bad-answer" }); continue; }
    if (answer === "cant_tell") { by.set(a.n, { n: a.n, answer, quote: quote && quote.length <= QUOTE_MAX && quoteOnPage(quote, page) ? normQuote(quote) : "", code: null }); continue; }
    const code = !quote ? "no-quote" : quote.length > QUOTE_MAX ? "quote-too-long" : !quoteOnPage(quote, page) ? "quote-not-on-page" : null;
    by.set(a.n, code ? { n: a.n, answer: "cant_tell", quote: "", code } : { n: a.n, answer, quote: normQuote(quote), code: null });
  }
  if (by.size !== n) return { bad: "missing", labels: [] };
  return { bad: null, labels: [...by.values()].sort((a, b) => a.n - b.n) };
}
/** Pure: the two labellers' answers -> "agreed" (the same decisive answer), "cant-tell" (both cannot tell: set aside) or
 *  "disputed" (anything else: the owner decides). */
export function decide(a, b) {
  if (a === b) return a === "cant_tell" ? "cant-tell" : "agreed";
  return "disputed";
}
/** Pure: a case after both labellers answered. l1, l2: {answer, quote, code, role, model, call, at}. */
export function settleCase(c, l1, l2, { advisory, page, at }) {
  const status = decide(l1.answer, l2.answer), label = status === "agreed" ? l1.answer : null;
  const why = status === "disputed" ? "disagreement" : status === "agreed" && c.sample ? "sample" : null;
  return { ...c, advisory, page, labels: [{ n: 1, ...l1 }, { n: 2, ...l2 }], status, label, verdict_expected: label, why, labelled_at: at, tries: 0, next_at: null, code: null };
}
/** Pure: does a case wait for the owner? A disagreement, or an agreed case in the 5% sample, with no answer from the owner. */
export const needsOwner = (c) => !!c && !c.owner && (c.status === "disputed" || (c.status === "agreed" && c.sample === true));

/* ================= the labellers' accuracy and the label that counts ================= */
const ownerLabel = (c) => (c && c.owner && (c.owner.answer === "affected" || c.owner.answer === "not_affected") ? c.owner.answer : null);
const pct = (a, b) => (b ? Math.round((a / b) * 1e4) / 1e4 : null);
/** Pure: the labellers' accuracy on the person-checked cases (12.4). The sample (agreed cases in the fixed 5% sample the owner
 *  answered) measures the agreed label, which is what counts as gold: AI labels count only while its accuracy is at least
 *  `precision` on at least `minChecked` checked cases. Each labeller's accuracy on every person-checked case (disagreements
 *  included, where one of them is wrong by definition) is reported beside it. */
export function labellerAccuracy(cases, { minChecked = 20, precision = 0.99 } = {}) {
  const sample = { checked: 0, right: 0 }, by = { 1: { checked: 0, right: 0 }, 2: { checked: 0, right: 0 } }, disputed = { checked: 0, l1_right: 0, l2_right: 0 };
  for (const c of arr(cases)) {
    const o = ownerLabel(c); if (!o) continue;
    const l = arr(c.labels);
    for (const k of [1, 2]) { const x = l.find((y) => y.n === k); if (x) { by[k].checked++; if (x.answer === o) by[k].right++; } }
    const was = c.owner.was;
    if (was === "agreed" && c.sample && c.label) { sample.checked++; if (c.label === o) sample.right++; }
    else if (was === "disputed") { disputed.checked++; const a = l.find((y) => y.n === 1), b = l.find((y) => y.n === 2); if (a && a.answer === o) disputed.l1_right++; if (b && b.answer === o) disputed.l2_right++; }
  }
  const acc = pct(sample.right, sample.checked), ok = sample.checked >= minChecked && acc !== null && acc >= precision;
  return { sample: { ...sample, accuracy: acc }, by_labeller: { 1: { ...by[1], accuracy: pct(by[1].right, by[1].checked) }, 2: { ...by[2], accuracy: pct(by[2].right, by[2].checked) } }, disputed, min_checked: minChecked, precision,
    ai_ok: ok, why: ok ? "the agreed AI labels are right often enough on the owner's sample" : sample.checked < minChecked ? `only ${sample.checked} of the ${minChecked} sample cases the owner must check first are checked` : `agreed AI labels right in ${(acc * 100).toFixed(1)}% of the owner's sample, under ${precision * 100}%` };
}
/** Pure: the label a case counts with as gold, or null: the owner's answer (affected / not affected) always; an agreed AI
 *  label only while the labellers are proven (`aiOk`); a case set aside (source wrong, can't tell) never. */
export function goldLabel(c, aiOk) {
  if (!c || c.status === "set-aside" || c.status === "cant-tell") return null;
  const o = ownerLabel(c); if (o) return { label: o, by: "owner" };
  if (c.status === "agreed" && c.label && aiOk) return { label: c.label, by: "ai" };
  return null;
}

/* ================= the gate and the proof (12.4, 12.5) ================= */
/** Pure: every counted gold and silver case judged again by the current verdict code. verdictFor(c) -> {verdict, stratum}.
 *  -> { results: [{kind, case_id, stratum, verdict, expected, ok}], failed: [gold cases whose decisive verdict is wrong],
 *  counts } A failed gold case blocks the build (12.4) until it is fixed or the owner shows the source is wrong. */
export function judge({ gold = [], silver = [], aiOk = false, verdictFor }) {
  const results = [], failed = [], counts = { gold: 0, gold_check: 0, gold_failed: 0, silver: 0, silver_check: 0, silver_wrong: 0, not_counted: 0 };
  for (const c of arr(gold)) {
    const g = goldLabel(c, aiOk); if (!g) { counts.not_counted++; continue; }
    const v = verdictFor(c), ok = rightVerdict(v.verdict, g.label);
    if (ok === null) { counts.gold_check++; continue; }
    counts.gold++;
    results.push({ kind: "gold", by: g.by, case_id: c.case_id, stratum: v.stratum, verdict: v.verdict, expected: g.label, ok });
    if (!ok) { counts.gold_failed++; failed.push({ case_id: c.case_id, cve: c.cve, product_id: c.product_id, version: c.version, expected: g.label, verdict: v.verdict, stratum: v.stratum, labelled_by: g.by }); }
  }
  for (const c of arr(silver)) {
    const v = verdictFor(c), ok = rightVerdict(v.verdict, c.verdict_expected);
    if (ok === null) { counts.silver_check++; continue; }
    counts.silver++; if (!ok) counts.silver_wrong++;
    results.push({ kind: "silver", case_id: c.case_id, stratum: v.stratum, verdict: v.verdict, expected: c.verdict_expected, ok });
  }
  return { results, failed, counts };
}
const verdictOfStratum = (s) => String(s || "").split(/[|×x/: ]/)[0];
/** Pure: what the results prove (12.4, 12.5 gates 3 and 4). Per stratum and per verdict: gold cases and errors, the upper
 *  bound on the error rate, proven or not, and how many more checked cases would prove it with the errors so far (silver is
 *  counted beside, never in the proof). False clears: every not-affected verdict (gold and silver; silver only where all
 *  three sources agree) whose expected answer was affected, against the 0.1% bar. */
export function proof(results, { precision = 0.99, confidence = 0.95, falseClear = 0.001 } = {}) {
  const strata = {}, verdicts = {}, fc = { n: 0, errors: 0 };
  const row = (o, k, verdict) => (o[k] ||= { verdict, gold: { n: 0, errors: 0 }, silver: { n: 0, errors: 0 } });
  for (const r of arr(results)) {
    const verdict = DECISIVE.includes(r.verdict) ? r.verdict : verdictOfStratum(r.stratum);
    for (const x of [row(strata, r.stratum || "(none)", verdict), row(verdicts, verdict, verdict)]) { const b = r.kind === "gold" ? x.gold : x.silver; b.n++; if (!r.ok) b.errors++; }
    if (r.verdict === "not_affected" || r.verdict === "fixed_in_build") { fc.n++; if (r.expected === "affected") fc.errors++; }
  }
  const fill = (x) => { const u = errorUpper(x.gold.n, x.gold.errors, confidence); return Object.assign(x, { error_upper: Math.round(u * 1e6) / 1e6, precision_lower: Math.round((1 - u) * 1e6) / 1e6, proven: proven(x.gold.n, x.gold.errors, { precision, confidence }), more_needed: Math.max(0, samplesNeeded(x.gold.errors, { precision, confidence }) - x.gold.n) }); };
  Object.values(strata).forEach(fill); Object.values(verdicts).forEach(fill);
  const fu = errorUpper(fc.n, fc.errors, confidence);
  return { precision, confidence, false_clear_rate: falseClear, strata, verdicts,
    false_clear: { ...fc, error_upper: Math.round(fu * 1e6) / 1e6, proven: proven(fc.n, fc.errors, { precision: 1 - falseClear, confidence }), more_needed: Math.max(0, samplesNeeded(fc.errors, { precision: 1 - falseClear, confidence }) - fc.n) } };
}

/* ================= the desk's queue ================= */
export const RETRY = new Set(["failed", "unreachable"]);
/** Pure: the gold desk's queue: queued cases, and failed or unreachable ones whose retry is due, grouped by CVE and product
 *  (one advisory read and one call per labeller for up to `perCall` versions). Strata with the fewest labelled cases first,
 *  then by case id. -> { queue: [{key, cve, product_id, vendor, product, ids}], counts } */
export function goldQueue(items, { now = Date.now(), perCall = 6 } = {}) {
  const counts = { cases: 0, queued: 0, retry: 0, waiting: 0, labelled: 0, owner: 0, set_aside: 0, other: 0 }, labelled = new Map(), groups = new Map();
  const due = (c) => !c.next_at || Date.parse(c.next_at) <= now;
  for (const c of items.values()) {
    counts.cases++;
    if (LABELLED.has(c.status)) { counts.labelled++; labelled.set(c.stratum, (labelled.get(c.stratum) || 0) + 1); if (needsOwner(c)) counts.owner++; continue; }
    if (c.status === "set-aside" || c.status === "cant-tell") { counts.set_aside++; continue; }
    if (c.status !== "queued" && !RETRY.has(c.status)) { counts.other++; continue; }
    if (RETRY.has(c.status) && !due(c)) { counts.waiting++; continue; }
    counts[c.status === "queued" ? "queued" : "retry"]++;
    const k = `${c.cve}|${c.product_id}`; let g = groups.get(k);
    if (!g) { g = { key: k, cve: c.cve, product_id: c.product_id, vendor: c.vendor, product: c.product, ids: [], stratum: c.stratum }; groups.set(k, g); }
    g.ids.push(c.case_id);
  }
  const queue = [];
  for (const g of groups.values()) { g.ids.sort(); for (let i = 0; i < g.ids.length; i += perCall) queue.push({ ...g, ids: g.ids.slice(i, i + perCall) }); }
  queue.sort((a, b) => (labelled.get(a.stratum) || 0) - (labelled.get(b.stratum) || 0) || (a.ids[0] < b.ids[0] ? -1 : 1));
  counts.groups = queue.length;
  return { queue, counts };
}

/* ================= the cost of the first gold set (computed, not guessed) ================= */
/** Pure: the estimated API cost of labelling `cases` gold cases, from token counts and the repository's PRICES through
 *  estimateCost (scripts/lib/usage.mjs), the method every API spend line uses. A one-turn call is billed as cache writes (the
 *  ledger's library lines: in 2, the prompt as cache_write), so each call is priced as {in: 0, cache_write: prompt tokens, out}.
 *  inp: { cases, perCall (versions per call), overheadTokens (the CLI's fixed per-call input, measured from the ledger),
 *  promptChars (rules and data), pageChars (the advisory texts measured: their mean, since the total is a sum), outTokens
 *  (per call, measured), charsPerToken, models: {1: "sonnet", 2: "opus"}, estimateCost, pageCut (the most a labeller is
 *  given: the same total if every page were that long, the ceiling) }. */
export function costEstimate({ cases, perCall = 2, overheadTokens, promptChars, pageChars, outTokens, charsPerToken = 3.5, models = { 1: "sonnet", 2: "opus" }, estimateCost, pageCut = 60000 }) {
  const ps = arr(pageChars).map(Number).filter((x) => x >= 0), page = ps.length ? Math.round(ps.reduce((a, b) => a + b, 0) / ps.length) : 0;
  const calls = Math.ceil(Math.max(0, Number(cases) || 0) / Math.max(1, perCall));
  const tok = (chars) => Math.round(Number(overheadTokens) + (Number(promptChars) + chars) / charsPerToken);
  const run = (chars) => { const per = {}; let total = 0; for (const [k, model] of Object.entries(models)) { const one = estimateCost({ model, in: 0, cache_write: tok(chars), out: outTokens }); per[k] = { model, per_call_usd: one, calls, usd: Math.round(one * calls * 100) / 100 }; total += one * calls; } return { per, total }; };
  const mean = run(page), ceil = run(pageCut);
  return { cases: Number(cases) || 0, per_call_versions: perCall, calls_per_labeller: calls, input_tokens_per_call: tok(page), page_chars_mean: page, pages_measured: ps.length, output_tokens_per_call: outTokens, chars_per_token: charsPerToken,
    labellers: mean.per, usd: Math.round(mean.total * 100) / 100, usd_per_case: cases ? Math.round((mean.total / cases) * 1e4) / 1e4 : 0, usd_if_every_page_at_cut: Math.round(ceil.total * 100) / 100 };
}
