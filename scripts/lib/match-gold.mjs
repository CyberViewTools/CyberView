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
// The verdict engine (W.matchVerdict and stratumOf, scripts/lib/match-verdict.mjs) is passed in by the caller as
// `mv = { matchVerdict, stratumOf }` (tests may pass the real one or none); itemFor and ctxFor are the one place that builds its
// input. The files are the match build's case files (scripts/lib/match-gates.mjs readCases): toFileCase and fromFileCase are
// the one place that maps this desk's working fields to them. The proof itself (strata, the false-clear bar, coverage and the
// ground-truth test of schema 11) is the match build's (scripts/match-build.mjs, data/match/meta.json); nothing here repeats it.
import { createHash } from "node:crypto";
import { existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { W } from "./products.mjs";
import { quoteOnPage, normQuote, QUOTE_MAX } from "./match-desk.mjs";
import { readJson, writeJson } from "./store.mjs";
import * as GT from "./match-gates.mjs";

export const V = 1;
export const DECISIVE = ["affected", "not_affected", "fixed_in_build"];
export const ANSWERS = ["affected", "not_affected", "cant_tell"];
export const LABELLED = new Set(["agreed", "disputed", "checked"]);
const txt = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const sha = (s) => createHash("sha256").update(String(s)).digest("hex");
const arr = (a) => (Array.isArray(a) ? a : []);

/* ================= sample sizes (12.1, 12.4): the match build's own arithmetic (match-gates.mjs) ================= */
/** P(X <= e) for X ~ Binomial(n, p) (match-gates.mjs binomCdf). */
export const binomCdf = (n, e, p) => GT.binomCdf(n, e, p);
/** The fewest checked cases that prove a precision of `precision` at `confidence` with `errors` wrong (exact binomial,
 *  match-gates.mjs casesNeeded): 99% at 95%: 299 with no error, 473 with one, 628 with two; the 0.1% false-clear bar
 *  (precision 0.999): 2,995 with no error. */
export function samplesNeeded(errors = 0, { precision = GT.PRECISION, confidence = GT.CONFIDENCE } = {}) {
  const p = 1 - precision; if (!(p > 0 && p < 1) || !(confidence > 0 && confidence < 1)) throw new Error("samplesNeeded: precision and confidence must be between 0 and 1");
  return GT.casesNeeded(Math.max(0, Math.floor(Number(errors) || 0)), p, confidence);
}
/** The sizes the schema states, computed (12.4). */
export function sampleSizes({ precision = GT.PRECISION, confidence = GT.CONFIDENCE, falseClear = GT.FALSE_CLEAR } = {}) {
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
export function boundsOf(ranges) { return boundsWithScheme(ranges).map((x) => x.v); }
/** Pure: boundsOf with the scheme of the range each bound came from (its own scheme, else its versionType, else generic). */
export function boundsWithScheme(ranges) {
  const out = [], seen = new Set();
  for (const r of arr(ranges)) {
    const scheme = W.schemeOf((r && (r.scheme || r.vtype)) || "");
    for (const b of [r && r.intro, r && r.fixed, r && r.last, ...arr(r && r.exact)]) { const s = String(b == null ? "" : b).trim(); if (s && VERSIONISH.test(s) && !seen.has(s)) { seen.add(s); out.push({ v: s, scheme }); } }
  }
  return out;
}
// schemes whose versions are plain dotted numbers, where the release family just below X.Y.0 is X.(Y-1) (semver, PEP 440,
// Maven, RubyGems, the generic order); rpm, deb, openssh, windows_build, cisco_ios and git define no predecessor here
const FAMILY = new Set(["generic", "semver", "python", "maven", "gem"]);
/** Pure: the version below a bound that ends in zero, by the scheme's own rule, or null where the scheme defines none:
 *  - dotted numeric schemes: the release family below, written with the same number of parts (1.20.0 -> 1.19.0, the 1.19.x
 *    line; 2.0.0 -> 1.0.0; 3.10 -> 3.9 is bumpVersion's job, not this one's); a leading v is kept; anything with letters or
 *    a pre-release part is left alone (its predecessor is not defined by the numbers);
 *  - date: the day before (2024-03-01 -> 2024-02-29; 20240301 -> 20240229).
 *  The result is checked with the scheme's own order (W.vcmp): it must sort strictly below the bound. */
export function predecessor(v, scheme) {
  const s = String(v == null ? "" : v).trim(); let out = null, m;
  if (scheme === "date") {
    if ((m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(s)) || (m = /^(\d{4})(\d{2})(\d{2})$/.exec(s))) {
      const t = Date.UTC(+m[1], +m[2] - 1, +m[3]) - 864e5, d = new Date(t).toISOString().slice(0, 10);
      if (Number.isFinite(t)) out = s.includes("-") ? d : d.replace(/-/g, "");
    }
  } else if (FAMILY.has(scheme) && (m = /^(v?)(\d{1,9}(?:\.\d{1,9})+)$/.exec(s))) {
    const parts = m[2].split(".").map(Number);
    if (parts[parts.length - 1] === 0) {
      let i = parts.length - 1; while (i >= 0 && parts[i] === 0) i--;
      if (i >= 0) { parts[i] -= 1; out = m[1] + parts.join("."); }
    }
  }
  return out && W.vcmp(out, s, scheme) === -1 ? out : null;
}
/** Pure: the versions under test for a set of ranges: each bound, the version just below it and just above it. Just below is
 *  the last digit run minus one; when that is zero, the scheme's own predecessor (predecessor()), where one is defined. */
export function probeVersions(ranges, max = 16) {
  const out = [];
  for (const { v: b, scheme } of boundsWithScheme(ranges)) for (const v of [bumpVersion(b, -1) || predecessor(b, scheme), b, bumpVersion(b, 1)]) if (v && VERSIONISH.test(v) && !out.includes(v)) out.push(v);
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
export function silverVersions(ranges, { max = 16 } = {}) {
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
/** Pure: a CVE's range records grouped by the product they resolve to. idFor(product_ref) -> {id, strength, via?} | null (the
 *  dictionary's resolution). Each group: {id, strength and via (the strongest resolution), ranges (each with product_id, as
 *  the match build hands them to the engine), names: [{vendor, product}] as the CVE record's assigner, then CISA, write
 *  them}. Records that resolve to nothing are left out. */
export function groupByProduct(records, idFor) {
  const by = new Map();
  for (const r of arr(records)) {
    const x = r && idFor(r.product_ref); if (!x || !x.id) continue;
    let g = by.get(x.id); if (!g) { g = { id: x.id, strength: x.strength || "C", via: x.via || "", ranges: [], names: [] }; by.set(x.id, g); }
    if ((RANK[x.strength] ?? 9) < (RANK[g.strength] ?? 9)) { g.strength = x.strength; g.via = x.via || ""; }
    g.ranges.push({ ...r, product_id: x.id });
    const pr = r.product_ref || {};
    if ((r.src === "cna" || r.src === "adp") && (pr.vendor || pr.product)) { const n = { vendor: txt(pr.vendor, 80), product: txt(pr.product || pr.package, 120), src: r.src }; if (!g.names.some((y) => y.vendor === n.vendor && y.product === n.product)) g.names.push(n); }
  }
  for (const g of by.values()) g.names.sort((a, b) => (a.src === b.src ? 0 : a.src === "cna" ? -1 : 1));
  return [...by.values()];
}
/** Pure: the item the verdict engine is asked about (schema 6.1's item record), built from a case: the product as the CVE
 *  record writes it and the version under test. */
export function itemFor(c) {
  return { line: 0, raw: txt(`${c.vendor || ""} ${c.product || ""} ${c.version || ""}`, 300), vendor: c.vendor || "", name: c.product || "", version: c.version || "" };
}
/** Pure: the product of a case as the match build's case files and ctx carry it ({id, strength, via?, exact?}): an exact
 *  resolution is one by CPE or package URL. */
export const productOf = (c) => ({ id: c.product_id, strength: c.strength || "C", ...(c.via ? { via: c.via } : {}), ...(c.via === "cpe" || c.via === "package" ? { exact: true } : {}) });
/** Pure: the ctx the verdict engine is given for a case: exactly the match build's (match-gates.mjs caseCtx: the case's own
 *  product resolution, the build's trust, no stratum gate), so a case is judged here as the build will judge it.
 *  trust: data/match/meta.json's {b_vendors, ai_trusted, no_clear} (identityTrustOf). */
export const ctxFor = (c, trust = {}) => GT.caseCtx({ product: productOf(c), list: c.list }, trust);
/** Pure: the trust the build last measured (data/match/meta.json), as the engine reads it. */
export const identityTrustOf = (meta) => { const t = (meta && meta.trust) || {}; return { ...(t.identity || {}), no_clear: arr(t.no_clear) }; };
/** The verdict and stratum for a case from the engine, before any gate (the raw verdict the build measures):
 *  { verdict, stratum, confidence, reasons, weak (an identity that can never give a decisive answer: WEAK_IDENTITY or
 *  AMBIGUOUS_PRODUCT) }. Never throws: an engine error is "check" with the reason ENGINE_ERROR. */
export function verdictOf(mv, c, ranges, trust = {}) {
  try {
    const item = itemFor(c), v = mv.matchVerdict(item, c.cve, ranges, ctxFor(c, trust)) || {}, raw = v.raw_state || v.state;
    const state = DECISIVE.includes(raw) ? raw : "check";
    const reasons = arr(v.reasons && v.reasons.length ? v.reasons : v.reason ? [v.reason] : []).slice(0, 8);
    return { verdict: state, stratum: state === "check" ? null : String(mv.stratumOf(v, item, ranges) || "") || null, confidence: v.confidence || null, reasons, weak: reasons.includes("WEAK_IDENTITY") || reasons.includes("AMBIGUOUS_PRODUCT") };
  } catch { return { verdict: "check", stratum: null, confidence: null, reasons: ["ENGINE_ERROR"], weak: false }; }
}

/* ================= sampling ================= */
/** Pure: the gold candidates for one product of one CVE: every version under test whose verdict is decisive, with its
 *  stratum. group: groupByProduct's group; it needs a name as the record writes it (the case shows it to the owner). */
export function goldCandidates(cve, group, mv, { max = 16, trust = {} } = {}) {
  const name = arr(group && group.names)[0]; if (!name) return [];
  const out = [];
  for (const version of probeVersions(group.ranges, max)) {
    const c = { cve, vendor: name.vendor, product: name.product, product_id: group.id, strength: group.strength, ...(group.via ? { via: group.via } : {}), version };
    const v = verdictOf(mv, c, group.ranges, trust);
    // a verdict an identity rule will always turn into check is never shown decisive: no gold case is spent on it
    if (v.verdict === "check" || !v.stratum || v.weak) continue;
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
  return { case_id: c.case_id, cve: c.cve, vendor: txt(c.vendor, 80), product: txt(c.product, 120), product_id: c.product_id, strength: c.strength || "C", ...(c.via ? { via: c.via } : {}), version: txt(c.version, 64),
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
  // each label also in the build's shape ({by, answer, quote, url})
  return { ...c, advisory, page, labels: [{ n: 1, by: l1.role || "labeller-1", url: advisory, ...l1 }, { n: 2, by: l2.role || "labeller-2", url: advisory, ...l2 }], status, label, verdict_expected: label, why, labelled_at: at, tries: 0, next_at: null, code: null };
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

/* ================= the case files (the match build's shape, match-gates.mjs readCases) ================= */
/** Pure: the label a case is measured against in the file (`expect`): the owner's answer or, while the labellers are proven,
 *  the agreed AI label; "cant_tell" for every case with no label that counts yet (queued, disputed, set aside, AI labels not
 *  yet proven), which the build reads as not counted. A "not affected" label on a case whose verdict under test is
 *  fixed_in_build is written "fixed_in_build": the advisory says this build is not vulnerable, and the build compares the
 *  verdict with the label exactly. Silver: the sources' agreed answer. */
export function expectOf(c, kind, aiOk) {
  if (kind === "silver") return c.verdict_expected || "cant_tell";
  const g = goldLabel(c, aiOk); if (!g) return "cant_tell";
  return g.label === "not_affected" && c.verdict_under_test === "fixed_in_build" ? "fixed_in_build" : g.label;
}
/** Pure: a working case -> the case file's case: {id, cve, item {name, vendor, version}, product {id, strength, via?, exact?},
 *  expect, advisory?, labels?, set_aside? ({reason: "source_wrong", ref: the advisory}), agree? (silver)} with every 12.4 field
 *  of this desk kept beside (version, stratum, verdict_under_test, status, page, label, sample, why, packet, owner,
 *  source_page, set_aside_why for the other reasons a case is set aside, ...). */
export function toFileCase(c, kind, aiOk) {
  const { case_id, vendor, product, product_id, strength, via, set_aside, sources, ...rest } = c, i = itemFor(c);
  const out = { ...rest, id: case_id, cve: c.cve, item: { name: i.name, vendor: i.vendor, version: i.version }, product: productOf(c), expect: expectOf(c, kind, aiOk), version: c.version };
  if (set_aside === "source-wrong" && /^https:\/\//.test(c.source_page || "")) out.set_aside = { reason: "source_wrong", ref: c.source_page };
  else if (set_aside) out.set_aside_why = set_aside;
  if (kind === "silver") { out.sources = sources || {}; out.agree = Object.keys(sources || {}).sort(); }
  return out;
}
/** Pure: a case file's case -> the working case (case_id, vendor, product as written, product_id, strength, via, set_aside as
 *  this desk's reason string); the inverse of toFileCase. */
export function fromFileCase(f) {
  const { id, item = {}, product = {}, set_aside, set_aside_why, expect, agree, kind, file, ...rest } = f || {};
  return { ...rest, case_id: id, cve: f.cve, vendor: item.vendor || "", product: item.name || "", product_id: product.id, strength: product.strength || "C", ...(product.via ? { via: product.via } : {}),
    version: rest.version != null ? rest.version : item.version || "", set_aside: set_aside_why || (set_aside ? "source-wrong" : null) };
}
/** The cases of data/match/gold/ or data/match/silver/ as a working store: { items: Map(case_id -> case), put, save, replace }.
 *  Every file is {v: 1, kind, cases} (match-gates.mjs readCases), one per CVE year (<year>.json). save() writes every shard
 *  again (an `expect` can change when the labellers' accuracy does) and empties a shard that no longer holds a case.
 *  opts: { minChecked, precision } for the labellers' accuracy (gold). */
export function openCaseStore(dir, kind, { minChecked = 20, precision = GT.PRECISION } = {}) {
  const items = new Map(), shards = new Set();
  if (existsSync(dir)) for (const f of readdirSync(dir).filter((f) => f.endsWith(".json")).sort()) {
    const j = readJson(join(dir, f), null); shards.add(f.slice(0, -5));
    if (j && Array.isArray(j.cases)) for (const c of j.cases) if (c && c.id) items.set(c.id, fromFileCase(c));
  }
  return {
    items,
    put(k, v) { items.set(k, v); },
    replace(list) { items.clear(); for (const c of list) items.set(c.case_id, c); },
    accuracy() { return labellerAccuracy([...items.values()], { minChecked, precision }); },
    save(extra = {}) {
      const aiOk = kind === "gold" && this.accuracy().ai_ok, by = new Map();
      for (const c of items.values()) { const s = caseShard(c.case_id); (by.get(s) || by.set(s, []).get(s)).push(toFileCase(c, kind, aiOk)); }
      for (const s of new Set([...shards, ...by.keys()])) writeJson(join(dir, `${s}.json`), { v: GT.V, kind, ...extra, cases: (by.get(s) || []).sort((a, b) => (a.id < b.id ? -1 : 1)) });
      for (const s of by.keys()) shards.add(s);
      return by.size;
    },
  };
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
    // "pending": the case's labelling requests are in a Message Batch (scripts/match-desk.mjs); it comes back when its results
    // are in (next_at set to then) or, if they never come, once next_at passes, like a retry
    const again = RETRY.has(c.status) || c.status === "pending";
    if (c.status !== "queued" && !again) { counts.other++; continue; }
    if (again && !due(c)) { counts.waiting++; continue; }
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
export function costEstimate({ cases, perCall = 2, overheadTokens, promptChars, pageChars, outTokens, charsPerToken = 3.5, models = { 1: "sonnet", 2: "opus" }, estimateCost, pageCut = 12000 }) {
  const ps = arr(pageChars).map(Number).filter((x) => x >= 0), page = ps.length ? Math.round(ps.reduce((a, b) => a + b, 0) / ps.length) : 0;
  const calls = Math.ceil(Math.max(0, Number(cases) || 0) / Math.max(1, perCall));
  const tok = (chars) => Math.round(Number(overheadTokens) + (Number(promptChars) + chars) / charsPerToken);
  const run = (chars) => { const per = {}; let total = 0; for (const [k, model] of Object.entries(models)) { const one = estimateCost({ model, in: 0, cache_write: tok(chars), out: outTokens }); per[k] = { model, per_call_usd: one, calls, usd: Math.round(one * calls * 100) / 100 }; total += one * calls; } return { per, total }; };
  const mean = run(page), ceil = run(pageCut);
  return { cases: Number(cases) || 0, per_call_versions: perCall, calls_per_labeller: calls, input_tokens_per_call: tok(page), page_chars_mean: page, pages_measured: ps.length, output_tokens_per_call: outTokens, chars_per_token: charsPerToken,
    labellers: mean.per, usd: Math.round(mean.total * 100) / 100, usd_per_case: cases ? Math.round((mean.total / cases) * 1e4) / 1e4 : 0, usd_if_every_page_at_cut: Math.round(ceil.total * 100) / 100 };
}

/* ================= the false-clear bar: topping up not-affected gold (12.1, 12.4) ================= */
export const CLEARING = new Set(["not_affected", "fixed_in_build"]);
/** Pure: per-stratum targets that also reach the false-clear bar when silver falls short (12.4: about 3,000 checked
 *  not-affected cases, gold and silver combined). Every stratum keeps its own target (`base`); the clearing strata (verdict
 *  not_affected or fixed_in_build) that still have candidates are raised one case at a time in turn (still within strata,
 *  so no stratum is filled from another's cases) until the clearing cases held and planned reach `need`.
 *  base(s) -> target; cands: candidates with {stratum, verdict}; have: Map stratum -> cases held; held: clearing gold cases
 *  already held; need: clearing cases still needed from gold (the bar's sample size less the silver clears).
 *  -> { target(s), gap (what candidates cannot cover), planned } */
export function topUpTargets({ base, cands, have = new Map(), need = 0, held = 0 }) {
  const avail = new Map();
  for (const c of arr(cands)) if (c && c.stratum && CLEARING.has(c.verdict)) avail.set(c.stratum, (avail.get(c.stratum) || 0) + 1);
  const t = new Map(); let planned = held;
  for (const [s, a] of avail) { const h = have.get(s) || 0, add = Math.min(a, Math.max(0, base(s) - h)); t.set(s, h + add); planned += add; }
  let gap = Math.max(0, Math.floor(need) - planned);
  const strata = [...avail.keys()].sort();
  while (gap > 0) {
    let moved = false;
    for (const s of strata) { if (gap <= 0) break; if (t.get(s) < (have.get(s) || 0) + avail.get(s)) { t.set(s, t.get(s) + 1); gap--; planned++; moved = true; } }
    if (!moved) break;
  }
  return { target: (s) => Math.max(base(s), t.has(s) ? t.get(s) : 0), gap, planned };
}
