// The proof of 99% (match schema 11, 12.4, 12.5, 13): sample sizes, silver, gold sampling, the labellers' answers, the gate
// and the proof, the gold desk. No network and no model: the real source documents are in tests/fixtures/match-gold/ and
// tests/fixtures/match-desk/ (READMEs there), every labeller reply is written here with quotes copied from the real advisory,
// and the verdict engine is the real one (W.matchVerdict and stratumOf through scripts/lib/match-verdict.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, existsSync, readdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compact, rangeRecords, nvdEntries } from "../../scripts/lib/cve.mjs";
import * as R from "../../scripts/lib/ranges.mjs";
import * as G from "../../scripts/lib/match-gold.mjs";
import * as M from "../../scripts/lib/match-desk.mjs";
import * as PR from "../../scripts/lib/match-prompts.mjs";
import { W } from "../../scripts/lib/products.mjs";
import { PRICES, estimateCost } from "../../scripts/lib/usage.mjs";
import { run, goldGroup, deskConfig } from "../../scripts/match-desk.mjs";
import { goldConfig, measuredTokens, proofOf } from "../../scripts/match-gold.mjs";
import * as MV from "../../scripts/lib/match-verdict.mjs";
import * as GT from "../../scripts/lib/match-gates.mjs";

const FX = new URL("../fixtures/match-gold/", import.meta.url).pathname, DX = new URL("../fixtures/match-desk/", import.meta.url).pathname, ROOT = new URL("../../", import.meta.url).pathname;
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const tmp = () => mkdtempSync(join(tmpdir(), "match-gold-"));
/** The real records of one CVE from the CVE List, NVD (the mirror of its API reply) and an OSV or CSAF document. */
function sources(id, { osv = null, csaf = null } = {}) {
  const row = compact(json(join(FX, "cvelist", `${id}.json`)));
  row.nrng = nvdEntries(json(join(FX, "fetched-2026-11-29", `${id}.json`)).vulnerabilities[0].cve);
  const extra = osv ? R.osvRanges(json(osv)).lines : csaf ? R.csafRanges(json(csaf), { url: "https://example.invalid/csaf" }).lines : [];
  return [...rangeRecords(row), ...extra.filter((l) => l.cve === id).flatMap(R.expandLine)];
}
const GO = sources("CVE-2023-39325", { osv: join(FX, "osv", "GO-2023-2102.json") });
const STD = GO.filter((r) => ["net/http", "go", "stdlib"].includes(r.product_ref.product));
const XNET = GO.filter((r) => ["golang.org/x/net/http2", "http2", "golang.org/x/net"].includes(r.product_ref.product));

/* ---------- sample sizes ---------- */
test("sample sizes are computed: 299 / 473 / 628 for 99% at 95% with 0 / 1 / 2 errors, 2,995 for the 0.1% false-clear bar", () => {
  assert.deepEqual([0, 1, 2].map((e) => G.samplesNeeded(e)), [299, 473, 628]);
  assert.equal(G.samplesNeeded(0, { precision: 0.999 }), 2995, "about 3,000 (schema 12.1)");
  assert.equal(G.samplesNeeded(0, { precision: 0.95 }), 59, "the rule of three at 95%: ln(0.05)/ln(0.95) = 58.4");
  // the defining property at the edges: n proves it, n - 1 does not
  // the match build's own arithmetic (match-gates.mjs), so the desk and the gates can never disagree on a sample size
  for (const [e, n] of [[0, 299], [1, 473], [2, 628]]) { assert.ok(G.binomCdf(n, e, 0.01) <= 0.05); assert.ok(G.binomCdf(n - 1, e, 0.01) > 0.05); assert.equal(GT.casesNeeded(e), n); }
  assert.ok(Math.abs(G.binomCdf(299, 0, 0.01) - 0.99 ** 299) < 1e-12);
  assert.ok(Math.abs(G.binomCdf(10, 3, 0.5) - 176 / 1024) < 1e-12, "exact on a small case");
  const s = G.sampleSizes();
  assert.deepEqual(s.per_verdict.map((x) => x.cases), [299, 473, 628]);
  assert.equal(s.false_clear.cases, 2995);
  assert.throws(() => G.samplesNeeded(0, { precision: 1 }));
});

test("goldConfig computes the per-stratum targets from the owner's bars when the config leaves them empty", () => {
  const c = goldConfig();
  assert.equal(c.per_stratum, 299);
  assert.equal(c.silver_per_stratum, 2995);
  assert.equal(c.precision, 0.99);
  assert.equal(deskConfig().gold.per_call, 6);
});

/* ---------- versions under test ---------- */
test("versions under test: just below, at and just above every bound the sources state (real Go ranges)", () => {
  assert.equal(G.bumpVersion("1.20.10", -1), "1.20.9", "semver refuses 1.20.09");
  assert.equal(G.bumpVersion("02.01.09", 1), "02.01.10", "a zero-padded part keeps its width");
  assert.equal(G.bumpVersion("9.8p1", 1), "9.8p2");
  assert.equal(G.bumpVersion("1.20.0", -1), null, "nothing below zero");
  assert.equal(G.bumpVersion("alpha", 1), null);
  assert.deepEqual(G.probeVersions(STD).slice(0, 3), ["1.20.9", "1.20.10", "1.20.11"]);
  assert.ok(G.probeVersions(STD).length <= 16);
  assert.deepEqual(G.boundsOf([{ exact: ["Prior to V6.3 SP1", "6.3"] }]), ["6.3"], "words are not a version");
});

/* ---------- silver ---------- */
test("silver on real sources (CVE-2023-39325, Go): the assigner, NVD and OSV agree on net/http at every version they all state plainly", () => {
  const sv = G.silverVersions(STD), by = Object.fromEntries(sv.map((x) => [x.version, x.expected]));
  assert.equal(by["1.20.9"], "affected");
  assert.equal(by["1.20.10"], "not_affected", "the first fixed version");
  assert.equal(by["1.21.2"], "affected");
  assert.equal(by["1.21.3"], "not_affected");
  assert.equal(by["1.20.0"], "affected", "NVD starts at 1.20.0; the assigner and OSV have no start, and they agree there");
  for (const x of sv) assert.deepEqual(Object.keys(x.answers).sort(), ["cna", "nvd", "osv"]);
  // each source on its own
  assert.equal(G.sourceAnswer(STD.filter((r) => r.src === "nvd"), "1.20.9"), "in");
  assert.equal(G.sourceAnswer(STD.filter((r) => r.src === "cna"), "1.21.4"), "out");
});

test("silver refuses what three sources do not state plainly (real records)", () => {
  // golang.org/x/net: NVD's CPE carries target_sw "go", a condition a bare version cannot meet -> NVD says nothing plainly
  assert.ok(XNET.some((r) => r.src === "nvd" && r.target_sw === "go"));
  assert.deepEqual(G.silverVersions(XNET), []);
  assert.equal(G.sourceAnswer(XNET.filter((r) => r.src === "nvd"), "0.17.0"), null);
  // CVE-2025-69421 (OpenSSL): the assigner and NVD agree, but the CSAF document in hand (ICSA-26-155-04) is Hitachi
  // Energy's RTU500 firmware, another product: grouped by product, OpenSSL has no third source
  const ossl = sources("CVE-2025-69421", { csaf: join(new URL("../fixtures/ranges/csaf/", import.meta.url).pathname, "icsa-26-155-04.json") });
  const idFor = (ref) => (ref.cpe.includes("openssl:openssl") || /^openssl$/i.test(ref.product) ? { id: "openssl:openssl", strength: "A" } : /RTU500/.test(ref.product) ? { id: "hitachienergy:rtu500_cmu_firmware", strength: "B" } : null);
  const groups = G.groupByProduct(ossl, idFor), og = groups.find((g) => g.id === "openssl:openssl");
  assert.ok(groups.find((g) => g.id === "hitachienergy:rtu500_cmu_firmware").ranges.every((r) => r.src === "csaf"));
  assert.deepEqual([...new Set(og.ranges.map((r) => r.src))].sort(), ["cna", "nvd"]);
  assert.deepEqual(og.names[0], { vendor: "OpenSSL", product: "OpenSSL", src: "cna" });
  assert.deepEqual(G.silverVersions(og.ranges), []);
  // CVE-2024-8306 (Schneider Electric Vijeo Designer): the assigner writes "Prior to V6.3 SP1" as its version: words, not a
  // version, so the assigner says nothing plainly
  const vj = sources("CVE-2024-8306").filter((r) => r.src === "cna" && r.product_ref.product === "Vijeo Designer");
  assert.equal(G.sourceAnswer(vj, "6.2"), null);
});

/* ---------- gold sampling ---------- */
test("goldCandidates and pickStratified: decisive verdicts only, by stratum, by hash order, at most per CVE, never twice", () => {
  const g = { id: "golang:go", strength: "A", via: "cpe", ranges: STD, names: [{ vendor: "Go standard library", product: "net/http", src: "cna" }] };
  const cands = G.goldCandidates("CVE-2023-39325", g, MV);
  assert.ok(cands.length >= 12);
  for (const c of cands) { assert.match(c.case_id, /^CVE-2023-39325\/[0-9a-f]{10}$/); assert.ok(G.DECISIVE.includes(c.verdict)); }
  // the real engine's strata: NVD's ranges are generic, the Go team's and OSV's semver; at 1.19.0 only the two that cover it decide
  assert.deepEqual([...new Set(cands.map((c) => c.stratum))].sort(), ["affected|generic+semver|A|cna+osv+nvd", "affected|semver|A|cna+osv", "not_affected|generic+semver|A|cna+osv+nvd"]);
  assert.equal(cands.find((c) => c.version === "1.19.0").stratum, "affected|semver|A|cna+osv");
  assert.equal(G.caseId("CVE-2023-39325", "golang:go", "1.20.9"), cands.find((c) => c.version === "1.20.9").case_id);
  const pick = G.pickStratified(cands, { perStratum: 3, perCve: 2 });
  assert.equal(pick.length, 5, "three strata, at most two per CVE in each (one stratum holds a single candidate)");
  const again = G.pickStratified(cands, { perStratum: 3, perCve: 2 });
  assert.deepEqual(again.map((c) => c.case_id), pick.map((c) => c.case_id), "the same every time");
  const have = new Map([[pick[0].stratum, 3]]), more = G.pickStratified(cands, { perStratum: 3, perCve: 5, have, taken: new Set(pick.map((c) => c.case_id)) });
  assert.ok(more.every((c) => c.stratum !== pick[0].stratum), "a full stratum takes no more");
  assert.ok(more.every((c) => !pick.some((p) => p.case_id === c.case_id)));
  const grown = G.pickStratified(cands, { perStratum: (s) => (s.startsWith("affected") ? 5 : 1), perCve: 9 });
  assert.deepEqual([grown.filter((c) => c.stratum.startsWith("affected|generic")).length, grown.filter((c) => c.stratum.startsWith("not_affected")).length], [5, 1], "a per-stratum target (a stratum with errors needs more)");
  // the reservoir keeps the same first cases a full sort would
  const rv = G.reservoir(2, "gold"); for (const c of cands) rv.add(c);
  const viaRv = G.pickStratified(rv.list(), { perStratum: 2, perCve: 9 }).map((c) => c.case_id).sort(), full = G.pickStratified(cands, { perStratum: 2, perCve: 9 }).map((c) => c.case_id).sort();
  assert.deepEqual(viaRv, full);
  // a group with no name as the record writes it gives no case (the owner must see the product as written)
  assert.deepEqual(G.goldCandidates("CVE-2023-39325", { ...g, names: [] }, MV), []);
});

test("verdictOf: an engine error is a check (ENGINE_ERROR), and the item and context carry the resolved product", () => {
  const c = { cve: "CVE-2023-39325", vendor: "Go standard library", product: "net/http", product_id: "golang:go", strength: "A", via: "cpe", version: "1.20.9" };
  assert.deepEqual(G.verdictOf({ matchVerdict() { throw new Error("x"); }, stratumOf() {} }, c, STD), { verdict: "check", stratum: null, confidence: null, reasons: ["ENGINE_ERROR"], weak: false });
  let seen = null; G.verdictOf({ matchVerdict(item, cve, ranges, ctx) { seen = { item, cve, ctx }; return { state: "check", reason: "OPEN_RANGE", reasons: ["OPEN_RANGE"] }; }, stratumOf() { return "x"; } }, c, STD, { b_vendors: ["golang"], no_clear: [] });
  assert.equal(seen.item.version, "1.20.9"); assert.equal(seen.item.name, "net/http"); assert.equal(seen.cve, "CVE-2023-39325");
  assert.deepEqual(seen.ctx, GT.caseCtx({ product: { id: "golang:go", strength: "A", via: "cpe", exact: true } }, { b_vendors: ["golang"], no_clear: [] }), "exactly the match build's ctx for a case");
  assert.deepEqual([seen.ctx.product.ids, seen.ctx.product.exact, seen.ctx.trust.b_vendors], [["golang:go"], true, ["golang"]]);
  // the real engine, measured raw: a C identity gives no decisive verdict
  assert.equal(G.verdictOf(MV, c, STD).verdict, "affected");
  const weak = G.verdictOf(MV, { ...c, strength: "C", via: "alias" }, STD);
  assert.deepEqual([weak.verdict, weak.weak], ["affected", true], "raw, as the build measures it, and marked: an identity rule always turns it into check");
  assert.deepEqual(G.goldCandidates("CVE-2023-39325", { id: "golang:go", strength: "C", ranges: STD, names: [{ vendor: "Go standard library", product: "net/http" }] }, MV), [], "no gold case is spent on a verdict never shown");
  assert.deepEqual(G.identityTrustOf({ trust: { identity: { b_vendors: ["x"], ai_trusted: false }, no_clear: ["nvd:y"] } }), { b_vendors: ["x"], ai_trusted: false, no_clear: ["nvd:y"] });
});

test("the 5% sample is fixed by the case id's hash: the same every time, about one in twenty", () => {
  let n = 0; for (let i = 0; i < 20000; i++) if (G.inSample(`CVE-2026-${10000 + i}/0123456789`)) n++;
  assert.ok(n > 800 && n < 1200, `${n} of 20000`);
  assert.equal(G.inSample("CVE-2023-39325/abcdef0123"), G.inSample("CVE-2023-39325/abcdef0123"));
  assert.equal(G.inSample("CVE-2023-39325/abcdef0123", 0), false);
  assert.equal(G.inSample("CVE-2023-39325/abcdef0123", 100), true);
});

/* ---------- the labellers ---------- */
const GL = readFileSync(join(DX, "gl-inet-libcmcollect-set_traffic_config.md"), "utf8");
test("checkLabels on GL.iNet's own advisory: a decisive answer needs the deciding line word for word, else it is cant_tell", () => {
  const versions = ["4.8.2", "4.8.3", "4.8.4", "4.7.0"];
  const reply = { answers: [
    { n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" },
    { n: 1, answer: "not_affected", quote: "● GL-SFT1200   fixed in 4.8.3" },
    { n: 2, answer: "not_affected", quote: "GL-SFT1200 is fixed in 4.8.3" },
    { n: 3, answer: "maybe", quote: "" } ] };
  const r = G.checkLabels(reply, { versions, page: GL });
  assert.equal(r.bad, null);
  assert.deepEqual(r.labels.map((l) => [l.answer, l.code]), [["affected", null], ["not_affected", null], ["cant_tell", "quote-not-on-page"], ["cant_tell", "bad-answer"]]);
  assert.equal(r.labels[1].quote, "● GL-SFT1200 fixed in 4.8.3", "stored in its normal form");
  assert.equal(G.checkLabels({ answers: [{ n: 0, answer: "affected", quote: "x".repeat(161) }] }, { versions: ["1"], page: "x".repeat(400) }).labels[0].code, "quote-too-long");
  assert.equal(G.checkLabels({ answers: [{ n: 0, answer: "affected", quote: "" }] }, { versions: ["1"], page: GL }).labels[0].code, "no-quote");
  assert.equal(G.checkLabels({}, { versions, page: GL }).bad, "shape");
  assert.equal(G.checkLabels({ answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }] }, { versions, page: GL }).bad, "missing");
  assert.equal(G.checkLabels({ answers: [{ n: 0 }, { n: 0 }] }, { versions: ["a", "b"], page: GL }).bad, "indexes");
});

test("decide and settleCase: agreement is the label; a split or one cant_tell goes to the owner; both cant_tell is set aside", () => {
  assert.equal(G.decide("affected", "affected"), "agreed");
  assert.equal(G.decide("affected", "not_affected"), "disputed");
  assert.equal(G.decide("affected", "cant_tell"), "disputed");
  assert.equal(G.decide("cant_tell", "cant_tell"), "cant-tell");
  const base = G.newGoldCase({ case_id: "CVE-2026-136869/0000000001", cve: "CVE-2026-136869", vendor: "GL.iNet", product: "GL-SFT1200", product_id: "gl.inet:gl-sft1200", strength: "A", version: "4.8.2", verdict: "affected", stratum: "affected|generic|A|cna" }, "2026-11-29T00:00:00Z");
  assert.equal(base.status, "queued"); assert.equal(base.verdict_under_test, "affected"); assert.equal(typeof base.sample, "boolean");
  const l = (answer) => ({ answer, quote: "GL-SFT1200 fixed in 4.8.3", code: null, role: "r", model: "m", call: "c", at: "t" });
  const agreed = G.settleCase({ ...base, sample: false }, l("affected"), l("affected"), { advisory: "https://github.com/gl-inet/x", page: { sha256: "h", chars: 1 }, at: "t" });
  assert.equal(agreed.status, "agreed"); assert.equal(agreed.label, "affected"); assert.equal(agreed.verdict_expected, "affected"); assert.equal(G.needsOwner(agreed), false);
  assert.equal(G.needsOwner({ ...agreed, sample: true }), true, "agreed but in the 5% sample");
  const split = G.settleCase(base, l("affected"), l("not_affected"), { advisory: "a", page: null, at: "t" });
  assert.equal(split.status, "disputed"); assert.equal(split.why, "disagreement"); assert.equal(split.label, null); assert.equal(G.needsOwner(split), true);
  assert.deepEqual(split.labels.map((x) => x.n), [1, 2]);
});

/* ---------- the labellers' accuracy, the label, the gate and the proof ---------- */
const mk = (i, o) => ({ case_id: `CVE-2026-${10000 + i}/0123456789`, cve: `CVE-2026-${10000 + i}`, product_id: "v:p", version: "1.0", stratum: "affected|generic|A|cna", labels: [{ n: 1, answer: "affected" }, { n: 2, answer: "affected" }], ...o });
test("labellerAccuracy: AI labels count only after the owner checked min_checked sample cases and they were right 99% of the time", () => {
  const right = (i) => mk(i, { status: "checked", sample: true, label: "affected", owner: { answer: "affected", was: "agreed" } });
  const few = Array.from({ length: 5 }, (_, i) => right(i));
  assert.equal(G.labellerAccuracy(few, { minChecked: 20 }).ai_ok, false);
  const enough = Array.from({ length: 20 }, (_, i) => right(i));
  const a = G.labellerAccuracy(enough, { minChecked: 20 }); assert.equal(a.ai_ok, true); assert.equal(a.sample.accuracy, 1);
  const oneWrong = [...enough, mk(99, { status: "checked", sample: true, label: "affected", owner: { answer: "not_affected", was: "agreed" } })];
  const b = G.labellerAccuracy(oneWrong, { minChecked: 20 }); assert.equal(b.ai_ok, false, "20 of 21 is 95%"); assert.match(b.why, /under 99%/);
  const disputed = mk(7, { status: "checked", labels: [{ n: 1, answer: "affected" }, { n: 2, answer: "not_affected" }], owner: { answer: "not_affected", was: "disputed" } });
  const c = G.labellerAccuracy([disputed]); assert.deepEqual(c.disputed, { checked: 1, l1_right: 0, l2_right: 1 }); assert.equal(c.sample.checked, 0);
  // the label that counts
  assert.deepEqual(G.goldLabel(disputed, false), { label: "not_affected", by: "owner" });
  assert.deepEqual(G.goldLabel(mk(1, { status: "agreed", label: "affected" }), true), { label: "affected", by: "ai" });
  assert.equal(G.goldLabel(mk(1, { status: "agreed", label: "affected" }), false), null);
  assert.equal(G.goldLabel(mk(1, { status: "set-aside", owner: { answer: "source_wrong" } }), true), null);
});

test("case files: the writer's files pass the match build's readCases and caseProblems and are counted by its gates", () => {
  const d = tmp(), store = G.openCaseStore(join(d, "gold"), "gold", { minChecked: 1 });
  const go = (v, verdict) => G.newGoldCase({ case_id: G.caseId("CVE-2023-39325", "golang:go", v), cve: "CVE-2023-39325", vendor: "Go standard library", product: "net/http", product_id: "golang:go", strength: "A", via: "cpe", version: v, verdict, stratum: `${verdict}|generic+semver|A|cna+osv+nvd` }, "2026-11-29T02:00:00Z");
  const lab = (answer) => ({ answer, quote: "before go1.20.10, from go1.21.0-0 before go1.21.3", code: null, role: "match-gold-labeller-1", model: "sonnet", call: "c", at: "t" });
  const adv = "https://pkg.go.dev/vuln/GO-2023-2102";
  const a = G.settleCase({ ...go("1.20.9", "affected"), sample: true }, lab("affected"), lab("affected"), { advisory: adv, page: { sha256: "h", chars: 1 }, at: "t" });
  const b = G.settleCase({ ...go("1.20.10", "not_affected"), sample: false }, lab("not_affected"), lab("not_affected"), { advisory: adv, page: null, at: "t" });
  const q = go("1.21.4", "not_affected");
  const w = { ...G.settleCase(go("1.21.2", "affected"), lab("affected"), lab("not_affected"), { advisory: adv, page: null, at: "t" }), owner: { answer: "source_wrong", was: "disputed" }, status: "set-aside", set_aside: "source-wrong", source_page: adv };
  for (const c of [{ ...a, owner: { answer: "affected", was: "agreed" }, status: "checked" }, b, q, w]) store.put(c.case_id, c);
  store.save();
  const files = readdirSync(join(d, "gold")).map((f) => ({ name: f, json: json(join(d, "gold", f)) }));
  assert.deepEqual(files.map((f) => [f.name, f.json.v, f.json.kind]), [["2023.json", 1, "gold"]]);
  const r = GT.readCases(files, "gold");
  assert.deepEqual(r.problems, [], "every case passes caseProblems, the desk's own fields beside");
  for (const c of r.cases) assert.deepEqual(GT.caseProblems(c, "gold"), []);
  const by = Object.fromEntries(r.cases.map((c) => [c.version, c]));
  assert.deepEqual([by["1.20.9"].expect, by["1.20.10"].expect, by["1.21.4"].expect, by["1.21.2"].expect], ["affected", "not_affected", "cant_tell", "cant_tell"], "the owner's answer and (labellers proven on one checked case here) the agreed label; queued and set-aside cases count for nothing");
  assert.deepEqual(by["1.21.2"].set_aside, { reason: "source_wrong", ref: adv });
  assert.deepEqual(by["1.20.9"].product, { id: "golang:go", strength: "A", via: "cpe", exact: true });
  assert.deepEqual(by["1.20.9"].item, { name: "net/http", vendor: "Go standard library", version: "1.20.9" });
  assert.equal(by["1.20.9"].labels[0].by, "match-gold-labeller-1"); assert.equal(by["1.20.9"].labels[0].url, adv);
  for (const k of ["status", "stratum", "verdict_under_test", "sample", "owner", "version"]) assert.ok(k in by["1.20.9"], k);
  // the gates count them: the real engine on today's ranges, the two labelled cases right, in their strata
  const res = GT.evaluateCases(r.cases, { rangesFor: () => STD.map((x) => ({ ...x, product_id: "golang:go" })) });
  const t = GT.strataTable(res);
  assert.equal(t["affected|generic+semver|A|cna+osv+nvd"].gold_n, 1); assert.equal(t["not_affected|generic+semver|A|cna+osv+nvd"].gold_n, 1);
  assert.ok(Object.values(t).every((x) => x.gold_errors === 0));
  // read back: the working fields come back as they were
  const back = G.openCaseStore(join(d, "gold"), "gold").items.get(w.case_id);
  assert.deepEqual([back.product, back.vendor, back.product_id, back.version, back.set_aside, back.source_page], ["net/http", "Go standard library", "golang:go", "1.21.2", "source-wrong", adv]);
  // a fixed-build case labelled not affected is written as the build compares it
  assert.equal(G.expectOf({ ...b, verdict_under_test: "fixed_in_build" }, "gold", true), "fixed_in_build");
  // silver: the sources that agree
  const sd = tmp(), ss = G.openCaseStore(join(sd, "silver"), "silver"), sv = G.silverVersions(STD)[0];
  ss.replace([{ case_id: G.caseId("CVE-2023-39325", "golang:go", sv.version), cve: "CVE-2023-39325", vendor: "Go standard library", product: "net/http", product_id: "golang:go", strength: "A", version: sv.version, verdict_expected: sv.expected, sources: sv.answers, verdict_under_test: sv.expected, stratum: "x" }]);
  ss.save({ made_at: "2026-11-29T00:00:00Z" });
  const sr = GT.readCases(readdirSync(join(sd, "silver")).map((f) => ({ name: f, json: json(join(sd, "silver", f)) })), "silver");
  assert.deepEqual(sr.problems, []); assert.deepEqual(sr.cases[0].agree, ["cna", "nvd", "osv"]);
  const fc = GT.falseClear(GT.evaluateCases(sr.cases, { rangesFor: () => STD.map((x) => ({ ...x, product_id: "golang:go" })) }));
  assert.equal(fc.n, sv.expected === "not_affected" ? 1 : 0, "three-source silver counts toward the false-clear bar");
});

test("proofOf: the gold desk's own figures, and the false-clear bar's progress from the match build's meta", () => {
  const cfg = goldConfig(), p = proofOf({ gold: [], silver: [], meta: { false_clear: { n: 10, errors: 1, proven: false } }, cfg });
  assert.equal(p.false_clear.needed, G.samplesNeeded(1, { precision: 0.999 }));
  assert.deepEqual(p.false_clear.counted_by_build, { n: 10, errors: 1, proven: false });
  assert.equal(p.labellers.ai_ok, false); assert.match(p.note, /meta\.json/);
});

/* ---------- the desk ---------- */
test("goldQueue: queued and due cases grouped by CVE and product, at most per_call a group, the emptiest strata first", () => {
  const now = Date.parse("2026-11-29T00:00:00Z"), items = new Map();
  const put = (id, o) => items.set(id, { case_id: id, cve: id.split("/")[0], product_id: "v:p", vendor: "V", product: "P", stratum: "s1", ...o });
  put("CVE-2026-1/0000000001", { status: "queued" }); put("CVE-2026-1/0000000002", { status: "queued" }); put("CVE-2026-1/0000000003", { status: "queued" });
  put("CVE-2026-2/0000000001", { status: "failed", next_at: "2026-11-28T00:00:00Z", stratum: "s2" });
  put("CVE-2026-3/0000000001", { status: "unreachable", next_at: "2026-11-30T00:00:00Z" });
  put("CVE-2026-4/0000000001", { status: "agreed", sample: true }); put("CVE-2026-4/0000000002", { status: "agreed" });
  put("CVE-2026-5/0000000001", { status: "set-aside" });
  const q = G.goldQueue(items, { now, perCall: 2 });
  assert.deepEqual(q.queue.map((g) => [g.cve, g.ids.length]), [["CVE-2026-2", 1], ["CVE-2026-1", 2], ["CVE-2026-1", 1]], "s2 has no labelled case, s1 has two");
  assert.deepEqual([q.counts.queued, q.counts.retry, q.counts.waiting, q.counts.labelled, q.counts.owner, q.counts.set_aside], [3, 1, 1, 2, 1, 1]);
});

const GL_REC = json(join(DX, "records", "CVE-2026-136869.json"));
const GL_RAW = "https://raw.githubusercontent.com/gl-inet/CVE-issues/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md";
const glCase = (version, verdict) => G.newGoldCase({ case_id: G.caseId("CVE-2026-136869", "gl.inet:gl-sft1200", version), cve: "CVE-2026-136869", vendor: "GL.iNet", product: "GL-SFT1200", product_id: "gl.inet:gl-sft1200", strength: "A", version, verdict, stratum: `${verdict}|generic|A|cna+ai` }, "2026-11-29T00:00:00Z");
function glDeps(replies, seen = []) {
  return { fetchRecord: async (cve) => (cve === "CVE-2026-136869" ? GL_REC : null),
    fetchPage: async (url) => (url === GL_RAW ? { ok: true, status: 200, type: "text/plain; charset=utf-8", text: GL } : { ok: false, code: "http-404" }),
    call: async (role, prompt, o) => { seen.push({ role, prompt, model: o.model, job: o.job }); return replies[role] || { ok: false, error: true }; } };
}
const glCtx = (deps, cases) => ({ deps, cfg: deskConfig(), now: () => Date.parse("2026-11-29T00:00:00Z"), model: (r) => ({ "match-gold-labeller-1": "sonnet", "match-gold-labeller-2": "opus" })[r], halt() {}, timeoutMs: () => 60000, cases });

test("goldGroup on GL.iNet's real advisory: both labellers read it separately, never shown the verdict, and their agreement is the label", async () => {
  const a = glCase("4.8.2", "affected"), b = glCase("4.8.3", "not_affected"), cases = new Map([[a.case_id, a], [b.case_id, b]]), seen = [];
  const answers = { answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }, { n: 1, answer: "not_affected", quote: "GL-SFT1200 fixed in 4.8.3" }] };
  const split = { answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }, { n: 1, answer: "cant_tell", quote: "" }] };
  const g = { cve: "CVE-2026-136869", product_id: "gl.inet:gl-sft1200", vendor: "GL.iNet", product: "GL-SFT1200", ids: [a.case_id, b.case_id] };
  const out = new Map(await goldGroup(g, glCtx(glDeps({ "match-gold-labeller-1": { ok: true, json: answers }, "match-gold-labeller-2": { ok: true, json: split } }, seen), cases)));
  assert.deepEqual(seen.map((s) => [s.role, s.model, s.job]), [["match-gold-labeller-1", "sonnet", "match-gold"], ["match-gold-labeller-2", "opus", "match-gold"]]);
  assert.notEqual(seen[0].prompt.slice(0, 200), seen[1].prompt.slice(0, 200), "different prompts");
  for (const s of seen) {
    assert.ok(s.prompt.includes("GL-SFT1200 fixed in 4.8.3"), "the advisory is in the prompt");
    assert.ok(!s.prompt.includes("cna+ai") && !s.prompt.includes("verdict_under_test") && !s.prompt.includes("stratum"), "never the verdict or its stratum");
    assert.ok(!s.prompt.includes(row0desc()), "never the CVE description");
  }
  const x = out.get(a.case_id), y = out.get(b.case_id);
  assert.equal(x.status, "agreed"); assert.equal(x.label, "affected"); assert.equal(x.advisory, "https://github.com/gl-inet/CVE-issues/blob/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md");
  assert.equal(x.page.chars, M.pageText(GL, "text/plain").length); assert.equal(x.page.sent, x.page.chars, "a short page is sent whole"); assert.equal(x.page.text, undefined, "never the page text");
  assert.deepEqual(x.labels.map((l) => [l.n, l.model, l.answer]), [[1, "sonnet", "affected"], [2, "opus", "affected"]]);
  assert.equal(y.status, "disputed"); assert.equal(y.why, "disagreement");
});
const row0desc = () => (GL_REC.containers.cna.descriptions[0].value || "").slice(0, 60);

test("goldGroup: no record, a failed call, a bad reply and a stop for no credit or a limit", async () => {
  const a = glCase("4.8.2", "affected"), cases = new Map([[a.case_id, a]]), g = { cve: "CVE-2026-136869", product_id: "gl.inet:gl-sft1200", vendor: "GL.iNet", product: "GL-SFT1200", ids: [a.case_id] };
  const ok = { ok: true, json: { answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }] } };
  const noRec = await goldGroup({ ...g, cve: "CVE-2026-1" }, glCtx(glDeps({}), new Map([[a.case_id, { ...a, cve: "CVE-2026-1" }]])));
  assert.equal(noRec[0][1].status, "unreachable"); assert.equal(noRec[0][1].code, "record-unreachable"); assert.ok(noRec[0][1].next_at);
  const failed = await goldGroup(g, glCtx(glDeps({ "match-gold-labeller-1": ok, "match-gold-labeller-2": { ok: false, error: true } }), cases));
  assert.equal(failed[0][1].status, "failed"); assert.equal(failed[0][1].code, "labeller-2-call-failed");
  const bad = await goldGroup(g, glCtx(glDeps({ "match-gold-labeller-1": { ok: true, json: { nope: 1 } }, "match-gold-labeller-2": ok }), cases));
  assert.equal(bad[0][1].code, "labeller-1-shape");
  for (const [k, why] of [["credit", "no credit"], ["limit", "usage limit reached"]]) {
    let halted = null; const ctx = { ...glCtx(glDeps({ "match-gold-labeller-1": ok, "match-gold-labeller-2": { ok: false, [k]: true } }), cases), halt: (r) => { halted = r; } };
    assert.deepEqual(await goldGroup(g, ctx), []); assert.equal(halted, why);
  }
});

test("run match-gold: labels stored by year, the queue measured, the heartbeat stamped; a no-credit stop is recorded for the alert", async () => {
  const d = tmp(), store = G.openCaseStore(join(d, "gold"), "gold"), a = glCase("4.8.2", "affected"), b = glCase("4.8.3", "not_affected");
  store.put(a.case_id, a); store.put(b.case_id, b); store.save();
  const reply = { ok: true, json: { answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }, { n: 1, answer: "not_affected", quote: "GL-SFT1200 fixed in 4.8.3" }] } };
  const status = join(d, "status.json"), logs = [];
  const r = await run("match-gold", { deps: glDeps({ "match-gold-labeller-1": reply, "match-gold-labeller-2": reply }), storeDir: join(d, "gold"), statusFile: status, deskFile: join(d, "desk.json"), writeLog: (l) => logs.push(l), log: () => {} });
  assert.equal(r.stop, null); assert.equal(r.results.length, 2); assert.ok(r.results.every((x) => x.status === "agreed"));
  assert.ok(existsSync(join(d, "gold", "2026.json"))); assert.deepEqual(readdirSync(join(d, "gold")), ["2026.json"]);
  const file = json(join(d, "gold", "2026.json")); assert.equal(file.kind, "gold"); assert.deepEqual(GT.readCases([{ name: "2026.json", json: file }], "gold").problems, []);
  const st = json(status); assert.ok(st.last_match_gold_at); assert.match(st.match_gold_note, /agreed 2/);
  assert.ok(json(join(d, "desk.json"))["match-gold"].backfill_done_at, "the first gold set is labelled");
  assert.match(logs[0].model, /match-gold-labeller-1 and match-gold-labeller-2/);
  // a stop for no credit leaves the cases queued and records match_stop
  const d2 = tmp(), s2 = G.openCaseStore(join(d2, "gold"), "gold"); s2.put(a.case_id, a); s2.save();
  const r2 = await run("match-gold", { deps: glDeps({ "match-gold-labeller-1": { ok: false, credit: true }, "match-gold-labeller-2": reply }), storeDir: join(d2, "gold"), statusFile: join(d2, "status.json"), deskFile: join(d2, "desk.json"), writeLog: () => {}, log: () => {} });
  assert.equal(r2.stop, "no credit"); assert.equal(json(join(d2, "status.json")).match_stop["match-gold"].reason, "no credit");
  assert.equal(G.openCaseStore(join(d2, "gold"), "gold").items.get(a.case_id).status, "queued");
});

/* ---------- prompts, roles and cost ---------- */
test("the labellers' rules are in docs/jobs.md, different for each, and the roles are frozen: labeller 1 on Sonnet, labeller 2 on Opus", () => {
  const md = readFileSync(join(ROOT, "docs", "jobs.md"), "utf8"), b = PR.promptBlocks(md), models = json(join(ROOT, "config", "models.json"));
  assert.notEqual(b["match-gold-labeller-1"], b["match-gold-labeller-2"]);
  for (const role of PR.GOLD_ROLES) { assert.ok(b[role].length > 400); assert.match(b[role], /Shape: \{"answers"/); assert.ok(models.frozen.includes(role)); }
  assert.deepEqual(models.roles["match-gold-labeller-1"], { model: "sonnet", max_turns: 1, tools: "none", timeout_min: 6 });
  assert.deepEqual(models.roles["match-gold-labeller-2"], { model: "opus", max_turns: 1, tools: "none", timeout_min: 6 });
  assert.deepEqual(M.ROLES["match-gold"], { label1: "match-gold-labeller-1", label2: "match-gold-labeller-2" });
  assert.throws(() => PR.goldLabellerPrompt("match-range-reader", {}), /not a gold labeller/);
  const p = PR.goldLabellerPrompt("match-gold-labeller-1", { cve: "CVE-2026-136869", vendor: "GL.iNet", product: "GL-SFT1200", versions: ["4.8.2"], url: GL_RAW, text: GL });
  assert.match(p, /"versions":\[\{"n":0,"version":"4\.8\.2"\}\]/);
  // a long page: the labellers get its passages (the CVE id, the product, the versions under test, range statements), at most
  // EXCERPT_MAX characters, with the deciding lines; their quotes are checked against the whole page (goldGroup, checkLabels)
  const NEWS = M.pageText(readFileSync(new URL("../fixtures/match-desk/fetched-2026-11-29/openssl-NEWS.md", import.meta.url), "utf8"), "text/plain");
  const g = { cve: "CVE-2025-69421", vendor: "OpenSSL", product: "OpenSSL", versions: ["3.6.0", "3.6.1", "3.5.4"], url: "https://raw.githubusercontent.com/openssl/openssl/master/NEWS.md", text: NEWS };
  const lp = PR.goldLabellerPrompt("match-gold-labeller-2", g), sent = PR.splitPrompt(lp).user;
  assert.ok(sent.length < M.EXCERPT_MAX + 1500 && NEWS.length > 100000, `${sent.length}`);
  for (const q of ["OpenSSL 3.6.1 is a security patch release", "Fixed NULL Pointer Dereference in `PKCS12_item_decrypt_d2i_ex()` function."]) assert.ok(M.quoteOnPage(q, sent), q);
  const lab = G.checkLabels({ answers: [{ n: 0, answer: "affected", quote: "Major changes between OpenSSL 3.6.0 and OpenSSL 3.6.1" }, { n: 1, answer: "not_affected", quote: "OpenSSL 3.6.1 is a security patch release" }, { n: 2, answer: "cant_tell", quote: "" }] }, { versions: g.versions, page: NEWS });
  assert.deepEqual(lab.labels.map((l) => [l.answer, l.code]), [["affected", null], ["not_affected", null], ["cant_tell", null]]);
  const routine = json(join(ROOT, "routines.json")).routines.find((x) => x.key === "match-gold");
  assert.equal(routine.active, false, "ships off"); assert.equal(routine.workflow, "match-desk.yml"); assert.equal(routine.status_key, "last_match_gold_at");
});

test("costEstimate: tokens x PRICES through estimateCost, billed as one-turn cache writes; measuredTokens reads the ledger", () => {
  const e = G.costEstimate({ cases: 299, perCall: 2, overheadTokens: 3000, promptChars: 3500, pageChars: [3500, 10500], outTokens: 700, charsPerToken: 3.5, estimateCost: (l) => estimateCost(l, PRICES) });
  assert.equal(e.calls_per_labeller, 150);
  assert.equal(e.page_chars_mean, 7000);
  assert.equal(e.input_tokens_per_call, 3000 + 1000 + 2000);
  // sonnet: 6000 x $2 x 1.25 + 700 x $10 per million; opus: 6000 x $5 x 1.25 + 700 x $25
  assert.equal(e.labellers[1].per_call_usd, estimateCost({ model: "sonnet", cache_write: 6000, out: 700 }));
  assert.equal(e.labellers[1].per_call_usd, 0.022);
  assert.equal(e.labellers[2].per_call_usd, 0.055);
  assert.equal(e.usd, Math.round((0.022 + 0.055) * 150 * 100) / 100);
  assert.ok(e.usd_if_every_page_at_cut > e.usd);
  const t = measuredTokens([{ ok: true, served: "api", role: "library-auditor", job: "library", in: 2, cache_write: 3000, out: 600 }, { ok: true, served: "api", role: "library-auditor", job: "library", in: 2, cache_write: 9000, out: 800 }, { ok: true, served: "subscription", role: "researcher", in: 5, out: 5 }]);
  assert.deepEqual([t.overhead, t.out, t.lines], [3002, 600, 2]);
  const g = measuredTokens([{ ok: true, served: "api", role: "match-gold-labeller-1", job: "match-gold", in: 2, cache_write: 5000, out: 300 }, { ok: true, served: "api", role: "library-auditor", job: "library", in: 2, cache_write: 3000, out: 900 }]);
  assert.equal(g.out, 300, "the labellers' own lines once there are any");
});

/* ---------- follow-ups: the scheme's predecessor, the false-clear top-up, coverage, ground truth, the Go advisory ---------- */
test("predecessor: below a bound ending in zero, the scheme's own rule where one is defined; none where it is not", () => {
  assert.equal(G.predecessor("1.20.0", "semver"), "1.19.0", "the 1.19.x family");
  assert.equal(G.predecessor("2.0.0", "semver"), "1.0.0");
  assert.equal(G.predecessor("v1.20.0", "semver"), "v1.19.0");
  assert.equal(G.predecessor("3.0", "python"), "2.0");
  assert.equal(G.predecessor("2024-03-01", "date"), "2024-02-29", "the day before, leap year");
  assert.equal(G.predecessor("20240301", "date"), "20240229");
  for (const [v, s] of [["1.21.0-0", "semver"], ["0.0.0", "semver"], ["4.2.0", "rpm"], ["1:2.0-1", "deb"], ["17.3.0", "cisco_ios"], ["10.0.19045.0", "windows_build"], ["1.20.1", "semver"]]) assert.equal(G.predecessor(v, s), null, `${v} ${s}`);
  // on the real Go ranges: NVD's own start 1.20.0 now has 1.19.0 below it, where the sources really disagree
  const pv = G.probeVersions(STD, 16);
  assert.ok(pv.includes("1.19.0"));
  assert.deepEqual(["cna", "nvd", "osv"].map((s) => G.sourceAnswer(STD.filter((r) => r.src === s), "1.19.0")), ["in", "out", "in"], "the assigner and OSV say every version before 1.20.10; NVD starts at 1.20.0");
  assert.ok(!G.silverVersions(STD, { max: 16 }).some((x) => x.version === "1.19.0"), "a disagreement is never silver");
});

test("topUpTargets: when silver falls short of the false-clear bar, the clearing strata are raised in turn from their own candidates", () => {
  const mkC = (s, verdict, n) => Array.from({ length: n }, (_, i) => ({ case_id: `CVE-2026-${i}/${s}`, stratum: s, verdict }));
  const cands = [...mkC("na|semver", "not_affected", 50), ...mkC("na|rpm", "not_affected", 5), ...mkC("fb|deb", "fixed_in_build", 20), ...mkC("af|semver", "affected", 50)];
  const base = () => 10, have = new Map([["na|semver", 4]]);
  const t = G.topUpTargets({ base, cands, have, need: 60, held: 4 });
  assert.equal(t.target("af|semver"), 10, "an affected stratum is never topped up");
  assert.equal(t.target("na|rpm"), 10, "the base target stands as the floor; only 5 candidates exist, and the top-up never counts more than those");
  assert.equal(t.gap, 0);
  const extra = (s) => t.target(s) - (have.get(s) || 0);
  assert.equal(4 + Math.min(extra("na|semver"), 50) + Math.min(extra("na|rpm"), 5) + Math.min(extra("fb|deb"), 20), 60, "held plus planned reach the bar");
  const short = G.topUpTargets({ base, cands, have, need: 500, held: 4 });
  assert.equal(short.gap, 500 - 4 - 50 - 5 - 20, "what the candidates cannot cover is reported, never invented");
  assert.equal(G.topUpTargets({ base, cands, need: 0 }).target("na|semver"), 10, "with silver enough, the base target stands");
});

const GO_PAGE = readFileSync(join(FX, "fetched-2026-11-29", "go-GO-2023-2102.html"), "utf8");
const GO_REC = json(join(FX, "cvelist", "CVE-2023-39325.json"));
test("goldGroup on the Go team's own advisory (pkg.go.dev, found through the assigner's advisory pages): both labellers, quotes word for word", async () => {
  const adv = json(join(ROOT, "config", "match", "advisory-hosts.json"));
  assert.deepEqual(M.advisoryLinks(GO_REC, 2).map((l) => l.url), [], "untagged, and \"Go standard library\" is no host");
  assert.deepEqual(M.advisoryLinks(GO_REC, 2, adv).map((l) => [l.url, l.why]), [["https://pkg.go.dev/vuln/GO-2023-2102", "assigner's advisory"]]);
  const vs = ["1.20.9", "1.20.10", "1.21.2", "1.19.0"], cs = vs.map((v) => G.newGoldCase({ case_id: G.caseId("CVE-2023-39325", "golang:go", v), cve: "CVE-2023-39325", vendor: "Go standard library", product: "net/http", product_id: "golang:go", strength: "A", version: v, verdict: "affected", stratum: "affected|semver|A|cna+nvd+osv" }, "2026-11-29T02:00:00Z"));
  const Q = "before go1.20.10, from go1.21.0-0 before go1.21.3";
  const r1 = { ok: true, json: { answers: [{ n: 0, answer: "affected", quote: Q }, { n: 1, answer: "not_affected", quote: Q }, { n: 2, answer: "affected", quote: Q }, { n: 3, answer: "affected", quote: "net/http is affected before go1.20.10" }] } };
  const r2 = { ok: true, json: { answers: [{ n: 0, answer: "affected", quote: Q }, { n: 1, answer: "not_affected", quote: Q }, { n: 2, answer: "affected", quote: Q }, { n: 3, answer: "affected", quote: Q }] } };
  const seen = [], deps = { fetchRecord: async () => GO_REC, fetchPage: async (u) => (u === "https://pkg.go.dev/vuln/GO-2023-2102" ? { ok: true, status: 200, type: "text/html; charset=utf-8", text: GO_PAGE } : { ok: false, code: "http-404" }),
    call: async (role, prompt, o) => { seen.push({ role, prompt }); return role === "match-gold-labeller-1" ? r1 : r2; } };
  const out = new Map(await goldGroup({ cve: "CVE-2023-39325", product_id: "golang:go", vendor: "Go standard library", product: "net/http", ids: cs.map((c) => c.case_id) }, glCtx(deps, new Map(cs.map((c) => [c.case_id, c])))));
  assert.equal(seen.length, 2);
  for (const s of seen) { assert.ok(s.prompt.includes(Q), "the page's own line is in the prompt"); assert.ok(!s.prompt.includes("affected|semver"), "never the stratum"); }
  const st = vs.map((v) => out.get(G.caseId("CVE-2023-39325", "golang:go", v)));
  assert.deepEqual(st.map((c) => [c.version, c.status, c.label]), [["1.20.9", "agreed", "affected"], ["1.20.10", "agreed", "not_affected"], ["1.21.2", "agreed", "affected"], ["1.19.0", "disputed", null]],
    "labeller 1's quote for 1.19.0 adds words the page does not have, so it is not on the page: cant_tell, a disagreement for the owner");
  assert.ok(M.quoteOnPage("net/http before go1.20.10", M.pageText(GO_PAGE, "text/html")), "line breaks count as spaces: the table's two cells read as one line");
  assert.equal(st[3].labels[0].code, "quote-not-on-page");
  assert.equal(st[0].advisory, "https://pkg.go.dev/vuln/GO-2023-2102");
});
