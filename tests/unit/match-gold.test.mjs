// The proof of 99% (match schema 11, 12.4, 12.5, 13): sample sizes, silver, gold sampling, the labellers' answers, the gate
// and the proof, the gold desk. No network and no model: the real source documents are in tests/fixtures/match-gold/ and
// tests/fixtures/match-desk/ (READMEs there), every labeller reply is written here with quotes copied from the real advisory,
// and the verdict engine (W.matchVerdict and stratumOf, built in another slice) is a small test double named as such.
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
import { goldConfig, measuredTokens } from "../../scripts/match-gold.mjs";

const FX = new URL("../fixtures/match-gold/", import.meta.url).pathname, DX = new URL("../fixtures/match-desk/", import.meta.url).pathname, ROOT = new URL("../../", import.meta.url).pathname;
const json = (p) => JSON.parse(readFileSync(p, "utf8"));
const tmp = () => mkdtempSync(join(tmpdir(), "match-gold-"));
/** The real records of one CVE from the CVE List, NVD (the mirror of its API reply) and an OSV or CSAF document. */
function sources(id, { osv = null, csaf = null } = {}) {
  const row = compact(json(join(FX, "cvelist", `${id}.json`)));
  row.nrng = nvdEntries(json(join(FX, "nvd-mirror", `${id}.json`)));
  const extra = osv ? R.osvRanges(json(osv)).lines : csaf ? R.csafRanges(json(csaf), { url: "https://example.invalid/csaf" }).lines : [];
  return [...rangeRecords(row), ...extra.filter((l) => l.cve === id).flatMap(R.expandLine)];
}
const GO = sources("CVE-2023-39325", { osv: join(FX, "osv", "GO-2023-2102.json") });
const STD = GO.filter((r) => ["net/http", "go", "stdlib"].includes(r.product_ref.product));
const XNET = GO.filter((r) => ["golang.org/x/net/http2", "http2", "golang.org/x/net"].includes(r.product_ref.product));

// TEST DOUBLE of the verdict engine (the real W.matchVerdict and stratumOf come from the verdict slice): affected when a
// range of any source puts the version in, not affected when every range answers out, else check; stratum = verdict x
// scheme x identity strength x sources, as the contract names it.
const MV = {
  matchVerdict(item, cve, ranges) {
    const res = ranges.map((r) => W.evalRange(item.version, r).result);
    const state = res.includes("in") ? "affected" : res.length && res.every((x) => x === "out") ? "not_affected" : "check";
    return { state, confidence: "high", sources: [...new Set(ranges.map((r) => r.src))].sort(), steps: [] };
  },
  stratumOf(v, item, ranges) { return `${v.state}|${ranges.find((r) => r.scheme) ? ranges.find((r) => r.scheme).scheme : "generic"}|${item.product.strength}|${v.sources.join("+")}`; },
};

/* ---------- sample sizes ---------- */
test("sample sizes are computed: 299 / 473 / 628 for 99% at 95% with 0 / 1 / 2 errors, 2,995 for the 0.1% false-clear bar", () => {
  assert.deepEqual([0, 1, 2].map((e) => G.samplesNeeded(e)), [299, 473, 628]);
  assert.equal(G.samplesNeeded(0, { precision: 0.999 }), 2995, "about 3,000 (schema 12.1)");
  assert.equal(G.samplesNeeded(0, { precision: 0.95 }), 59, "the rule of three at 95%: ln(0.05)/ln(0.95) = 58.4");
  // the defining property at the edges: n proves it, n - 1 does not
  for (const [e, n] of [[0, 299], [1, 473], [2, 628]]) { assert.ok(G.binomCdf(e, n, 0.01) <= 0.05); assert.ok(G.binomCdf(e, n - 1, 0.01) > 0.05); }
  assert.ok(Math.abs(G.binomCdf(0, 299, 0.01) - 0.99 ** 299) < 1e-12);
  assert.ok(Math.abs(G.binomCdf(3, 10, 0.5) - 176 / 1024) < 1e-12, "exact on a small case");
  assert.ok(G.proven(299, 0) && !G.proven(298, 0) && G.proven(473, 1) && !G.proven(472, 1) && !G.proven(0, 0));
  assert.ok(G.errorUpper(299, 0) <= 0.01 && G.errorUpper(298, 0) > 0.01);
  assert.equal(G.errorUpper(0, 0), 1);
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
  assert.ok(G.probeVersions(STD).length <= 12);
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
  const g = { id: "golang:go", strength: "A", ranges: STD, names: [{ vendor: "Go standard library", product: "net/http", src: "cna" }] };
  const cands = G.goldCandidates("CVE-2023-39325", g, MV);
  assert.ok(cands.length >= 10);
  for (const c of cands) { assert.match(c.case_id, /^CVE-2023-39325\/[0-9a-f]{10}$/); assert.ok(G.DECISIVE.includes(c.verdict)); assert.match(c.stratum, /^(affected|not_affected)\|semver\|A\|cna\+nvd\+osv$/); }
  assert.equal(G.caseId("CVE-2023-39325", "golang:go", "1.20.9"), cands.find((c) => c.version === "1.20.9").case_id);
  const pick = G.pickStratified(cands, { perStratum: 3, perCve: 2 });
  assert.equal(pick.length, 4, "two strata, two per CVE in each");
  const again = G.pickStratified(cands, { perStratum: 3, perCve: 2 });
  assert.deepEqual(again.map((c) => c.case_id), pick.map((c) => c.case_id), "the same every time");
  const have = new Map([[pick[0].stratum, 3]]), more = G.pickStratified(cands, { perStratum: 3, perCve: 5, have, taken: new Set(pick.map((c) => c.case_id)) });
  assert.ok(more.every((c) => c.stratum !== pick[0].stratum), "a full stratum takes no more");
  assert.ok(more.every((c) => !pick.some((p) => p.case_id === c.case_id)));
  const grown = G.pickStratified(cands, { perStratum: (s) => (s.startsWith("affected") ? 5 : 1), perCve: 9 });
  assert.deepEqual([grown.filter((c) => c.stratum.startsWith("affected")).length, grown.filter((c) => c.stratum.startsWith("not_affected")).length], [5, 1], "a per-stratum target (a stratum with errors needs more)");
  // the reservoir keeps the same first cases a full sort would
  const rv = G.reservoir(2, "gold"); for (const c of cands) rv.add(c);
  const viaRv = G.pickStratified(rv.list(), { perStratum: 2, perCve: 9 }).map((c) => c.case_id).sort(), full = G.pickStratified(cands, { perStratum: 2, perCve: 9 }).map((c) => c.case_id).sort();
  assert.deepEqual(viaRv, full);
  // a group with no name as the record writes it gives no case (the owner must see the product as written)
  assert.deepEqual(G.goldCandidates("CVE-2023-39325", { ...g, names: [] }, MV), []);
});

test("verdictOf: an engine error is a check (ENGINE_ERROR), and the item and context carry the resolved product", () => {
  const c = { cve: "CVE-2023-39325", vendor: "Go standard library", product: "net/http", product_id: "golang:go", strength: "A", version: "1.20.9" };
  assert.deepEqual(G.verdictOf({ matchVerdict() { throw new Error("x"); }, stratumOf() {} }, c, STD), { verdict: "check", stratum: null, confidence: null, reasons: ["ENGINE_ERROR"] });
  let seen = null; G.verdictOf({ matchVerdict(item, cve, ranges, ctx) { seen = { item, cve, ctx }; return { state: "check", reason: "OPEN_RANGE" }; }, stratumOf() { return "x"; } }, c, STD);
  assert.equal(seen.item.version, "1.20.9"); assert.equal(seen.item.name, "net/http"); assert.equal(seen.cve, "CVE-2023-39325"); assert.deepEqual(seen.ctx.product, { id: "golang:go", strength: "A", how: "gold/silver case" });
  assert.equal(G.rightVerdict("fixed_in_build", "not_affected"), true);
  assert.equal(G.rightVerdict("affected", "not_affected"), false);
  assert.equal(G.rightVerdict("check", "affected"), null);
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

test("judge and proof: a counted gold case the verdict now gets wrong fails the gate; strata, verdicts and false clears are measured", () => {
  const gold = [
    ...Array.from({ length: 299 }, (_, i) => mk(i, { status: "checked", owner: { answer: "affected", was: "disputed" } })),
    mk(500, { status: "checked", stratum: "not_affected|generic|A|cna", owner: { answer: "affected", was: "disputed" } }),
    mk(501, { status: "agreed", label: "affected" }) ];
  const silver = [{ case_id: "CVE-2023-39325/aaaaaaaaaa", verdict_expected: "not_affected" }, { case_id: "CVE-2023-39325/bbbbbbbbbb", verdict_expected: "affected" }];
  const verdictFor = (c) => (c.case_id.startsWith("CVE-2026-10500") ? { verdict: "not_affected", stratum: "not_affected|generic|A|cna" } : c.case_id.endsWith("aaaaaaaaaa") ? { verdict: "not_affected", stratum: "not_affected|semver|A|cna+nvd+osv" } : c.case_id.endsWith("bbbbbbbbbb") ? { verdict: "check", stratum: null } : { verdict: "affected", stratum: "affected|generic|A|cna" });
  const j = G.judge({ gold, silver, aiOk: false, verdictFor });
  assert.equal(j.counts.gold, 300); assert.equal(j.counts.not_counted, 1, "an agreed AI label does not count while the labellers are unproven");
  assert.equal(j.failed.length, 1); assert.equal(j.failed[0].expected, "affected"); assert.equal(j.failed[0].verdict, "not_affected");
  assert.equal(j.counts.silver, 1); assert.equal(j.counts.silver_check, 1);
  const p = G.proof(j.results);
  assert.equal(p.strata["affected|generic|A|cna"].gold.n, 299); assert.equal(p.strata["affected|generic|A|cna"].proven, true);
  assert.equal(p.strata["not_affected|generic|A|cna"].proven, false);
  assert.equal(p.strata["not_affected|generic|A|cna"].more_needed, 473 - 1, "one error: 473 needed");
  assert.equal(p.strata["not_affected|semver|A|cna+nvd+osv"].silver.n, 1);
  assert.equal(p.strata["not_affected|semver|A|cna+nvd+osv"].proven, false, "silver never proves a stratum");
  assert.equal(p.verdicts.affected.proven, true);
  assert.deepEqual([p.false_clear.n, p.false_clear.errors, p.false_clear.proven], [2, 1, false]);
  assert.equal(p.false_clear.more_needed, G.samplesNeeded(1, { precision: 0.999 }) - 2);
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
  assert.equal(x.page.chars, PR.pageForModel(M.pageText(GL, "text/plain")).length); assert.equal(x.page.text, undefined, "never the page text");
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
  const d = tmp(), store = M.openStore(join(d, "gold"), G.caseShard), a = glCase("4.8.2", "affected"), b = glCase("4.8.3", "not_affected");
  store.put(a.case_id, a); store.put(b.case_id, b); store.save();
  const reply = { ok: true, json: { answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }, { n: 1, answer: "not_affected", quote: "GL-SFT1200 fixed in 4.8.3" }] } };
  const status = join(d, "status.json"), logs = [];
  const r = await run("match-gold", { deps: glDeps({ "match-gold-labeller-1": reply, "match-gold-labeller-2": reply }), storeDir: join(d, "gold"), statusFile: status, deskFile: join(d, "desk.json"), writeLog: (l) => logs.push(l), log: () => {} });
  assert.equal(r.stop, null); assert.equal(r.results.length, 2); assert.ok(r.results.every((x) => x.status === "agreed"));
  assert.ok(existsSync(join(d, "gold", "2026.json"))); assert.deepEqual(readdirSync(join(d, "gold")), ["2026.json"]);
  const st = json(status); assert.ok(st.last_match_gold_at); assert.match(st.match_gold_note, /agreed 2/);
  assert.ok(json(join(d, "desk.json"))["match-gold"].backfill_done_at, "the first gold set is labelled");
  assert.match(logs[0].model, /match-gold-labeller-1 and match-gold-labeller-2/);
  // a stop for no credit leaves the cases queued and records match_stop
  const d2 = tmp(), s2 = M.openStore(join(d2, "gold"), G.caseShard); s2.put(a.case_id, a); s2.save();
  const r2 = await run("match-gold", { deps: glDeps({ "match-gold-labeller-1": { ok: false, credit: true }, "match-gold-labeller-2": reply }), storeDir: join(d2, "gold"), statusFile: join(d2, "status.json"), deskFile: join(d2, "desk.json"), writeLog: () => {}, log: () => {} });
  assert.equal(r2.stop, "no credit"); assert.equal(json(join(d2, "status.json")).match_stop["match-gold"].reason, "no credit");
  assert.equal(M.openStore(join(d2, "gold"), G.caseShard).items.get(a.case_id).status, "queued");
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
