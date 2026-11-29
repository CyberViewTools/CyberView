// The owner's review packet of the gold set (match schema 12.4): the CSV and the phone-readable .md, and his answers back
// from a committed file or a GitHub issue. No network, no model, no gh: the cases are built from the real GL.iNet advisory
// case of tests/fixtures/match-desk/ with quotes copied from that page.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as G from "../../scripts/lib/match-gold.mjs";
import * as RV from "../../scripts/lib/match-review.mjs";
import { writePacket, applyText } from "../../scripts/match-review.mjs";

const ADV = "https://github.com/gl-inet/CVE-issues/blob/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md";
const Q = "GL-SFT1200 fixed in 4.8.3";
function kase(version, { l1 = "affected", l2 = "affected", sample = false } = {}) {
  const c = G.newGoldCase({ case_id: G.caseId("CVE-2026-136869", "gl.inet:gl-sft1200", version), cve: "CVE-2026-136869", vendor: "GL.iNet", product: "GL-SFT1200", product_id: "gl.inet:gl-sft1200", strength: "A", version, verdict: "affected", stratum: "affected|generic|A|cna" }, "2026-11-29T00:00:00Z");
  const lab = (answer) => ({ answer, quote: answer === "cant_tell" ? "" : Q, code: null, role: "r", model: "m", call: "c", at: "t" });
  return G.settleCase({ ...c, sample }, lab(l1), lab(l2), { advisory: ADV, page: { sha256: "h", chars: 1 }, at: "2026-11-29T01:00:00Z" });
}

test("the packet's columns are exactly those of schema 12.4, in order", () => {
  assert.deepEqual(RV.COLUMNS, ["case_id", "cve", "vendor", "product", "product_id", "version", "advisory", "labeller_1_answer", "labeller_1_quote", "labeller_2_answer", "labeller_2_quote", "why", "owner_answer", "owner_note"]);
  assert.deepEqual(RV.OWNER_ANSWERS, ["affected", "not_affected", "cant_tell", "source_wrong"]);
  assert.equal(RV.MAX_CASES, 50);
});

test("packetCases: only cases waiting for the owner, disagreements first, at most 50, never one already sent in another packet", () => {
  const cases = [kase("4.8.2", { sample: true }), kase("4.8.3", { l2: "not_affected" }), kase("4.8.4"), kase("4.7.0", { l1: "cant_tell" })];
  const p = RV.packetCases(cases, { date: "2026-11-29" });
  assert.deepEqual(p.map((c) => [c.version, c.status]), [...p.filter((c) => c.status === "disputed").map((c) => [c.version, "disputed"]), ["4.8.2", "agreed"]]);
  assert.equal(p.length, 3, "the agreed case outside the sample stays out");
  assert.equal(p[0].status, "disputed");
  const sent = cases.map((c) => ({ ...c, packet: "2026-11-28" }));
  assert.equal(RV.packetCases(sent, { date: "2026-11-29" }).length, 0);
  assert.equal(RV.packetCases(sent, { date: "2026-11-29", again: true }).length, 3);
  const many = Array.from({ length: 70 }, (_, i) => ({ ...kase(`4.${i}.0`, { l2: "not_affected" }) }));
  assert.equal(RV.packetCases(many, { date: "d" }).length, 50);
  assert.equal(RV.packetCases(many, { date: "d", max: 500 }).length, 50, "never more than 50");
});

test("packetRow, CSV and .md: everything needed to decide, the labellers' answers in words, quotes kept safe for a spreadsheet", () => {
  const row = RV.packetRow(kase("4.8.3", { l2: "cant_tell" }));
  assert.deepEqual(Object.keys(row), RV.COLUMNS);
  assert.deepEqual([row.vendor, row.product, row.product_id, row.version, row.advisory, row.labeller_1_answer, row.labeller_1_quote, row.labeller_2_answer, row.labeller_2_quote, row.why, row.owner_answer], ["GL.iNet", "GL-SFT1200", "gl.inet:gl-sft1200", "4.8.3", ADV, "affected", Q, "can't tell", "", "disagreement", ""]);
  const odd = { ...row, labeller_1_quote: '=HYPERLINK("x"), "fixed", and\nmore' };
  const csv = RV.toCsv([row, odd]), back = RV.parseCsv(csv);
  assert.deepEqual(back[0], RV.COLUMNS);
  assert.deepEqual(back[1], RV.COLUMNS.map((k) => row[k]));
  assert.equal(back[2][RV.COLUMNS.indexOf("labeller_1_quote")], "'" + odd.labeller_1_quote, "a formula is never run by a spreadsheet");
  assert.ok(csv.endsWith("\r\n"));
  const md = RV.toMarkdown([row, { ...row, product: "GL-[SFT]1200 <b>" }], { date: "2026-11-29" });
  assert.match(md, /^# Match review packet 2026-11-29/);
  assert.ok(md.includes(`\`${row.case_id}\``));
  assert.match(md, /CyberView Tools AI labellers/);
  assert.ok(md.includes("GL-\\[SFT\\]1200 \\<b\\>"), "Markdown and HTML marks are shown as text");
  assert.ok(!md.includes("verdict_under_test") && !md.includes("affected|generic"), "never CyberView's verdict or its stratum");
});

test("readAnswers: the filled CSV (also pasted in an issue inside a fence) or one line per case; wrong answers are named", () => {
  const a = kase("4.8.2"), b = kase("4.8.3", { l2: "not_affected" });
  const rows = [a, b].map(RV.packetRow); rows[0].owner_answer = "affected"; rows[1].owner_answer = "Not affected"; rows[1].owner_note = "fixed in 4.8.3, per the advisory";
  const csv = RV.toCsv(rows);
  assert.deepEqual(RV.readAnswers(csv).answers, [{ case_id: a.case_id, answer: "affected", note: "" }, { case_id: b.case_id, answer: "not_affected", note: "fixed in 4.8.3, per the advisory" }]);
  assert.deepEqual(RV.readAnswers(`Here you go:\n\n\`\`\`csv\n${csv}\`\`\`\nthanks`).answers.length, 2);
  const lines = RV.readAnswers(`${a.case_id} source_wrong the page lists the wrong model\n- \`${b.case_id}\`: can't tell`);
  assert.deepEqual(lines.answers, [{ case_id: a.case_id, answer: "source_wrong", note: "the page lists the wrong model" }, { case_id: b.case_id, answer: "cant_tell", note: "" }]);
  rows[0].owner_answer = "maybe"; const bad = RV.readAnswers(RV.toCsv(rows));
  assert.equal(bad.answers.length, 1); assert.match(bad.errors[0], /"maybe" is not one of/);
  assert.match(RV.readAnswers("lgtm").errors[0], /no answers found/);
  assert.equal(RV.readAnswers(RV.toCsv([RV.packetRow(a)])).answers.length, 0, "an empty owner_answer is not an answer");
});

test("applyAnswers: the owner's label counts, source_wrong sets the case aside with the advisory as the reason, a new answer replaces an old one", () => {
  const a = kase("4.8.2", { sample: true }), b = kase("4.8.3", { l2: "not_affected" }), c = kase("4.8.4", { l2: "cant_tell" }), items = new Map([a, b, c].map((x) => [x.case_id, x]));
  const r = RV.applyAnswers(items, [{ case_id: a.case_id, answer: "affected", note: "" }, { case_id: b.case_id, answer: "source_wrong", note: "wrong model" }, { case_id: c.case_id, answer: "cant_tell", note: "" }, { case_id: "CVE-2026-1/0000000000", answer: "affected" }], { via: "file match/review/2026-11-29.csv", at: "2026-11-29T02:00:00Z" });
  assert.deepEqual([r.applied, r.unknown], [3, ["CVE-2026-1/0000000000"]]);
  const x = items.get(a.case_id), y = items.get(b.case_id), z = items.get(c.case_id);
  assert.deepEqual([x.status, x.verdict_expected, x.owner.was, x.label], ["checked", "affected", "agreed", "affected"]);
  assert.deepEqual(G.goldLabel(x, false), { label: "affected", by: "owner" });
  assert.deepEqual([y.status, y.set_aside, y.source_page, y.owner.was], ["set-aside", "source-wrong", ADV, "disputed"]);
  assert.equal(G.goldLabel(y, true), null);
  assert.deepEqual([z.status, z.set_aside], ["set-aside", "owner-cant-tell"]);
  assert.equal(G.needsOwner(x), false);
  const again = RV.applyAnswers(items, [{ case_id: a.case_id, answer: "affected", note: "" }]); assert.equal(again.unchanged, 1);
  RV.applyAnswers(items, [{ case_id: a.case_id, answer: "not_affected", note: "misread" }], { at: "2026-11-30T00:00:00Z" });
  const x2 = items.get(a.case_id); assert.deepEqual([x2.owner.answer, x2.owner.prev.answer, x2.owner.was], ["not_affected", "affected", "agreed"]);
  assert.equal(G.labellerAccuracy([x2], { minChecked: 1 }).sample.right, 0, "the sample measures the agreed label against the owner");
});

test("issueAllowed: only an issue labelled match-review from the repository's owner, a member or a collaborator is read", () => {
  const is = (assoc, labels = [{ name: "match-review" }]) => ({ number: 1, author_association: assoc, labels });
  assert.ok(RV.issueAllowed(is("OWNER")) && RV.issueAllowed(is("MEMBER")) && RV.issueAllowed(is("COLLABORATOR")));
  for (const a of ["CONTRIBUTOR", "FIRST_TIME_CONTRIBUTOR", "NONE", ""]) assert.equal(RV.issueAllowed(is(a)), false, a);
  assert.equal(RV.issueAllowed(is("OWNER", [{ name: "bug" }])), false);
  assert.equal(RV.issueAllowed(is("OWNER", ["match-review"])), true);
});

test("writePacket and applyText on files: the packet is written, a started packet is never written over, answers come back", () => {
  const d = mkdtempSync(join(tmpdir(), "match-review-")), store = G.openCaseStore(join(d, "gold"), "gold");
  const a = kase("4.8.2", { sample: true }), b = kase("4.8.3", { l2: "not_affected" }); store.put(a.case_id, a); store.put(b.case_id, b);
  assert.equal(writePacket(store, { date: "2026-11-29", dir: join(d, "review") }), 2);
  const csv = readFileSync(join(d, "review", "2026-11-29.csv"), "utf8"), md = readFileSync(join(d, "review", "2026-11-29.md"), "utf8");
  assert.equal(RV.parseCsv(csv).length, 3); assert.ok(md.includes(b.case_id));
  assert.equal(store.items.get(a.case_id).packet, "2026-11-29");
  // the owner fills one row and commits it
  const rows = RV.parseCsv(csv); rows[1][RV.COLUMNS.indexOf("owner_answer")] = "not_affected";
  writeFileSync(join(d, "review", "2026-11-29.csv"), rows.map((r) => r.map((x) => (/[",\n]/.test(x) ? `"${x.replace(/"/g, '""')}"` : x)).join(",")).join("\n"));
  const c = kase("4.8.9", { l2: "not_affected" }); store.put(c.case_id, c);
  assert.equal(writePacket(store, { date: "2026-11-29", dir: join(d, "review") }), 0, "his answers are not written over");
  const res = applyText(store, readFileSync(join(d, "review", "2026-11-29.csv"), "utf8"), { via: "file", at: "2026-11-29T03:00:00Z" });
  assert.equal(res.applied, 1); store.save();
  const back = G.openCaseStore(join(d, "gold"), "gold"); assert.equal(back.items.get(b.case_id).status, "checked");
  assert.equal(writePacket(back, { date: "2026-11-30", dir: join(d, "review") }), 1, "the next day's packet holds the new case; the one left open in the 29th's packet stays there to be answered");
  assert.ok(existsSync(join(d, "review", "2026-11-30.md")));
});

test("ownerReport: a short phone-readable report from the match build's meta.json and the gold desk's proof.json", () => {
  const meta = { built_at: "2026-11-29T03:00:00Z", ok: true,
    coverage: { cves_with_ranges: 251234, by_source_pct: { cna_pct: 61.2, nvd_pct: 70.4 }, ranges_resolved_pct: 93.1, names: { products: 180000, unresolved: 2062 }, cases: { raw_decisive_pct: 88.5, published_decisive_pct: 10 } },
    ground_truth: { cves: 1000, compared: 9000, agree_pct: 0.9912, false_not_affected: 0, false_affected: 12, check_pct: 0.31 },
    strata: { "affected|semver|A|cna+osv+nvd": { gold_n: 300, gold_errors: 0, precision: 1, proven: true, need: 0 }, "not_affected|semver|A|cna+osv+nvd": { gold_n: 40, gold_errors: 1, precision: 0.975, proven: false, need: 433 } },
    false_clear: { n: 340, errors: 0, proven: false, need: 2655 }, gates: [{ gate: 1, name: "reference", ok: true }] };
  const proof = { labellers: { ai_ok: false, why: "only 3 of the 20 sample cases the owner must check first are checked", sample: { checked: 3, accuracy: 1 } }, gold: { cases: 341, waiting_for_owner: 7 } };
  const md = RV.ownerReport({ meta, proof, packets: ["2026-11-28.csv", "2026-11-29.csv"], date: "2026-11-29" });
  assert.match(md, /^# My software matching: where the proof stands \(2026-11-29\)/);
  for (const want of ["251,234", "cna 61.2%", "93.1%", "2,062", "99.1%", "False \"not affected\": 0 (target 0)", "1 of 2 strata proven", "433 more needed", "340 not-affected cases", "2655 more needed".replace("2655", "2,655"), "waiting for your answer: 7", "Review packets on file: 2 (latest 2026-11-29", "CyberView Tools AI"]) assert.ok(md.includes(want), want);
  assert.ok(md.split("\n").length < 45, "short enough for a phone");
  assert.match(RV.ownerReport({ date: "d" }), /has not run yet/);
  assert.match(RV.ownerReport({ date: "d" }), /has not written its figures yet/);
});
