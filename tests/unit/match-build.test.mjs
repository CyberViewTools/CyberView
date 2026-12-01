// Measurement, gates and the back-end lookup build of My software matching (match schema 2, 11, 12.1-12.6):
// scripts/lib/match-gates.mjs (pure) and scripts/match-build.mjs. Inputs are real: CVE List records and NVD API replies
// (tests/fixtures/cve-ranges, nvd), NVD's product list (nvd-cpes), Debian's OSV record (ranges/osv) and the version vectors
// answered by each scheme's own tool (versions/). Only the case labels below are written here (see the note beside them).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, mkdirSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import * as G from "../../scripts/lib/match-gates.mjs";
import * as P from "../../scripts/lib/products.mjs";
import * as R from "../../scripts/lib/ranges.mjs";
import { compact, nvdEntries, rangeRecords } from "../../scripts/lib/cve.mjs";
import { build, referenceInputs, compactRange, idForRef, loadDict, LIMITS, cpeShard, cpeShardFiles } from "../../scripts/match-build.mjs";
import { W, matchVerdict } from "../../scripts/lib/match-verdict.mjs";

const F = new URL("../fixtures/", import.meta.url);
const json = (p) => JSON.parse(readFileSync(new URL(p, F), "utf8"));
const IDS = ["CVE-2024-6387", "CVE-2024-3400", "CVE-2023-20198", "CVE-2021-44228", "CVE-2019-0001"];
const row = (id) => ({ ...compact(json(`cve-ranges/${id}.json`)), nrng: nvdEntries(json(`nvd/${id}.json`).vulnerabilities[0].cve) });
const ROWS = IDS.map(row);
const VENDORS = JSON.parse(readFileSync(new URL("../../config/match/vendors.json", import.meta.url), "utf8"));
const RENAMES = JSON.parse(readFileSync(new URL("../../config/match/renames.json", import.meta.url), "utf8"));
function dictionary() {
  const nvd = P.emptyNvdStore(); for (const f of readdirSync(new URL("nvd-cpes/", F)).filter((f) => f.endsWith(".json"))) P.mergeNvd(nvd, P.nvdRows(json(`nvd-cpes/${f}`)));
  return P.buildDictionary({ nvd, entries: ROWS.flatMap((r) => P.corpusEntries(r)), scanner: [], kev: [], csaf: [], osv: [], config: { vendors: VENDORS, renames: RENAMES } });
}
const SSH = { id: "openbsd:openssh", strength: "A", via: "cpe", scheme: "openssh" }, PAN = { id: "paloaltonetworks:pan-os", strength: "A", via: "cpe" };
// Labels for these machinery tests (not the gold set, which the gold desk labels from vendor advisories): each restates
// what a record in tests/fixtures says for that version: NVD's configuration for OpenSSH (nvd/CVE-2024-6387.json: 8.5
// update p1, 8.6 <= v <= 9.8), Palo Alto Networks' own CVE record (cve-ranges/CVE-2024-3400.json: 10.2.0 <= v < 10.2.9-h1)
// and Debian's OSV record (ranges/osv/DEBIAN-CVE-2024-6387.json: Debian 12 fixed in 1:9.2p1-2+deb12u3).
const GOLD = { v: 1, kind: "gold", cases: [
  { id: "g-ssh-985", cve: "CVE-2024-6387", item: { name: "openssh", version: "9.8p1" }, product: SSH, expect: "not_affected", advisory: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" },
  { id: "g-ssh-85", cve: "CVE-2024-6387", item: { name: "openssh", version: "8.5p1" }, product: SSH, expect: "affected", advisory: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" },
  { id: "g-pan-h1", cve: "CVE-2024-3400", item: { name: "PAN-OS", version: "10.2.9-h1" }, product: PAN, expect: "not_affected", advisory: "https://www.cve.org/CVERecord?id=CVE-2024-3400" },
  { id: "g-pan-1029", cve: "CVE-2024-3400", item: { name: "PAN-OS", version: "10.2.9" }, product: PAN, expect: "affected", advisory: "https://www.cve.org/CVERecord?id=CVE-2024-3400" },
  { id: "g-deb-u3", cve: "CVE-2024-6387", item: { name: "openssh-server", version: "1:9.2p1-2+deb12u3", distro: { name: "debian", release: "12" } }, product: SSH, expect: "fixed_in_build", advisory: "https://osv.dev/vulnerability/DEBIAN-CVE-2024-6387" },
] };

/* ---------- the proof ---------- */
test("sample sizes of the schema (12.4): 299 / 473 / 628 cases prove 99% with 0 / 1 / 2 errors; about 3,000 prove a 0.1% false-clear rate", () => {
  assert.deepEqual([G.casesNeeded(0), G.casesNeeded(1), G.casesNeeded(2)], [299, 473, 628]);
  assert.equal(G.casesNeeded(0, G.FALSE_CLEAR), 2995);
  assert.equal(G.proven(298, 0), false); assert.equal(G.proven(299, 0), true); assert.equal(G.proven(473, 1), true); assert.equal(G.proven(472, 1), false);
  assert.equal(G.proven(0, 0), false, "no cases prove nothing");
});

/* ---------- case files ---------- */
test("case files: the shape of docs/schema.md; broken cases are reported, never used", () => {
  const ok = G.readCases([{ name: "a.json", json: GOLD }], "gold");
  assert.equal(ok.cases.length, 5); assert.deepEqual(ok.problems, []); assert.equal(ok.cases[0].kind, "gold");
  const bad = G.readCases([{ name: "b.json", json: { v: 1, kind: "gold", cases: [{ id: "x", cve: "CVE-24-1", item: {}, product: { id: "a:b", strength: "Z" }, expect: "yes" }, GOLD.cases[0], GOLD.cases[0],
    { ...GOLD.cases[1], id: "aside", set_aside: { reason: "source_wrong" } }] } }, { name: "c.json", json: { v: 1, kind: "silver", cases: [] } }], "gold");
  assert.deepEqual(bad.problems.map((p) => [p.id, p.problems]), [["x", ["cve", "item", "product", "expect"]], ["g-ssh-985", ["duplicate id"]], ["aside", ["set_aside (reason source_wrong and the source's https page)"]], [null, ["kind silver in the gold folder"]]]);
  assert.deepEqual(G.caseProblems({ ...GOLD.cases[0], agree: ["cna"] }, "silver"), ["agree (the sources that agree)"]);
});

/* ---------- gate 1 ---------- */
test("gate 1: the committed tool vectors agree with the site's code; the corpus's versions are checked against the reference by neighbours", async () => {
  const { vectors, ref } = await referenceInputs();
  assert.deepEqual(vectors.map((v) => v.scheme).sort(), ["deb", "gem", "maven", "python", "semver"]);
  assert.deepEqual(Object.keys(ref).sort(), ["date", "deb", "gem", "maven", "python", "rpm", "semver"]);
  const vc = (a, b, s) => W.vcmp(a, b, s);
  // the versions real records carry: Canonical's apport builds (CVE-2025-5467, deb) and Debian's OSV openssh builds
  const deb = [...rangeRecords(row("CVE-2025-5467")), ...R.osvRanges(json("ranges/osv/DEBIAN-CVE-2024-6387.json"), {}).lines.flatMap(R.expandLine)].filter((r) => r.scheme === "deb").flatMap((r) => [r.intro, r.fixed].filter(Boolean));
  assert.ok(deb.length >= 10);
  const r = G.referenceCheck(vc, { vectors, ref, versions: { deb } });
  assert.deepEqual(r.disagreements, []); assert.ok(r.pairs > 8000);
  // one wrong answer anywhere fails the gate, and the pair is named
  const broken = G.referenceCheck((a, b, s) => (s === "deb" && a === deb.slice().sort((x, y) => ref.deb(x, y))[0] ? 0 : vc(a, b, s)), { ref, versions: { deb } });
  assert.equal(broken.disagreements.length, 1); assert.equal(broken.disagreements[0].from, "corpus");
  assert.equal(G.applyGates({ reference: broken }).ok, false);
});

/* ---------- evaluating cases, strata, gates 2-4 ---------- */
// a case's ranges as the build hands them over: those the dictionary joins to the case's product
const DICT = dictionary(), mineOf = (recs, id) => recs.filter((r) => (P.productIdFor(DICT, r.product_ref) || {}).id === id);
const SSH_RECS = mineOf(rangeRecords(ROWS[0]), "openbsd:openssh"), PAN_RECS = mineOf(rangeRecords(ROWS[1]), "paloaltonetworks:pan-os");
const rangesFor = (c) => (c.cve === "CVE-2024-6387" ? SSH_RECS.concat(R.osvRanges(json("ranges/osv/DEBIAN-CVE-2024-6387.json"), {}).lines.flatMap(R.expandLine)) : PAN_RECS);
test("gold cases are judged by the engine with no stratum gate; each decisive verdict falls in its stratum", () => {
  const res = G.evaluateCases(G.readCases([{ name: "g.json", json: GOLD }], "gold").cases, { rangesFor });
  assert.deepEqual(res.map((r) => [r.id, r.verdict, r.ok, r.stratum]), [
    ["g-ssh-985", "not_affected", true, "not_affected|openssh|A|cna+nvd"], ["g-ssh-85", "affected", true, "affected|openssh|A|cna+nvd"],
    ["g-pan-h1", "not_affected", true, "not_affected|generic|A|cna+nvd"], ["g-pan-1029", "affected", true, "affected|generic|A|cna+adp+nvd"],
    ["g-deb-u3", "fixed_in_build", true, "fixed_in_build|deb+openssh|A|cna+osv+nvd"]]);
  const t = G.strataTable(res);
  assert.deepEqual(t["not_affected|openssh|A|cna+nvd"], { gold_n: 1, gold_errors: 0, silver_n: 0, silver_errors: 0, precision: 1, proven: false, need: 298, silver_precision: null });
  const g = G.applyGates({ results: res });
  assert.equal(g.ok, true); assert.equal(g.clear_ok, false); assert.equal(g.gates[2].proven.length, 0, "five cases prove no stratum");
});
test("gate 2: a gold case the engine gets wrong refuses the build, until it is shown to be the source's error", () => {
  const wrong = { ...GOLD, cases: [{ ...GOLD.cases[2], expect: "affected" }] };
  const res = G.evaluateCases(G.readCases([{ name: "w.json", json: wrong }], "gold").cases, { rangesFor });
  const g = G.applyGates({ results: res });
  assert.equal(g.ok, false); assert.deepEqual(g.gates[1].failures.map((f) => [f.id, f.expect, f.verdict]), [["g-pan-h1", "affected", "not_affected"]]);
  const aside = { ...GOLD, cases: [{ ...wrong.cases[0], set_aside: { reason: "source_wrong", ref: "https://www.cve.org/CVERecord?id=CVE-2024-3400" } }] };
  assert.equal(G.applyGates({ results: G.evaluateCases(G.readCases([{ name: "a.json", json: aside }], "gold").cases, { rangesFor }) }).ok, true);
});
test("gates 3 and 4: a stratum is published only once proven; not_affected needs the 0.1% false-clear bar on gold and three-source silver", () => {
  const many = (n, kind, verdict, ok, extra = {}) => Array.from({ length: n }, (_, i) => ({ id: `${kind}${i}`, kind, verdict, expect: ok ? verdict : "affected", ok, stratum: `${verdict}|generic|A|nvd`, agree: 3, ...extra }));
  const res = [...many(299, "gold", "affected", true), ...many(2700, "gold", "not_affected", true), ...many(300, "silver", "not_affected", true)];
  const g = G.applyGates({ results: res });
  assert.deepEqual(g.gates[2].proven, ["affected|generic|A|nvd", "not_affected|generic|A|nvd"]);
  assert.equal(g.clear_ok, true); assert.equal(g.gates[3].n, 3000);
  // two-source silver does not count toward the false-clear bar
  assert.equal(G.applyGates({ results: [...many(2700, "gold", "not_affected", true), ...many(300, "silver", "not_affected", true, { agree: 2 })] }).clear_ok, false);
  const pub = G.publishedStrata(g.strata);
  assert.deepEqual(pub["affected|generic|A|nvd"], { proven: true, precision: 1, n: 299 });
  // the browser applies it: a proven stratum ships with its sample size, an unproven one is check UNPROVEN
  const recs = rangeRecords(ROWS[1]), v = matchVerdict({ name: "PAN-OS", version: "10.2.9-h1" }, "CVE-2024-3400", recs, { product: PAN, strata: pub, clear_ok: g.clear_ok });
  assert.equal(v.state, "check"); assert.deepEqual(v.reasons, ["UNPROVEN"]);
});
test("gate 5: a coverage figure down more than 2 points publishes and alerts; matchBuildProblems turns both kinds into pipeline problems", () => {
  const prev = { cases: { published_decisive_pct: 40 }, by_source_pct: { cna_pct: 80 } }, cur = { cases: { published_decisive_pct: 37.5 }, by_source_pct: { cna_pct: 79 } };
  assert.deepEqual(G.coverageDrops(prev, cur), [{ figure: "cases.published_decisive_pct", was: 40, now: 37.5, fell: 2.5 }]);
  const g = G.applyGates({ prevCoverage: prev, coverage: cur });
  assert.equal(g.ok, true); assert.equal(g.gates[4].ok, false); assert.equal(g.alerts[0].id, "match-coverage");
  const p = G.matchBuildProblems({ built_at: "2026-11-28T10:00:00Z", alerts: g.alerts, last_failure: { at: "2026-11-29T10:00:00Z", failed: ["gate 2: no gold case fails (12.4) (1)"] } });
  assert.deepEqual(p.map((x) => x.id), ["match-gates", "match-coverage"]);
  assert.deepEqual(G.matchBuildProblems({ built_at: "2026-11-29T11:00:00Z", alerts: [], last_failure: { at: "2026-11-29T10:00:00Z" } }), [], "a later good build clears it");
});

/* ---------- 11: ground truth ---------- */
test("ground truth (11): NVD's verdict at, below and above each bound against the other sources' (PAN-OS: the CNA and CISA's ADP)", () => {
  const dict = dictionary(), recs = rangeRecords(ROWS[1]).map((r) => ({ ...r, product_id: P.productIdFor(dict, r.product_ref) && P.productIdFor(dict, r.product_ref).id })).filter((r) => r.product_id === "paloaltonetworks:pan-os");
  assert.ok(recs.some((r) => r.src === "cna") && recs.some((r) => r.src === "nvd"));
  assert.deepEqual(G.boundVersions([{ intro: "10.2.0", fixed: "10.2.9-h1" }]), ["10.2.0", "10.2.1", "10.2.9-h1", "10.2.9-h0", "10.2.9-h2"]);
  const rows = G.groundTruth("CVE-2024-3400", "paloaltonetworks:pan-os", recs), rep = G.groundTruthReport(rows);
  assert.ok(rep.compared > 5);
  assert.equal(rep.false_not_affected, 0, "on PAN-OS the CNA never clears a version NVD lists");
});

/* ---------- the build ---------- */
function fixtureWorld(gold = GOLD) {
  const root = mkdtempSync(join(tmpdir(), "match-build-")), corpus = join(root, "cve"), dict = join(root, "products"), gd = join(root, "gold"), sd = join(root, "silver");
  mkdirSync(join(corpus, "ranges", "osv"), { recursive: true }); mkdirSync(gd); mkdirSync(sd);
  const byYear = {}; for (const r of ROWS) (byYear[r.id.slice(4, 8)] ||= []).push(JSON.stringify(r));
  for (const [y, l] of Object.entries(byYear)) writeFileSync(join(corpus, `${y}.jsonl`), l.join("\n") + "\n");
  const o = R.osvRanges(json("ranges/osv/DEBIAN-CVE-2024-6387.json"), {});
  writeFileSync(join(corpus, "ranges", "osv", "Debian.jsonl"), JSON.stringify({ src: "osv", doc: o.doc, at: o.at, url: o.url, eco: "Debian", packages: o.packages, lines: o.lines }) + "\n");
  P.writeDictionary(dict, dictionary(), { builtAt: "2026-11-29T00:00:00Z" });
  writeFileSync(join(gd, "fixtures.json"), JSON.stringify(gold));
  return { root, corpus, dict, gold: gd, silver: sd, out: join(root, "out") };
}
test("build: every source joined to its product, the lookup files of section 2 within their limits, meta with coverage, strata and gates", async () => {
  const w = fixtureWorld(), { vectors, ref } = await referenceInputs();
  const r = await build({ ...w, ai: null, vectors, ref, now: "2026-11-29T01:00:00Z", prevMeta: null });
  assert.equal(r.ok, true, JSON.stringify(r.failed));
  const m = r.meta;
  assert.equal(m.published, true); assert.equal(m.counts.gold_cases, 5); assert.ok(m.counts.resolved > 0 && m.counts.by_src.osv > 0);
  assert.deepEqual(m.gates.map((g) => [g.gate, g.ok]), [[1, true], [2, true], [3, true], [4, true], [5, true]]);
  assert.equal(m.clear_ok, false); assert.ok(Object.values(m.published_strata).every((s) => s.proven === false), "five gold cases prove nothing: every decisive verdict is published as check");
  assert.equal(m.coverage.cases.published_decisive_pct, 0); assert.equal(m.coverage.cases.raw_decisive_pct, 100);
  assert.ok(m.ground_truth.compared > 0);
  for (const f of ["meta.json", "purl.json", "schemes.json"]) assert.ok(existsSync(join(w.out, f)), f);
  assert.ok(!existsSync(join(w.out, "cpe.json")), "the CPE lookup is sharded, never one file");
  assert.ok(m.files.product_shards.length > 0 && m.files.alias_shards.length > 0);
  for (const f of readdirSync(join(w.out, "p"))) assert.ok(readFileSync(join(w.out, "p", f)).length <= LIMITS.product_shard);
  // the browser's path: the product's shard, its stored ranges, the same verdict as from the full records
  const shard = JSON.parse(readFileSync(join(w.out, "p", `${P.productShard("openbsd:openssh")}.json`), "utf8"));
  const prod = shard.products.find((p) => p.id === "openbsd:openssh");
  assert.equal(shard.v, 1); assert.ok(prod.ranges.length >= 4);
  for (const ver of ["8.5p1", "9.8p1", "4.3p2"]) assert.equal(matchVerdict({ name: "openssh", version: ver }, "CVE-2024-6387", prod.ranges, { product: SSH }).state,
    matchVerdict({ name: "openssh", version: ver }, "CVE-2024-6387", SSH_RECS, { product: SSH }).state, ver);
  assert.ok(m.files.cpe_shards.length > 0);
  const found = m.files.cpe_shards.find((k) => k === cpeShard("openbsd:openssh", k.length));
  const cpe = JSON.parse(readFileSync(join(w.out, "cpe", `${found}.json`), "utf8"));
  assert.equal(cpe.v, 1); assert.equal(cpe.cpe["openbsd:openssh"], "openbsd:openssh");
  const union = {}; for (const k of m.files.cpe_shards) { const f = readFileSync(join(w.out, "cpe", `${k}.json`)); assert.ok(f.length <= LIMITS.alias_shard, k); Object.assign(union, JSON.parse(f).cpe); }
  assert.deepEqual(union, Object.fromEntries(loadDict(w.dict).cpe));
});
test("build: a failing gate refuses the build and keeps the last good lookup; a spent time budget writes nothing", async () => {
  const w = fixtureWorld(), { vectors, ref } = await referenceInputs();
  assert.equal((await build({ ...w, ai: null, vectors, ref, prevMeta: null })).ok, true);
  const before = readFileSync(join(w.out, "meta.json"), "utf8");
  writeFileSync(join(w.gold, "fixtures.json"), JSON.stringify({ ...GOLD, cases: [{ ...GOLD.cases[0], expect: "affected" }] }));
  const r = await build({ ...w, ai: null, vectors, ref, prevMeta: null });
  assert.equal(r.ok, false); assert.equal(r.reason, "gates"); assert.match(r.failed[0], /^gate 2/);
  assert.equal(readFileSync(join(w.out, "meta.json"), "utf8"), before, "the last good files stay");
  const t = await build({ ...w, ai: null, vectors, ref, prevMeta: null, minutes: -1 });
  assert.deepEqual([t.ok, t.reason], [false, "timeout"]);
  assert.equal(readFileSync(join(w.out, "meta.json"), "utf8"), before);
});
test("compactRange keeps what the verdict reads and drops the defaults", () => {
  const recs = rangeRecords(ROWS[1]), c = recs.map(compactRange);
  assert.ok(c.every((x) => !("intro_incl" in x) || x.intro_incl === false));
  assert.ok(c.every((x) => !("product_id" in x) && (!x.product_ref || Object.keys(x.product_ref).every((k) => ["default_status", "cut", "org", "vendor"].includes(k)))));
  for (const ver of ["10.2.7-h3", "10.2.9-h1", "9.1.0"]) assert.equal(matchVerdict({ name: "PAN-OS", version: ver }, "CVE-2024-3400", c, { product: PAN }).state, matchVerdict({ name: "PAN-OS", version: ver }, "CVE-2024-3400", recs, { product: PAN }).state, ver);
  const d = { products: new Map([["openbsd:openssh", {}]]), cpe: new Map(), purl: new Map(), aliases: new Map() };
  assert.equal(idForRef(d, { cpe: ["openbsd:openssh"] }), "openbsd:openssh"); assert.equal(idForRef(d, { product: "x" }), null); assert.equal(loadDict("/nonexistent"), null);
});

test("a fixed build answers a not-affected label, and the reverse; affected never does", async () => {
  const { sameAnswer } = await import("../../scripts/lib/match-gates.mjs");
  assert.equal(sameAnswer("fixed_in_build", "not_affected"), true);
  assert.equal(sameAnswer("not_affected", "fixed_in_build"), true);
  assert.equal(sameAnswer("affected", "affected"), true);
  assert.equal(sameAnswer("affected", "not_affected"), false);
  assert.equal(sameAnswer("not_affected", "affected"), false);
  assert.equal(sameAnswer("fixed_in_build", "affected"), false);
});

test("CPE shards: 60 000 CPEs never put a file over its limit, and each CPE is in the shard its key names", () => {
  const m = new Map(); for (let i = 0; i < 60000; i++) m.set(`vendor${i % 900}x${"y".repeat(i % 7)}:product-name-${i}`, `vendor${i % 900}:product-name-${i}`);
  const files = cpeShardFiles(m, LIMITS.alias_shard);
  assert.ok(files.size > 1);
  let n = 0;
  for (const [k, obj] of files) {
    assert.ok(JSON.stringify(obj).length <= LIMITS.alias_shard, k);
    for (const c of Object.keys(obj.cpe)) { assert.equal(cpeShard(c, k.length), k); n++; }
  }
  assert.equal(n, 60000);
});
