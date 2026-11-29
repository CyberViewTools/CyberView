// The rules-only range sources (match schema 4.3 CSAF, 4.4 OSV, 4.5 CISA KEV; design section 4 "Filling gaps without
// AI"): scripts/lib/ranges.mjs, run by scripts/ranges.mjs on GitHub Actions (cve.yml). No AI model, no network. Every
// input is a real source document saved unmodified (tests/fixtures/ranges/README.md, tests/fixtures/products/README.md,
// tests/fixtures/cve-ranges/README.md); every expected range below is written out by hand from those documents.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import * as R from "../../scripts/lib/ranges.mjs";
import * as P from "../../scripts/lib/products.mjs";
import { compact, rangeRecords, affectedFromRecord, applicability } from "../../scripts/lib/cve.mjs";
import { CORPUS_VERSION } from "../../scripts/cve.mjs";

const FX = new URL("../fixtures/", import.meta.url);
const fx = (p) => JSON.parse(readFileSync(new URL(p, FX), "utf8"));
const csaf = (f) => R.csafRanges(fx(`ranges/csaf/${f}.json`), { url: `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/x/${f}.json` });
const osv = (f, dir = "ranges/osv") => R.osvRanges(fx(`${dir}/${f}.json`));
const line = (out, cve) => out.lines.find((l) => l.cve === cve);
const ent = (l, product, i = 0) => l.e.filter((e) => e.product === product)[i];
const KEV = JSON.parse(gunzipSync(readFileSync(new URL("ranges/kev/known_exploited_vulnerabilities.json.gz", FX))).toString("utf8"));
const VENDORS = JSON.parse(readFileSync(new URL("../../config/match/vendors.json", import.meta.url), "utf8"));
const RANGE_KEYS = ["cve", "src", "ref", "status", "scheme", "intro", "intro_incl", "fixed", "last", "exact", "changes", "open", "all_versions",
  "platforms", "editions", "update", "target_sw", "target_hw", "modules", "requires", "distro", "text_parsed"];

/* ---------- vers ---------- */

test("vers strings from real CSAF documents parse to bounds as written; what a range cannot hold is refused", () => {
  // icsa-24-326-03, icsa-26-155-04, icsa-26-169-04, icsa-24-347-05, icsa-26-316-01, icsa-25-162-05 (the strings, as written)
  assert.deepEqual(R.parseVers("vers:generic/<SV3.70"), { scheme: "generic", ranges: [{ fixed: "SV3.70" }] });
  assert.deepEqual(R.parseVers("vers:generic/>=SV3.60|<SV3.70"), { scheme: "generic", ranges: [{ intro: "SV3.60", intro_incl: true, fixed: "SV3.70" }] });
  assert.deepEqual(R.parseVers("vers:RTU500_series_CMU_Firmware/>=13.5.1|<=13.5.4"), { scheme: "RTU500_series_CMU_Firmware", ranges: [{ intro: "13.5.1", intro_incl: true, last: "13.5.4" }] });
  assert.deepEqual(R.parseVers("vers:semver/<=11.06.31"), { scheme: "semver", ranges: [{ last: "11.06.31" }] });
  assert.deepEqual(R.parseVers("vers:intdot/<17.0.9"), { scheme: "intdot", ranges: [{ fixed: "17.0.9" }] });
  assert.deepEqual(R.parseVers("vers:all/*"), { scheme: "all", ranges: [{ all_versions: true }] });
  assert.deepEqual(R.parseVers("vers:intdot/>=3.1.5"), { scheme: "intdot", ranges: [{ intro: "3.1.5", intro_incl: true, open: true }] });
  // not vers (icsa-25-014-02 "<6.3_SP1", icsa-19-155-03 "<= 1.12.0.25", icsa-17-075-01 "<=4.1|<january_20_2017")
  for (const s of ["<6.3_SP1", "<= 1.12.0.25", "<=4.1|<january_20_2017", "", null]) assert.equal(R.parseVers(s), null, String(s));
  // ... but CSAF 2.0 "vls" (vers constraints without the prefix): the same grammar, scheme "vls"
  assert.deepEqual(R.parseVls("<6.3_SP1"), { scheme: "vls", ranges: [{ fixed: "6.3_SP1" }] });
  assert.deepEqual(R.parseVls("<= 1.12.0.25"), { scheme: "vls", ranges: [{ last: "1.12.0.25" }] });
  // free text is not vls (it is left to the 5.4 patterns)
  for (const s of ["V2.1 and prior", "all versions", "prior to 4.2", "", null]) assert.equal(R.parseVls(s), null, String(s));
  assert.equal(R.parseVers("vers:generic/!=1.0"), null);
  // schemes we can order; vendor and generic vers schemes are left to the product's default (null)
  for (const [t, s] of [["semver", "semver"], ["npm", "semver"], ["PyPI", "python"], ["Maven", "maven"], ["RubyGems", "gem"], ["Go", "semver"], ["rpm", "rpm"], ["Ubuntu", "deb"], ["Debian", "deb"],
    ["intdot", null], ["generic", null], ["all", null], ["SwiftURL", null], ["RTU500_series_CMU_Firmware", null]]) assert.equal(R.schemeFor(t), s, t);
});

/* ---------- CSAF (4.3) ---------- */

test("4.3 CSAF ICSA-26-169-04: a vers:semver range is affected, the fixed version beside it is an unaffected statement, installed_on is requires", () => {
  const out = csaf("icsa-26-169-04"), l = line(out, "CVE-2026-6865");
  assert.equal(out.doc, "ICSA-26-169-04"); assert.equal(out.at, "2026-06-18T06:00:00.000000Z");
  assert.equal(l.src, "csaf"); assert.equal(l.doc, "ICSA-26-169-04"); assert.match(l.ref, /^https:\/\/raw\.githubusercontent\.com\/cisagov\/CSAF\//);
  const ctrl = { rel: "installed_on", vendor: "Schneider Electric", product: "EasyLogic T150 (formerly Saitel DR) Remote Terminal Unit & Controller", all_versions: true };
  assert.deepEqual(ent(l, "EasyLogic T150 (formerly Saitel DR) Remote Terminal Unit & Controller Firmware"), { vendor: "Schneider Electric", product: "EasyLogic T150 (formerly Saitel DR) Remote Terminal Unit & Controller Firmware",
    ranges: [{ status: "affected", vtype: "vers:semver", scheme: "semver", last: "11.06.31", requires: [ctrl] }, { status: "unaffected", exact: ["11.06.32"], requires: [ctrl] }] });
  assert.equal(l.e.length, 2);
});

test("4.3 CSAF ICSA-24-326-03: two vulnerabilities, a two-sided vers range, vers:all, known_not_affected as unaffected ranges", () => {
  const out = csaf("icsa-24-326-03");
  const m340 = { rel: "installed_on", vendor: "Schneider Electric", product: "Modicon M340 CPU Controller", models: ["BMXP34*"], all_versions: true };
  const mc80 = { rel: "installed_on", vendor: "Schneider Electric", product: "Modicon MC80 Controller", models: ["BMKC80"], all_versions: true };
  const a = line(out, "CVE-2024-8933");
  assert.deepEqual(a.e.map((e) => e.product), ["Modicon M340 CPU Firmware", "Modicon MC80 Firmware", "Modicon Momentum Unity M1E Processor Firmware", "EcoStruxure™ Control Expert"]);
  assert.deepEqual(ent(a, "Modicon M340 CPU Firmware").ranges, [{ status: "affected", vtype: "vers:generic", fixed: "SV3.70", requires: [m340] }, { status: "unaffected", exact: ["SV3.70"], requires: [m340] }]);
  assert.deepEqual(ent(a, "Modicon MC80 Firmware").ranges, [{ status: "affected", vtype: "vers:all", all_versions: true, requires: [mc80] }]);
  assert.deepEqual(ent(a, "EcoStruxure™ Control Expert").ranges, [{ status: "affected", vtype: "vers:generic", fixed: "16.2HF003" }, { status: "unaffected", exact: ["16.2_HF003"] }]);
  const b = line(out, "CVE-2024-8935");
  assert.deepEqual(ent(b, "Modicon M340 CPU Firmware").ranges, [
    { status: "affected", vtype: "vers:generic", intro: "SV3.60", intro_incl: true, fixed: "SV3.70", requires: [m340] },
    { status: "unaffected", exact: ["SV3.70"], requires: [m340] },
    { status: "unaffected", vtype: "vers:generic", fixed: "SV3.60", requires: [m340] }]);   // known_not_affected: < SV3.60
  assert.deepEqual(ent(b, "Modicon MC80 Firmware").ranges, [{ status: "unaffected", vtype: "vers:all", all_versions: true, requires: [mc80] }]);
});

test("4.3 CSAF ICSA-26-155-04: several vers ranges and a listed version of one product, every CVE of the advisory", () => {
  const out = csaf("icsa-26-155-04");
  assert.deepEqual(out.lines.map((l) => l.cve), ["CVE-2025-69421", "CVE-2026-24515", "CVE-2026-25210", "CVE-2026-32776", "CVE-2026-32777", "CVE-2026-32778", "CVE-2026-8479"]);
  const vt = "vers:RTU500_series_CMU_Firmware";
  assert.deepEqual(line(out, "CVE-2025-69421").e, [{ vendor: "Hitachi Energy", product: "RTU500 series CMU Firmware", ranges: [
    { status: "affected", vtype: vt, intro: "13.5.1", intro_incl: true, last: "13.5.4" }, { status: "affected", vtype: vt, intro: "13.6.1", intro_incl: true, last: "13.6.3" },
    { status: "affected", vtype: vt, intro: "13.7.1", intro_incl: true, last: "13.7.8" }, { status: "affected", exact: ["13.8.1"] },
    { status: "affected", vtype: vt, intro: "12.7.1", intro_incl: true, last: "12.7.7" }] }]);
  assert.equal(line(out, "CVE-2026-24515").e[0].ranges.length, 4);   // CSAFPID-0005 (12.7.x) is not listed for it
});

test("4.3 CSAF vls ranges (vers constraints without the prefix) by the vers grammar; a component with no version gives no range", () => {
  const g = line(csaf("icsa-19-155-03"), "CVE-2019-10957");
  assert.deepEqual(g.e.map((e) => e.product), ["EFD-22xx", "EBC-21xx", "EEC-2xxx", "EWPC-22xx", "ETHC-22xx"]);
  for (const e of g.e) { assert.equal(e.vendor, "Geutebrück"); assert.deepEqual(e.ranges, [{ status: "affected", vtype: "vls", last: "1.12.0.25" }]); }
  const out = csaf("icsa-25-014-02"), v = line(out, "CVE-2024-8306");
  assert.deepEqual(v.e, [
    { vendor: "Schneider Electric", product: "Vijeo Designer", ranges: [{ status: "affected", vtype: "vls", fixed: "6.3_SP1" }, { status: "unaffected", exact: ["6.3_SP1"] }] },
    // "Vijeo Designer optional component of EcoStruxure Machine Expert < 2.3" names no Vijeo version: no range; the fixed
    // build beside it is a statement about 6.3.2.16 with Machine Expert 2.3 only
    { vendor: "Schneider Electric", product: "Vijeo Designer", ranges: [{ status: "unaffected", exact: ["6.3.2.16"], requires: [{ rel: "optional_component_of", vendor: "Schneider Electric", product: "EcoStruxure Machine Expert", exact: ["2.3"] }] }] }]);
  assert.equal(out.stats.no_version, 1);
});

test("4.3 CSAF ICSA-26-085-01: CPE helpers join the product (A); listed affected builds beside the ranges are kept", () => {
  const l = line(csaf("icsa-26-085-01"), "CVE-2026-3587"), e = l.e[0];
  assert.equal(e.vendor, "WAGO"); assert.equal(e.product, "Firmware"); assert.deepEqual(e.cpes, ["wago:switch"]); assert.equal(e.part, "o");
  const sw = { rel: "installed_on", vendor: "WAGO", product: "852-1812", models: ["852-1812"], all_versions: true };
  assert.deepEqual(e.ranges, [{ status: "affected", vtype: "vers:generic", fixed: "V1.2.1.S0", requires: [sw] }, { status: "affected", exact: ["V1.2.1.S0"], requires: [sw] }, { status: "unaffected", exact: ["V1.2.1.S1"], requires: [sw] }]);
});

test("4.3 CSAF Red Hat RHSA-2024:4312: fixed rpm builds only -> one affected range below the fix per package and RHEL stream, distro rhel 9, purl joins", () => {
  const out = R.csafRanges(fx("products/csaf/rhsa-2024_4312.json"), { url: "https://security.access.redhat.com/data/csaf/v2/advisories/2024/rhsa-2024_4312.json" });
  assert.equal(out.doc, "RHSA-2024:4312");
  const l = line(out, "CVE-2024-6387");
  assert.deepEqual(ent(l, "openssh"), { vendor: "Red Hat", product: "openssh", pkg: "openssh", purl: "pkg:rpm/redhat/openssh",
    ranges: [{ status: "affected", scheme: "rpm", fixed: "8.7p1-38.el9_4.1", distro: { name: "rhel", release: "9" } }] });
  assert.ok(l.e.every((e) => e.purl && e.purl.startsWith("pkg:rpm/redhat/") && e.ranges.every((r) => r.distro && r.distro.release === "9")));
  assert.equal(out.stats.fixed_multi, 0);
  // the dictionary's view of the same document is unchanged (csafProducts)
  assert.deepEqual(out.products, P.csafProducts(fx("products/csaf/rhsa-2024_4312.json")));
});

test("4.3 CSAF Cisco: products named without versions give no range (the source says which product, not which versions)", () => {
  const out = R.csafRanges(fx("products/csaf/cisco-sa-20180328-smi2.json"));
  assert.deepEqual(out.lines, []);
  assert.ok(out.stats.no_version > 0 && out.stats.no_version === out.stats.statements);
});

/* ---------- OSV (4.4) ---------- */

test("4.4 OSV GHSA-35jh-r3h4-6jhm: ECOSYSTEM ranges, introduced 0 -> no lower bound, last_affected -> last, purl ids, scheme per ecosystem", () => {
  const out = osv("GHSA-35jh-r3h4-6jhm"), l = out.lines[0];
  assert.deepEqual([l.cve, l.src, l.doc, l.at, l.ref], ["CVE-2021-23337", "osv", "GHSA-35jh-r3h4-6jhm", "2025-08-12T21:44:24Z", "https://osv.dev/vulnerability/GHSA-35jh-r3h4-6jhm"]);
  assert.deepEqual(ent(l, "lodash"), { vendor: "", product: "lodash", pkg: "lodash", eco: "npm", purl: "pkg:npm/lodash", ranges: [{ status: "affected", scheme: "semver", vtype: "npm", fixed: "4.17.21" }] });
  assert.deepEqual(ent(l, "lodash.template").ranges, [{ status: "affected", scheme: "semver", vtype: "npm", last: "4.5.0" }]);
  assert.deepEqual(ent(l, "lodash-rails"), { vendor: "", product: "lodash-rails", pkg: "lodash-rails", eco: "RubyGems", purl: "pkg:gem/lodash-rails", ranges: [{ status: "affected", scheme: "gem", vtype: "RubyGems", fixed: "4.17.21" }] });
  assert.deepEqual(out.packages.map((p) => p.purl), ["pkg:npm/lodash", "pkg:npm/lodash-es", "pkg:npm/lodash.template", "pkg:npm/lodash-template", "pkg:gem/lodash-rails"]);
});

test("4.4 OSV: several affected entries of one package are one entry; one range per introduced/fixed pair", () => {
  const spring = ent(osv("GHSA-36p3-wjmg-h94x").lines[0], "org.springframework:spring-beans");
  assert.equal(spring.purl, "pkg:maven/org.springframework/spring-beans");
  assert.deepEqual(spring.ranges, [{ status: "affected", scheme: "maven", vtype: "Maven", fixed: "5.2.20.RELEASE" }, { status: "affected", scheme: "maven", vtype: "Maven", intro: "5.3.0", intro_incl: true, fixed: "5.3.18" }]);
  // GO-2022-0969: SEMVER, two pairs in one range object, a Go pseudo-version as the fix
  const go = osv("GO-2022-0969").lines[0];
  assert.equal(go.cve, "CVE-2022-27664");
  assert.deepEqual(ent(go, "stdlib").ranges, [{ status: "affected", scheme: "semver", vtype: "SEMVER", fixed: "1.18.6" }, { status: "affected", scheme: "semver", vtype: "SEMVER", intro: "1.19.0-0", intro_incl: true, fixed: "1.19.1" }]);
  assert.deepEqual(ent(go, "golang.org/x/net").ranges, [{ status: "affected", scheme: "semver", vtype: "SEMVER", fixed: "0.0.0-20220906165146-f3363e06e74c" }]);
  // an ecosystem we cannot order (SwiftURL) keeps its vtype and no scheme; no purl is invented for it
  const swift = ent(osv("GHSA-qppj-fm5r-hxr3").lines[0], "github.com/apple/swift-nio-http2");
  assert.deepEqual(swift, { vendor: "", product: "github.com/apple/swift-nio-http2", pkg: "github.com/apple/swift-nio-http2", eco: "SwiftURL", ranges: [{ status: "affected", vtype: "SwiftURL", fixed: "1.28.0" }] });
});

test("4.4 OSV: versions[] is an exact list only where the package has no usable range", () => {
  const l = R.osvRanges(fx("products/osv/GHSA-jfh8-c2jp-5v3q.json")).lines[0];
  assert.equal(l.cve, "CVE-2021-44228");
  assert.deepEqual(ent(l, "org.xbib.elasticsearch:log4j").ranges, [{ status: "affected", scheme: "maven", vtype: "Maven", exact: ["6.3.2.1"] }]);
  assert.deepEqual(ent(l, "com.guicedee.services:log4j-core").ranges, [{ status: "affected", scheme: "maven", vtype: "Maven", last: "1.2.1.2-jre17" }]);
  assert.deepEqual(ent(l, "org.apache.logging.log4j:log4j-core").ranges.map((r) => [r.intro ?? null, r.fixed]), [["2.13.0", "2.15.0"], ["2.0-beta9", "2.3.1"], ["2.4", "2.12.2"]]);
  // Ubuntu lists every affected build in versions[] beside its range: the range is kept, the enumeration is not
  const u = osv("UBUNTU-CVE-2024-6387");
  assert.ok(u.stats.versions_dropped > 0);
  assert.ok(u.lines[0].e.every((e) => e.ranges.every((r) => !r.exact)));
});

test("4.4 OSV Ubuntu: the CVE comes from `upstream`, distribution builds set distro and the deb scheme", () => {
  const u = osv("UBUNTU-CVE-2024-6387"), l = u.lines[0];
  assert.deepEqual(R.osvCves(fx("ranges/osv/UBUNTU-CVE-2024-6387.json")), ["CVE-2024-6387"]);
  assert.equal(l.cve, "CVE-2024-6387"); assert.equal(l.doc, "UBUNTU-CVE-2024-6387");
  assert.deepEqual(l.e, [
    { vendor: "", product: "openssh", pkg: "openssh", eco: "Ubuntu", purl: "pkg:deb/ubuntu/openssh", ranges: [{ status: "affected", distro: { name: "ubuntu", release: "22.04" }, scheme: "deb", vtype: "Ubuntu:22.04:LTS", fixed: "1:8.9p1-3ubuntu0.10" }] },
    { vendor: "", product: "openssh", pkg: "openssh", eco: "Ubuntu", purl: "pkg:deb/ubuntu/openssh", ranges: [{ status: "affected", distro: { name: "ubuntu", release: "24.04" }, scheme: "deb", vtype: "Ubuntu:24.04:LTS", fixed: "1:9.6p1-3ubuntu13.3" }] }]);
  for (const [eco, d] of [["Ubuntu:22.04:LTS", { name: "ubuntu", release: "22.04" }], ["Debian:12", { name: "debian", release: "12" }], ["Alpine:v3.20", { name: "alpine", release: "3.20" }], ["Ubuntu:Pro:18.04:LTS", { name: "ubuntu", release: "18.04" }], ["npm", null], ["Maven", null]])
    assert.deepEqual(R.distroOfEcosystem(eco), d, eco);
});

test("4.4 OSV: withdrawn records, records with no CVE and multi-CVE advisory bundles give no lines (counted)", () => {
  const g = fx("ranges/osv/GHSA-35jh-r3h4-6jhm.json");
  assert.equal(R.osvRanges({ ...g, withdrawn: "2026-01-01T00:00:00Z" }).stats.withdrawn, 1);
  assert.equal(R.osvRanges({ ...g, aliases: [] }).stats.no_cve, 1);
  const u = fx("ranges/osv/UBUNTU-CVE-2024-6387.json");
  const bundle = R.osvRanges({ ...u, id: "USN-6859-1", upstream: ["CVE-2024-6387", "CVE-2024-6409"] });
  assert.deepEqual([bundle.lines.length, bundle.stats.bundle], [0, 1]);
  assert.match("USN-6859-1", R.OSV_BUNDLES); assert.doesNotMatch("UBUNTU-CVE-2024-6387", R.OSV_BUNDLES); assert.doesNotMatch("GHSA-35jh-r3h4-6jhm", R.OSV_BUNDLES);
});

/* ---------- records ---------- */

test("stored lines expand to the schema's range records, side by side with the CVE record's and NVD's", () => {
  const recs = R.expandLine(osv("UBUNTU-CVE-2024-6387").lines[0]);
  assert.equal(recs.length, 2);
  for (const r of recs) for (const k of RANGE_KEYS) assert.ok(k in r, k);
  assert.deepEqual({ ...recs[0], product_ref: undefined }, { cve: "CVE-2024-6387", src: "osv", ref: "https://osv.dev/vulnerability/UBUNTU-CVE-2024-6387", status: "affected", scheme: "deb", intro: null, intro_incl: true,
    fixed: "1:8.9p1-3ubuntu0.10", last: null, exact: [], changes: [], open: false, all_versions: false, platforms: [], editions: [], update: null, target_sw: null, target_hw: null, modules: [],
    requires: [], distro: { name: "ubuntu", release: "22.04" }, text_parsed: false, vtype: "Ubuntu:22.04:LTS", product_ref: undefined });
  assert.equal(recs[0].product_ref.purl, "pkg:deb/ubuntu/openssh");
  // CSAF requires expand with the schema's requirement fields (grp, id, bounds) plus who and how
  const c = R.expandLine(line(csaf("icsa-25-014-02"), "CVE-2024-8306")), q = c[2].requires[0];
  assert.deepEqual([c.length, c[0].text_parsed, c[0].vtype, c[0].fixed, c[2].status], [3, false, "vls", "6.3_SP1", "unaffected"]);
  assert.deepEqual(q, { grp: 0, id: null, part: "", intro: null, intro_incl: true, fixed: null, last: null, exact: ["2.3"], all_versions: false, update: null, editions: [], target_sw: null, target_hw: null,
    rel: "optional_component_of", vendor: "Schneider Electric", product: "EcoStruxure Machine Expert" });
  // the corpus's own records for the same CVE stay as they are: different src, never merged
  const corpus = rangeRecords(compact(fx("cve-ranges/CVE-2024-6387.json")));
  assert.ok(corpus.length && corpus.every((r) => r.src === "cna" || r.src === "adp"));
  assert.deepEqual(R.expandLine({ cve: "CVE-2024-6387", src: "nvd", e: [] }), []);
  assert.deepEqual(R.expandLine(null), []);
});

test("newestDocs keeps one copy of a document read from several ecosystem files, the newest", () => {
  const a = { src: "osv", doc: "GHSA-qppj-fm5r-hxr3", at: "2026-05-13T15:25:08Z", lines: [1] }, b = { ...a, at: "2025-01-01T00:00:00Z", lines: [2] }, c = { src: "osv", doc: "GO-2022-0969", at: "x", lines: [] };
  assert.deepEqual(R.newestDocs([b, a, c]).map((d) => d.lines), [[1], []]);
});

/* ---------- product identity of the new ranges ---------- */

test("the dictionary takes the stored CSAF products and OSV packages; productIdFor joins a stated purl at A", () => {
  const u = osv("UBUNTU-CVE-2024-6387"), g = osv("GHSA-35jh-r3h4-6jhm"), rh = R.csafRanges(fx("products/csaf/rhsa-2024_4312.json"));
  const d = P.buildDictionary({ entries: [], osvPackages: [...u.packages, ...g.packages], csafProducts: rh.products, config: { vendors: VENDORS } });
  assert.ok(d.products.has("npm:lodash") && d.products.has("deb:ubuntu/openssh") && d.products.has("rpm:redhat/openssh"));
  const [lodash] = R.expandLine(g.lines[0]);
  assert.deepEqual(P.productIdFor(d, lodash.product_ref), { id: "npm:lodash", strength: "A", via: "package" });
  const ub = R.expandLine(u.lines[0])[0];
  assert.deepEqual(P.productIdFor(d, ub.product_ref), { id: "deb:ubuntu/openssh", strength: "A", via: "package" });
  const rr = R.expandLine(line(rh, "CVE-2024-6387")).find((r) => r.product_ref.product === "openssh");
  assert.deepEqual(P.productIdFor(d, rr.product_ref), { id: "rpm:redhat/openssh", strength: "A", via: "package" });
  // a CSAF CPE helper joins at A through the CPE
  const w = R.expandLine(line(csaf("icsa-26-085-01"), "CVE-2026-3587"))[0];
  const dw = P.buildDictionary({ entries: [], csafProducts: csaf("icsa-26-085-01").products, config: { vendors: VENDORS } });
  assert.deepEqual(P.productIdFor(dw, w.product_ref), { id: "wago:switch", strength: "A", via: "cpe" });
});

/* ---------- the gap from Round 1: cpeApplicability in the corpus ---------- */

test("CVE-2024-38063 (Microsoft): the corpus rng keeps cpeApplicability, each named entry joined to its CPE only where the record proves it", () => {
  const rec = fx("products/cvelist/CVE-2024-38063.json"), row = compact(rec);
  assert.ok(CORPUS_VERSION >= 4, "the corpus is rebuilt once to carry the new field");
  const by = (p) => row.rng.filter((e) => e.product === p);
  assert.deepEqual(by("Windows 10 Version 1809")[0].cpes, ["microsoft:windows_10_1809"]);
  // 1809 and Server 2019 share their version bounds: the product name decides, within the record's own CPEs
  assert.deepEqual(by("Windows Server 2019")[0].cpes, ["microsoft:windows_server_2019"]);
  assert.deepEqual(by("Windows Server 2019 (Server Core installation)")[0].cpes, ["microsoft:windows_server_2019"]);
  assert.deepEqual(by("Windows 11 Version 24H2")[0].cpes, ["microsoft:windows_11_24h2"]);
  assert.deepEqual(by("Windows Server 2008 R2 Service Pack 1")[0].cpes, ["microsoft:windows_server_2008_r2"]);
  assert.ok(row.rng.filter((e) => e.product).every((e) => e.appl && e.part === "o" && e.cpes.length === 1));
  const app = row.rng.find((e) => !e.product);
  assert.deepEqual([app.src, app.part, app.appl, app.ranges.length], ["cna", "o", true, 0]);
  assert.ok(app.cpes.includes("microsoft:windows_10_22h2") && app.cpes.length === 17);
  // the ranges themselves are unchanged (still the assigner's rows), and expanded records name the CPE
  const recs = rangeRecords(row), r1809 = recs.find((r) => r.product_ref.product === "Windows 10 Version 1809");
  assert.deepEqual([r1809.intro, r1809.fixed, r1809.product_ref.cpe], ["10.0.17763.0", "10.0.17763.6293", ["microsoft:windows_10_1809"]]);
  // the dictionary built from the corpus row joins these names at strength A (evidence step 2), and productIdFor finds them
  const d = P.buildDictionary({ entries: P.corpusEntries(row), config: { vendors: VENDORS } });
  assert.deepEqual(P.resolveName(d, "Microsoft", "Windows 10 Version 1809"), { id: "microsoft:windows_10_1809", strength: "A", basis: "cpe", key: P.resolveName(d, "Microsoft", "Windows 10 Version 1809").key });
  assert.equal(P.resolveName(d, "Microsoft", "Windows Server 2019").strength, "A");
  assert.deepEqual(P.productIdFor(d, r1809.product_ref), { id: "microsoft:windows_10_1809", strength: "A", via: "cpe" });
  assert.ok(P.corpusEntries(row).some((e) => e.applicability && e.cpes.length === 17));
  // the raw-record path (scripts/products.mjs build --records) joins the same pairs
  const e1809 = P.entriesFromRecord(rec).find((e) => e.product === "Windows 10 Version 1809");
  assert.ok(e1809.cpes.some((c) => P.cpeId(c) === "microsoft:windows_10_1809"));
});

test("applicability() joins nothing it cannot prove: no applicability, or a record whose rows match no CPE bounds", () => {
  assert.deepEqual([...applicability(fx("cve-ranges/CVE-2024-3400.json").containers.cna).pairs], []);
  // CVE-2024-21413 (Outlook/Office, cpeApplicability with several products): every pair found is one of the record's own CPEs
  const r = fx("products/cvelist/CVE-2024-21413.json"), ap = applicability(r.containers.cna), own = new Set(ap.all.map((m) => m.id));
  for (const [i, ids] of ap.pairs) { assert.equal(ids.length, 1); assert.ok(own.has(ids[0])); assert.ok(r.containers.cna.affected[i].product); }
  // records with no applicability keep their rng exactly as before (no appl entries)
  assert.ok(affectedFromRecord(fx("cve-ranges/CVE-2024-6387.json")).every((e) => !e.appl));
});

/* ---------- KEV (4.5) ---------- */

test("4.5 KEV: the catalog's entries, real file", () => {
  const k = R.kevEntries(KEV);
  assert.equal(k.length, 1808);
  assert.deepEqual(k.find((x) => x.cve === "CVE-2021-27104"), { cve: "CVE-2021-27104", vendor: "Accellion", product: "FTA", added: "2021-11-03", ransom: true });   // "Known" in the catalog
  assert.deepEqual(R.kevEntries(null), []);
});

test("4.5 KEV adds no range where any source has one for its product; an all-versions kev range only where none does", () => {
  const ids = ["CVE-2021-27104", "CVE-2022-26134", "CVE-2024-3400", "CVE-2021-44228"];
  const rec = (id) => (id === "CVE-2021-27104" || id === "CVE-2022-26134" ? fx(`ranges/cvelist/${id}.json`) : fx(`cve-ranges/${id}.json`));
  const rows = new Map(ids.map((id) => [id, compact(rec(id))]));
  const osvLines = R.osvRanges(fx("products/osv/GHSA-jfh8-c2jp-5v3q.json")).lines;
  const recsFor = (cve) => [...rangeRecords(rows.get(cve) || {}), ...osvLines.filter((l) => l.cve === cve).flatMap(R.expandLine)];
  const entries = R.kevEntries(KEV).filter((k) => ids.includes(k.cve));
  const d = P.buildDictionary({ entries: [...rows.values()].flatMap(P.corpusEntries), kev: entries.map((k) => ({ cve: k.cve, vendor: k.vendor, product: k.product, affected: [] })), config: { vendors: VENDORS } });
  const idFor = (ref) => { const x = P.productIdFor(d, ref); return x ? x.id : null; };
  const keyFor = (v, p) => `${v ? P.W.normVendor(v, VENDORS, p) : ""}|${P.W.aliasKey(P.W.splitName(p || "", { vendor: v || "", vendors: VENDORS }))}`;
  const out = new Map(R.kevLines(entries, { rangesFor: recsFor, idFor, keyFor }).map((l) => [l.cve, l]));
  // CVE-2021-27104: the record names no product and no version (n/a): the KEV entry's product gets the all-versions range
  const fta = out.get("CVE-2021-27104");
  assert.deepEqual(fta, { cve: "CVE-2021-27104", src: "kev", ref: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search=CVE-2021-27104", doc: "CVE-2021-27104", at: "2021-11-03",
    vendor: "Accellion", product: "FTA", product_id: fta.product_id, covered: null, sources: [], e: [{ vendor: "Accellion", product: "FTA", ranges: [{ status: "affected", all_versions: true }] }] });
  const [k1] = R.expandLine(fta);
  assert.deepEqual([k1.src, k1.all_versions, k1.status, k1.product_ref.product], ["kev", true, "affected", "FTA"]);
  // CVE-2024-3400: the assigner's PAN-OS ranges cover the KEV product: no kev range
  assert.deepEqual([out.get("CVE-2024-3400").covered !== null, out.get("CVE-2024-3400").e], [true, []]);
  // CVE-2021-44228: the assigner's Log4j2 and OSV's packages: covered
  assert.ok(out.get("CVE-2021-44228").covered); assert.deepEqual(out.get("CVE-2021-44228").sources, ["cna", "osv"]);   // CISA's ADP containers list no affected entries
  // CVE-2022-26134: KEV writes one name ("Confluence Server/Data Center") for the record's two products; the rules do not
  // join it, so it gets its own all-versions range (check, never clear) and the record's ranges stay as they are
  const conf = out.get("CVE-2022-26134");
  assert.equal(conf.covered, null); assert.equal(conf.e[0].product, "Confluence Server/Data Center");
});

test("4.5 KEV marks every range of its CVE (ranking); other CVEs are untouched", () => {
  const recs = [...rangeRecords(compact(fx("cve-ranges/CVE-2024-3400.json"))), ...R.expandLine(osv("GHSA-35jh-r3h4-6jhm").lines[0])];
  const marked = R.markKev(recs, new Set(["CVE-2024-3400"]));
  assert.ok(marked.filter((r) => r.cve === "CVE-2024-3400").every((r) => r.kev === true));
  assert.ok(marked.filter((r) => r.cve !== "CVE-2024-3400").every((r) => !("kev" in r)));
  assert.ok(recs.every((r) => !("kev" in r)), "the input is not changed");
});

/* ---------- reliability ---------- */

test("a range source failing for a day becomes a pipeline-check problem (pipeline-alert); its last good ranges are kept", () => {
  const now = Date.parse("2026-11-28T12:00:00Z");
  const meta = { sources: { csaf: { ok: true, state: "ok" }, "osv:npm": { ok: false, state: "failing", fails: 5, failing_since: "2026-11-27T06:00:00Z", error: "http_503" }, "osv:PyPI": { ok: false, state: "failing", fails: 3, failing_since: "2026-11-28T06:00:00Z", error: "timeout" } } };
  const p = R.rangeSourceProblems(meta, now);
  assert.deepEqual(p.map((x) => x.id), ["range-source-osv-npm"]);
  assert.match(p[0].text, /failed 5 runs in a row since 2026-11-27 06:00 UTC: http_503/);
  assert.deepEqual(R.rangeSourceProblems(null, now), []);
});

test("csafTargets: the CSAF documents the PSIRT and ICS collectors list, https only, once each, newest first", () => {
  const psirt = [{ vkey: "cisco", vendor: "Cisco", csaf: "https://www.cisco.com/.well-known/csaf/2026/cisco-sa-nginx-nov-2026-e8jska2s.json", updated: "2026-11-27T20:04:26Z" },
    { vkey: "microsoft", vendor: "Microsoft", updated: "2026-11-11T08:00:00Z" }, { vkey: "x", csaf: "http://insecure.example/a.json", updated: "2026-11-28T00:00:00Z" }];
  const ics = [{ source: "cisa", vendor: "Schneider Electric", doc: "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-169-04.json", updated: "2026-06-18T06:00:00Z" },
    { source: "moxa", vendor: "Moxa", doc: "https://www.moxa.com/en/support/product-support/security-advisory/x", updated: "2026-11-20T00:00:00Z" },
    { source: "cisa", vendor: "Schneider Electric", doc: "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-169-04.json", updated: "2026-06-19T06:00:00Z" }];
  assert.deepEqual(R.csafTargets(psirt, ics), [
    { url: "https://www.cisco.com/.well-known/csaf/2026/cisco-sa-nginx-nov-2026-e8jska2s.json", updated: "2026-11-27T20:04:26Z", vendor: "Cisco", src: "psirt:cisco" },
    { url: "https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/2026/icsa-26-169-04.json", updated: "2026-06-19T06:00:00Z", vendor: "Schneider Electric", src: "ics:cisa" }]);
  assert.deepEqual(R.csafTargets(null, undefined), []);
});

/* ---------- documents fetched from a GitHub runner (tests/fixtures/ranges/README.md) ---------- */

test("4.4 OSV DEBIAN-CVE-2024-6387: three Debian releases, each its own distro range; the enumerated versions beside the range are dropped", () => {
  const o = osv("DEBIAN-CVE-2024-6387"), l = o.lines[0];
  assert.deepEqual([l.cve, l.doc, l.at], ["CVE-2024-6387", "DEBIAN-CVE-2024-6387", "2026-11-24T09:47:26.990469392Z"]);
  const deb = (rel, fixed) => ({ vendor: "", product: "openssh", pkg: "openssh", eco: "Debian", purl: "pkg:deb/debian/openssh", ranges: [{ status: "affected", distro: { name: "debian", release: rel }, scheme: "deb", vtype: `Debian:${rel}`, fixed }] });
  assert.deepEqual(l.e, [deb("12", "1:9.2p1-2+deb12u3"), deb("13", "1:9.7p1-7"), deb("14", "1:9.7p1-7")]);
  assert.deepEqual(o.stats.versions_dropped, 3);
  assert.deepEqual(o.packages, [{ purl: "pkg:deb/debian/openssh", name: "openssh", ecosystem: "Debian" }]);
});

test("4.4 OSV OSV-2020-111 (OSS-Fuzz): the GIT range is dropped and counted; a record naming no CVE gives no line and no package", () => {
  const o = osv("OSV-2020-111");
  assert.deepEqual(o.lines, []); assert.deepEqual(o.packages, []);
  assert.deepEqual([o.stats.git, o.stats.no_cve, o.stats.no_range, o.stats.packages], [1, 1, 1, 1]);
  // the same rule inside a record that does name a CVE: its GIT range alone leaves the package with no range and no line
  const withCve = R.osvRanges({ ...fx("ranges/osv/OSV-2020-111.json"), aliases: ["CVE-2020-0001"] });
  assert.deepEqual([withCve.lines.length, withCve.stats.git, withCve.stats.no_range], [0, 1, 1]);
});

test("4.3 CSAF Cisco cisco-sa-nginx-nov-2026-e8jska2s (Cisco's own document): products named by family, no versions -> no ranges, every statement counted", () => {
  const out = R.csafRanges(fx("ranges/csaf/cisco-sa-nginx-nov-2026-e8jska2s.json"), { url: "https://www.cisco.com/.well-known/csaf/2026/cisco-sa-nginx-nov-2026-e8jska2s.json" });
  assert.equal(out.doc, "cisco-sa-nginx-nov-2026-e8jska2s"); assert.equal(out.at, "2026-11-27T20:04:26+00:00");
  assert.deepEqual(out.lines, []);
  assert.deepEqual([out.stats.statements, out.stats.no_version], [10, 10]);
  // the products still reach the dictionary
  assert.deepEqual(out.products.map((p) => p.product), ["Cisco Identity Services Engine Software", "Cisco Intersight Virtual Appliance"]);
});

test("4.3 CSAF ABB 2NGA002995: listed versions per product under a nested product name; a fixed build beside them is unaffected", () => {
  const out = R.csafRanges(fx("ranges/csaf/abb-2nga002995.json"), { url: "https://psirt.abb.com/csaf/2026/2nga002995.json" });
  assert.equal(out.doc, "2NGA002995");
  const a = line(out, "CVE-2026-4641"), b = line(out, "CVE-2026-4642");
  assert.deepEqual(ent(a, "REX610"), { vendor: "ABB", product: "REX610", ranges: [{ status: "affected", exact: ["1.0", "1.1", "1.2"] }] });
  assert.deepEqual(ent(a, "REX615").ranges, [{ status: "affected", exact: ["PCL1 (6.0)", "PCL2 (SW 6.1)", "PCL3 (SW 6.2)"] }, { status: "unaffected", exact: ["SW 6.2.1 (PCL3)"] }]);
  assert.deepEqual(ent(a, "REX640").ranges[1], { status: "unaffected", exact: ["SW 6.2.1 (PCL7)"] });
  // CVE-2026-4642 lists fewer builds and no fix
  assert.deepEqual(ent(b, "REX615").ranges, [{ status: "affected", exact: ["PCL1 (6.0)"] }]);
  assert.ok(!ent(b, "REX640"));
});

test("4.3 CSAF Siemens SSA-443410: vers:intdot bounds and vers:all, one entry per product", () => {
  const l = line(R.csafRanges(fx("ranges/csaf/ssa-443410.json"), { url: "https://cert-portal.siemens.com/productcert/csaf/ssa-443410.json" }), "CVE-2026-111497");
  assert.equal(l.doc, "SSA-443410"); assert.equal(l.e.length, 10);
  assert.deepEqual(ent(l, "Cloud Connector Configurator"), { vendor: "Siemens", product: "Cloud Connector Configurator", ranges: [{ status: "affected", vtype: "vers:intdot", fixed: "1.24.3" }] });
  assert.deepEqual(ent(l, "Industrial Edge Hub").ranges, [{ status: "affected", vtype: "vers:all", all_versions: true }]);
  assert.deepEqual(ent(l, "Common Configurator on Device (CC on Edge)").ranges, [{ status: "affected", vtype: "vers:intdot", fixed: "2.7.2" }]);
});

test("OSV incremental reading: only ids that can name a CVE are fetched, only those modified after the checkpoint", () => {
  // ids and modified times of the real records above
  const recs = ["DEBIAN-CVE-2024-6387", "GHSA-35jh-r3h4-6jhm", "GHSA-qppj-fm5r-hxr3", "GO-2022-0969", "OSV-2020-111", "UBUNTU-CVE-2024-6387"].map((f) => { const d = fx(`ranges/osv/${f}.json`); return { at: d.modified, id: d.id }; })
    .sort((a, b) => (a.at < b.at ? 1 : -1));
  for (const id of ["GHSA-35jh-r3h4-6jhm", "UBUNTU-CVE-2024-6387", "DEBIAN-CVE-2024-6387", "GO-2022-0969", "OSV-2020-111"]) assert.ok(R.osvWanted(id), id);
  for (const id of ["USN-6859-1", "DSA-5724-1", ""]) assert.ok(!R.osvWanted(id), id);
  const all = R.osvChanged(recs, "");
  assert.deepEqual(all.ids, recs.map((r) => r.id)); assert.equal(all.newest, "2026-11-24T10:01:54Z"); assert.equal(all.done, false);
  // after a checkpoint of 2026-01-01 only the records changed since are read, and the list is known to be complete there
  const since = R.osvChanged(recs, "2026-01-01T00:00:00Z");
  assert.deepEqual(since.ids, ["UBUNTU-CVE-2024-6387", "DEBIAN-CVE-2024-6387", "GHSA-qppj-fm5r-hxr3"]);
  assert.equal(since.done, true); assert.equal(since.newest, "2026-11-24T10:01:54Z");
  assert.deepEqual(R.osvChanged(recs, "2026-11-24T10:01:54Z"), { ids: [], newest: "2026-11-24T10:01:54Z", done: true });
});

test("OSV modified_id.csv, real bytes (npm and Debian heads): parsed, newest first, a cut last line left out, only changed CVE-capable ids", () => {
  const head = (e) => readFileSync(new URL(`ranges/osv-index/${e}-modified_id.head.csv`, FX), "utf8");
  const npm = R.parseModifiedIds(head("npm"), { partial: true }), deb = R.parseModifiedIds(head("Debian"), { partial: true });
  assert.deepEqual([npm.length, deb.length], [1442, 1228]);   // 65,536 bytes each: the cut last line is not read
  assert.deepEqual(npm[0], { at: "2026-11-28T21:30:04.405393438Z", id: "MAL-2026-20746" });
  assert.deepEqual(deb[0], { at: "2026-11-28T22:00:06.656759644Z", id: "DEBIAN-CVE-2026-86312" });
  // newest first in both (what the head-only read relies on), by time, not by the string as written
  for (const l of [npm, deb]) for (let i = 1; i < l.length; i++) assert.ok(R.timeKey(l[i].at) <= R.timeKey(l[i - 1].at), l[i].id);
  assert.ok(R.timeKey("2026-11-28T22:00:06.656759644Z") > R.timeKey("2026-11-28T22:00:06Z"));
  assert.ok(!("2026-11-28T22:00:06.656759644Z" > "2026-11-28T22:00:06Z"), "as plain strings they compare the wrong way");
  // npm: 1,433 of 1,442 are malicious-package reports, never fetched
  assert.deepEqual(npm.filter((x) => R.osvWanted(x.id)).map((x) => x.id).slice(0, 3), ["GHSA-mmhx-hmjr-r674", "GHSA-8332-j7wj-wjw4", "GHSA-gg4r-jv3p-qx3c"]);
  assert.equal(npm.filter((x) => R.osvWanted(x.id)).length, 9);
  // a checkpoint at line 56 of npm's list: the one GHSA above it, nothing older; the list is known to be complete there
  assert.deepEqual(R.osvChanged(npm, "2026-11-27T06:55:58.348385093Z"), { ids: ["GHSA-mmhx-hmjr-r674"], newest: "2026-11-28T21:30:04.405393438Z", done: true });
  // Debian: the DLA bundle between two per-CVE records is skipped
  assert.deepEqual(R.osvChanged(deb, "2026-11-28T21:00:05.582896423Z"), { ids: ["DEBIAN-CVE-2026-86312"], newest: "2026-11-28T22:00:06.656759644Z", done: true });
});
