// The verdict engine of My software matching (match schema 7, 8; 12.4 strata; 12.5 gates 3 and 4 as the browser applies
// them) on real records only: CVE List records and NVD API replies (tests/fixtures/cve-ranges, nvd, products/cvelist,
// match-desk/records), OSV and CSAF documents and CISA's catalog (tests/fixtures/ranges), all unmodified. W.matchVerdict is
// the one function the build and the browser share; scripts/lib/match-verdict.mjs loads it the way the build does (vm).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { gunzipSync } from "node:zlib";
import { affectedFromRecord, nvdEntries, rangeRecords, affectedFromNvd } from "../../scripts/lib/cve.mjs";
import * as R from "../../scripts/lib/ranges.mjs";
import { aiRangeRecords } from "../../scripts/lib/match-desk.mjs";
import { W, matchVerdict, stratumOf, stratumParts, REASONS } from "../../scripts/lib/match-verdict.mjs";

const F = new URL("../fixtures/", import.meta.url);
const json = (p) => JSON.parse(readFileSync(new URL(p, F), "utf8"));
const nvd = (id) => json(`nvd/${id}.json`).vulnerabilities[0].cve;
const corpus = (id, dir = "cve-ranges", withNvd = true) => rangeRecords({ id, rng: affectedFromRecord(json(`${dir}/${id}.json`)), nrng: withNvd ? nvdEntries(nvd(id)) : null });
const osv = (f) => R.osvRanges(json(`ranges/osv/${f}`), {}).lines.flatMap(R.expandLine);
const csaf = (f) => R.csafRanges(json(`ranges/csaf/${f}`), {}).lines.flatMap(R.expandLine);
const forProduct = (recs, re) => recs.filter((r) => re.test(r.product_ref.product) || (r.product_ref.cpe || []).some((c) => re.test(c)));
const A = (id, extra = {}) => ({ product: { id, strength: "A", via: "cpe", ...extra } });
const st = (v) => [v.state, v.reasons];

/* ---- OpenSSH, CVE-2024-6387: NVD's CPE update field and the old page matcher's weakness ---- */
const SSH = forProduct(corpus("CVE-2024-6387"), /openssh/i), SSH_CTX = A("openbsd:openssh", { scheme: "openssh" });

test("CPE update field: NVD's openssh 8.5 update p1 is 8.5p1, so 8.5p1 is affected (the older page matcher calls it clear)", () => {
  const v = matchVerdict({ name: "OpenSSH", version: "8.5p1" }, "CVE-2024-6387", SSH, SSH_CTX);
  assert.deepEqual(st(v), ["affected", []]);
  assert.equal(v.confidence, "high");
  assert.ok(v.steps.some((s) => s.src === "nvd" && s.result === "in" && /update p1/.test(s.range)), "the deciding step names the update");
  // the live page path is unchanged until Round 4: L.match over affectedFromNvd ignores the update field and clears 8.5p1
  const old = W.match({ vendor: "OpenBSD", product: "OpenSSH", affected: affectedFromNvd(nvd("CVE-2024-6387")) }, [{ name: "OpenSSH", vendor: "OpenBSD", version: "8.5p1", count: 1 }]);
  assert.equal(old.state, "clear");
});
test("CPE update '-': the plain release only; a portable build is judged by the bounded ranges beside it", () => {
  assert.equal(matchVerdict({ name: "OpenSSH", version: "9.8p1" }, "CVE-2024-6387", SSH, SSH_CTX).state, "not_affected");
  assert.equal(matchVerdict({ name: "OpenSSH", version: "8.6p1" }, "CVE-2024-6387", SSH, SSH_CTX).state, "affected");
  assert.equal(matchVerdict({ name: "OpenSSH", version: "8.4p1" }, "CVE-2024-6387", SSH, SSH_CTX).state, "not_affected");
  // an item that states its update is never matched to the plain release
  const v = matchVerdict({ name: "OpenSSH", version: "8.6", update: "p1" }, "CVE-2024-6387", SSH, SSH_CTX);
  assert.deepEqual(v.steps.filter((s) => s.result === "excluded").map((s) => s.range), ["v = 4.4, 8.6 (update -)"]);
  assert.equal(v.state, "affected", "8.6 with update p1 is inside NVD's 8.6 <= v <= 9.8");
});

/* ---- PAN-OS, CVE-2024-3400: CNA ranges with changes, CISA's ADP, NVD exact lists split by hotfix (update) ---- */
const PAN = forProduct(corpus("CVE-2024-3400"), /pan-os/i), PAN_CTX = A("paloaltonetworks:pan-os");
test("PAN-OS hotfixes: 10.2.7-h3 is in NVD's h3 list (affected), 10.2.9-h1 is the fix (not affected), 9.1.0 is listed unaffected", () => {
  const h3 = matchVerdict({ name: "PAN-OS", version: "10.2.7-h3" }, "CVE-2024-3400", PAN, PAN_CTX);
  assert.equal(h3.state, "affected");
  assert.ok(h3.steps.some((s) => s.src === "nvd" && s.result === "in" && /update h3/.test(s.range)));
  assert.equal(stratumOf(h3), "affected|generic|A|cna+adp+nvd");
  const fix = matchVerdict({ name: "PAN-OS", version: "10.2.9-h1" }, "CVE-2024-3400", PAN, PAN_CTX);
  assert.deepEqual(st(fix), ["not_affected", []]);
  assert.equal(stratumOf(fix), "not_affected|generic|A|cna+nvd", "CISA's ADP entry (defaultStatus unknown) says nothing outside its rows");
  const listed = matchVerdict({ name: "PAN-OS", version: "9.1.0" }, "CVE-2024-3400", PAN, PAN_CTX);
  assert.equal(listed.state, "not_affected");
  assert.ok(listed.steps.some((s) => s.src === "cna" && s.status === "unaffected" && s.covers));
});
test("sources side by side: any source saying affected decides, the others' disagreement is kept as evidence", () => {
  // the CNA's 10.2.0 <= v < 10.2.9-h1 holds 10.2.7-h8; NVD's hotfix lists do not
  const v = matchVerdict({ name: "PAN-OS", version: "10.2.7-h8" }, "CVE-2024-3400", PAN, PAN_CTX);
  assert.equal(v.state, "affected");
  assert.deepEqual(v.notes, ["SOURCES_DISAGREE"]);
  assert.deepEqual(v.sources.sort(), ["adp", "cna", "nvd"]);
});

/* ---- 8.5: the explanation ---- */
test("the explanation object (8.5): item, product, cve, verdict, confidence, steps with source, range, scheme, result and ref", () => {
  const v = matchVerdict({ line: 12, raw: "OpenSSH 9.8p1 (x64)", name: "openssh", version: "9.8p1", arch: "x64" }, "CVE-2024-6387", SSH, { product: { ...SSH_CTX.product, how: "alias 'openssh' (from NVD's product list)" } });
  assert.equal(v.item, "OpenSSH 9.8p1 (x64) · line 12");
  assert.deepEqual(v.product, { id: "openbsd:openssh", how: "alias 'openssh' (from NVD's product list)", strength: "A" });
  assert.equal(v.cve, "CVE-2024-6387"); assert.equal(v.verdict, v.state); assert.equal(v.reason, null); assert.deepEqual(v.reasons, []);
  assert.equal(v.confidence, "high"); assert.deepEqual(v.sources, ["nvd"]);
  const s = v.steps.find((x) => x.decides && x.range === "8.6 ≤ v ≤ 9.8");
  assert.deepEqual({ src: s.src, scheme: s.scheme, result: s.result, ref: s.ref }, { src: "nvd", scheme: "openssh", result: "out", ref: "https://nvd.nist.gov/vuln/detail/CVE-2024-6387" });
  assert.deepEqual(stratumParts(v.stratum), { verdict: "not_affected", scheme: "openssh", strength: "A", source: "nvd" });
  for (const r of ["NAME_ONLY", "NO_VERSION_DATA", "NO_VERSION_IN_LIST", "UNORDERABLE_VERSION", "UNKNOWN_SCHEME", "OPEN_RANGE", "SOURCES_DISAGREE", "PLATFORM_UNKNOWN", "EDITION_UNKNOWN",
    "RELEASE_UNKNOWN", "COMPONENT_ONLY", "CONFIG_DEPENDENT", "WEAK_IDENTITY", "AMBIGUOUS_PRODUCT", "TEXT_PARSED_ONLY", "UNPROVEN"]) assert.ok(REASONS.includes(r), r);
});

/* ---- 8.2 step 6: a distribution's own build (OSV Debian) ---- */
test("fixed_in_build: Debian 12's 1:9.2p1-2+deb12u3 is fixed although upstream 9.2p1 is in NVD's range; deb12u2 is affected", () => {
  const recs = SSH.concat(osv("DEBIAN-CVE-2024-6387.json")), deb12 = { name: "debian", release: "12" };
  const u3 = matchVerdict({ name: "openssh-server", version: "1:9.2p1-2+deb12u3", distro: deb12 }, "CVE-2024-6387", recs, SSH_CTX);
  assert.equal(u3.state, "fixed_in_build"); assert.equal(stratumOf(u3), "fixed_in_build|deb+openssh|A|osv+nvd");
  assert.equal(matchVerdict({ name: "openssh-server", version: "1:9.2p1-2+deb12u2", distro: deb12 }, "CVE-2024-6387", recs, SSH_CTX).state, "affected");
  // a Debian 13 range never speaks for a Debian 12 build, and no distro range speaks for an upstream build
  const up = matchVerdict({ name: "openssh", version: "9.2p1" }, "CVE-2024-6387", recs, SSH_CTX);
  assert.equal(up.state, "affected"); assert.ok(up.steps.filter((s) => s.distro).every((s) => s.result === "excluded"));
});

/* ---- identity (6.3, 12.3a) ---- */
test("identity: C, fuzzy, an untrusted AI alias and a B alias of a vendor the identity test did not pass give only check (WEAK_IDENTITY)", () => {
  const it = { name: "openssh", version: "8.5p1" }, at = (p, trust) => matchVerdict(it, "CVE-2024-6387", SSH, { product: { id: "openbsd:openssh", scheme: "openssh", ...p }, trust });
  for (const s of ["C", "fuzzy", "AI"]) { const v = at({ strength: s }); assert.deepEqual(st(v), ["check", ["WEAK_IDENTITY"]], s); assert.equal(v.raw_state, "affected", "the raw verdict is kept for measuring"); }
  assert.equal(at({ strength: "AI" }, { ai_trusted: true }).state, "affected", "a trusted AI alias acts like B");
  assert.equal(at({ strength: "AI" }, { ai_trusted: true }).confidence, "medium");
  assert.equal(at({ strength: "B", vendor_key: "openbsd" }, { b_vendors: ["microsoft"] }).state, "check");
  assert.equal(at({ strength: "B", vendor_key: "openbsd" }, { b_vendors: ["openbsd"] }).state, "affected");
  assert.equal(at({ strength: "B", vendor_key: "openbsd" }, { b_vendors: ["openbsd"] }).confidence, "medium");
  assert.deepEqual(st(at({ strength: "B", ambiguous: ["openbsd:openssh", "openssh:openssh"] })), ["check", ["AMBIGUOUS_PRODUCT"]]);
  assert.deepEqual(st(matchVerdict(it, "CVE-2024-6387", [], SSH_CTX)), ["check", ["NAME_ONLY"]]);
  assert.deepEqual(st(matchVerdict({ name: "openssh" }, "CVE-2024-6387", SSH, SSH_CTX)), ["check", ["NO_VERSION_IN_LIST"]]);
  assert.deepEqual(st(matchVerdict(it, "CVE-2024-6387", SSH, { product: { ...SSH_CTX.product, release_unknown: true } })), ["check", ["RELEASE_UNKNOWN"]]);
});

/* ---- AI ranges (4.6): flag, never clear ---- */
// GL.iNet's own write-up linked from CVE-2026-136869 (tests/fixtures/match-desk): "GL-SFT1200 fixed in 4.8.3"
const GL_ITEM = { cve: "CVE-2026-136869", status: "approved", advisory: "https://github.com/gl-inet/CVE-issues/blob/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md",
  products: [{ vendor: "GL.iNet", product: "GL-SFT1200" }], proposal: { ranges: [{ p: 0, status: "affected", intro: null, intro_incl: true, fixed: "4.8.3", last: null, exact: [], quote: "● GL-SFT1200 fixed in 4.8.3" }] }, check: { at: "2026-11-28T23:30:00Z" } };
test("AI ranges: src ai with may_clear false can make affected and never not_affected", () => {
  const ai = aiRangeRecords([GL_ITEM]), ctx = A("gl-inet:gl-sft1200");
  assert.equal(readFileSync(new URL("match-desk/gl-inet-libcmcollect-set_traffic_config.md", F), "utf8").includes(GL_ITEM.proposal.ranges[0].quote), true, "the quote is the page's own line");
  const old = matchVerdict({ name: "GL-SFT1200", version: "4.7.0" }, "CVE-2026-136869", ai, ctx);
  assert.equal(old.state, "affected"); assert.equal(old.confidence, "medium", "an AI-only finding is never high"); assert.equal(stratumOf(old), "affected|generic|A|ai");
  assert.deepEqual(st(matchVerdict({ name: "GL-SFT1200", version: "4.8.3" }, "CVE-2026-136869", ai, ctx)), ["check", ["UNPROVEN"]]);
  // once the owner records the source as proven (config match.ai_source_proven), its clear counts
  assert.equal(matchVerdict({ name: "GL-SFT1200", version: "4.8.3" }, "CVE-2026-136869", aiRangeRecords([GL_ITEM], { proven: true }), ctx).state, "not_affected");
});
test("source trust (12.3c): a downgraded source's ranges alone raise a flag and never clear", () => {
  const nc = { ...SSH_CTX, trust: { no_clear: ["nvd"] } };
  assert.deepEqual(st(matchVerdict({ name: "openssh", version: "9.8p1" }, "CVE-2024-6387", SSH, nc)), ["check", ["UNPROVEN"]]);
  assert.equal(matchVerdict({ name: "openssh", version: "8.5p1" }, "CVE-2024-6387", SSH, nc).state, "affected");
});

/* ---- all versions, KEV, open ranges, unorderable bounds ---- */
test("all_versions: a finding only on an exact vendor+product resolution (Siemens CSAF 'vers:all')", () => {
  const recs = forProduct(csaf("icsa-24-347-05.json"), /S7-PLCSIM V16/);
  assert.ok(recs.length && recs.every((r) => r.all_versions));
  const exact = matchVerdict({ name: "SIMATIC S7-PLCSIM V16", version: "16.0" }, "CVE-2024-49849", recs, { product: { id: "siemens:simatic_s7-plcsim_v16", strength: "A", exact: true } });
  assert.equal(exact.state, "affected"); assert.ok(exact.notes.includes("ALL_VERSIONS"));
  const rule = matchVerdict({ name: "SIMATIC S7-PLCSIM V16", version: "16.0" }, "CVE-2024-49849", recs, { product: { id: "siemens:simatic_s7-plcsim_v16", strength: "B", vendor_key: "siemens", exact: false } });
  assert.deepEqual(st(rule), ["check", ["WEAK_IDENTITY"]]);
});
test("KEV: CISA's product-level range is never a finding, only check NO_VERSION_DATA (CVE-2021-27104, Accellion FTA)", () => {
  const cat = JSON.parse(gunzipSync(readFileSync(new URL("ranges/kev/known_exploited_vulnerabilities.json.gz", F))).toString("utf8"));
  const ent = R.kevEntries(cat).filter((k) => k.cve === "CVE-2021-27104");
  const recs = R.kevLines(ent, { rangesFor: () => [], idFor: () => null, keyFor: (v, p) => `${v}|${p}` }).flatMap(R.expandLine);
  assert.equal(recs.length, 1); assert.equal(recs[0].src, "kev");
  const v = matchVerdict({ name: "FTA", vendor: "Accellion", version: "9_12_370" }, "CVE-2021-27104", recs, { product: { id: "accellion:fta", strength: "A", exact: true } });
  assert.deepEqual(st(v), ["check", ["NO_VERSION_DATA"]]);
  assert.deepEqual(st(matchVerdict({ name: "FTA" }, "CVE-2021-27104", recs, { product: { id: "accellion:fta", strength: "A" } })), ["check", ["NO_VERSION_IN_LIST"]]);
});
test("open range (lessThan '*', live555 CVE-2026-1200): a lead, never a finding", () => {
  const recs = rangeRecords({ id: "CVE-2026-1200", rng: affectedFromRecord(json("match-desk/records/CVE-2026-1200.json")) });
  assert.ok(recs.some((r) => r.open));
  const v = matchVerdict({ name: "live555", version: "2024.11.28" }, "CVE-2026-1200", recs, A("live555:live555"));
  assert.equal(v.state, "check"); assert.ok(v.reasons.includes("OPEN_RANGE"));
});
test("bounds that cannot be ordered give check, never not_affected (Log4j's CNA range ends at 'log4j-core*')", () => {
  const recs = forProduct(corpus("CVE-2021-44228"), /log4j/i), cna = recs.filter((r) => r.src === "cna"), ctx = A("apache:log4j");
  assert.ok(cna.some((r) => r.fixed === "log4j-core*"));
  for (const ver of ["2.14.1", "2.17.1", "1.2.17"]) { const v = matchVerdict({ name: "log4j", version: ver }, "CVE-2021-44228", cna, ctx); assert.deepEqual(st(v), ["check", ["UNORDERABLE_VERSION"]], ver); }
  // beside NVD's ranges: 2.14.1 is affected (NVD says so); 2.17.1 stays check, because the CNA's range cannot be decided
  assert.equal(matchVerdict({ name: "log4j", version: "2.14.1" }, "CVE-2021-44228", recs, ctx).state, "affected");
  const v = matchVerdict({ name: "log4j", version: "2.17.1" }, "CVE-2021-44228", recs, ctx);
  assert.equal(v.state, "check"); assert.ok(v.reasons.includes("UNORDERABLE_VERSION") && v.reasons.includes("SOURCES_DISAGREE"));
});
test("a vendor's own version scheme the engine does not know: affected may stand, not_affected never (Hitachi Energy CSAF)", () => {
  const recs = csaf("icsa-26-155-04.json").filter((r) => r.cve === "CVE-2025-69421" && /CMU Firmware/.test(r.product_ref.product)), ctx = A("hitachienergy:rtu500_series_cmu_firmware");
  assert.ok(recs.some((r) => r.vtype === "vers:RTU500_series_CMU_Firmware"));
  const v = matchVerdict({ name: "RTU500 series CMU Firmware", version: "13.0.0" }, "CVE-2025-69421", recs, ctx);
  assert.equal(v.state, "check"); assert.ok(v.reasons.includes("UNKNOWN_SCHEME"));
  assert.equal(matchVerdict({ name: "RTU500 series CMU Firmware", version: "13.5.2" }, "CVE-2025-69421", recs, ctx).state, "affected");
});
test("Schneider's SV-prefixed firmware bound against a bare number: unorderable, so check", () => {
  const recs = forProduct(csaf("icsa-24-326-03.json"), /Modicon M340 CPU Firmware/), ctx = A("schneider-electric:modicon_m340_cpu_firmware");
  assert.deepEqual(st(matchVerdict({ name: "Modicon M340", version: "3.60" }, "CVE-2024-8933", recs, ctx)), ["check", ["UNORDERABLE_VERSION"]]);
  // the firmware range holds only on the hardware it names (a CSAF relationship): in range without that hardware -> check
  assert.deepEqual(st(matchVerdict({ name: "Modicon M340", version: "SV3.60" }, "CVE-2024-8933", recs, ctx)), ["check", ["CONFIG_DEPENDENT"]]);
  assert.equal(matchVerdict({ name: "Modicon M340", version: "SV3.80" }, "CVE-2024-8933", recs, ctx).state, "not_affected");
});

/* ---- 7: platforms, components, required products ---- */
test("platforms (Windows 10 22H2, CVE-2024-38063): every architecture listed means no architecture condition", () => {
  const recs = forProduct(corpus("CVE-2024-38063", "products/cvelist", false), /windows_10_22h2|Windows 10 Version 22H2/), ctx = A("microsoft:windows_10_22h2", { scheme: "windows_build" });
  assert.equal(matchVerdict({ name: "Windows 10", version: "10.0.19045.4529" }, "CVE-2024-38063", recs, ctx).state, "affected");
  assert.equal(matchVerdict({ name: "Windows 10", version: "10.0.19045.4780", arch: "x64" }, "CVE-2024-38063", recs, ctx).state, "not_affected");
});
test("platforms (Juniper Junos on MX Series, CVE-2019-0001): a platform word the item does not state is PLATFORM_UNKNOWN", () => {
  const recs = corpus("CVE-2019-0001").filter((r) => r.src === "cna"), ctx = A("juniper:junos");
  assert.ok(recs.every((r) => r.platforms.includes("MX Series")));
  const v = matchVerdict({ name: "Junos OS", version: "17.4R1" }, "CVE-2019-0001", recs, ctx);
  assert.equal(v.state, "check"); assert.ok(v.reasons.includes("PLATFORM_UNKNOWN"));
  // one of Juniper's rows ends at "17.1R2-S10, 17.1R3" (two versions in one bound): not a version, so no Junos item is cleared
  assert.ok(v.reasons.includes("UNORDERABLE_VERSION"));
  assert.equal(matchVerdict({ name: "Junos OS", version: "19.1R1" }, "CVE-2019-0001", recs, ctx).state, "check");
});
test("platforms (Acronis Cyber Files on Windows, CVE-2024-49386): another OS excludes the range; a bound semver cannot read is check", () => {
  const recs = corpus("CVE-2024-49386", "cve-ranges", false).filter((r) => r.src === "cna"), ctx = A("acronis:cyber_files", { scheme: "semver" });
  assert.ok(recs.length === 1 && recs[0].fixed === "9.0.0x24" && recs[0].scheme === "semver");
  // "9.0.0x24" under the record's own versionType semver is not a version: never not_affected, whatever the item's version
  for (const ver of ["8.1.0", "9.1.0"]) assert.deepEqual(st(matchVerdict({ name: "Cyber Files", version: ver, platform: "windows" }, "CVE-2024-49386", recs, ctx)), ["check", ["UNORDERABLE_VERSION"]], ver);
  const mac = matchVerdict({ name: "Cyber Files", version: "8.1.0", platform: "macos" }, "CVE-2024-49386", recs, ctx);
  assert.deepEqual(st(mac), ["check", ["NO_VERSION_DATA"]]); assert.ok(mac.steps.every((s) => s.result === "excluded"), "a Windows-only range does not apply to a macOS item");
});
test("components (Ubuntu apport's data/apport, CVE-2025-5467): only when the item names the module", () => {
  const recs = corpus("CVE-2025-5467").filter((r) => r.src === "cna"), ctx = A("canonical:apport", { scheme: "deb" });
  assert.deepEqual(st(matchVerdict({ name: "apport", version: "2.20.11-0ubuntu82.6" }, "CVE-2025-5467", recs, ctx)), ["check", ["COMPONENT_ONLY"]]);
  assert.equal(matchVerdict({ name: "apport", version: "2.20.11-0ubuntu82.6", modules: ["data/apport"] }, "CVE-2025-5467", recs, ctx).state, "affected");
  assert.equal(matchVerdict({ name: "apport", version: "2.20.11-0ubuntu82.7" }, "CVE-2025-5467", recs, ctx).state, "not_affected", "outside the range the module does not matter");
});
test("required products (NVD AND-configuration: Rockwell Stratix 5200 firmware on its hardware, CVE-2023-20198)", () => {
  const recs = corpus("CVE-2023-20198").filter((r) => r.src === "nvd" && (r.product_ref.cpe || []).includes("rockwellautomation:allen-bradley_stratix_5200_firmware")), ctx = A("rockwellautomation:allen-bradley_stratix_5200_firmware");
  assert.ok(recs.length === 1 && recs[0].fixed === "17.12.02" && recs[0].requires[0].id === "rockwellautomation:allen-bradley_stratix_5200");
  const it = { name: "Stratix 5200 firmware", version: "17.12.01" };
  assert.deepEqual(st(matchVerdict(it, "CVE-2023-20198", recs, ctx)), ["check", ["CONFIG_DEPENDENT"]], "the hardware is not on the list: the list may be incomplete");
  assert.equal(matchVerdict(it, "CVE-2023-20198", recs, { ...ctx, list: [{ ids: ["rockwellautomation:allen-bradley_stratix_5200"], version: "" }] }).state, "affected");
  assert.deepEqual(st(matchVerdict(it, "CVE-2023-20198", recs, { ...ctx, list: [{ ids: ["cisco:ios_xe"], version: "17.9.1" }] })), ["check", ["CONFIG_DEPENDENT"]]);
  assert.equal(matchVerdict({ ...it, version: "17.12.02" }, "CVE-2023-20198", recs, ctx).state, "not_affected", "the fixed firmware is clear on any hardware");
  // Huawei HG532 (CVE-2017-17215): every firmware version, on the HG532 hardware
  const hg = rangeRecords({ id: "CVE-2017-17215", nrng: nvdEntries(nvd("CVE-2017-17215")) });
  assert.equal(matchVerdict({ name: "HG532 firmware", version: "V100R001C01B020" }, "CVE-2017-17215", hg, { ...A("huawei:hg532_firmware", { exact: true }), list: [{ ids: ["huawei:hg532"], version: "" }] }).state, "affected");
});
/* ---- gates 3 and 4, as the browser applies them from meta.json ---- */
test("gate 3: a decisive verdict ships only from a proven stratum, with its precision and sample size (12.6)", () => {
  const it = { name: "openssh", version: "9.8p1" }, key = "not_affected|openssh|A|nvd";
  const no = matchVerdict(it, "CVE-2024-6387", SSH, { ...SSH_CTX, strata: {} });
  assert.deepEqual(st(no), ["check", ["UNPROVEN"]]); assert.equal(no.raw_state, "not_affected"); assert.equal(stratumOf(no), key);
  const yes = matchVerdict(it, "CVE-2024-6387", SSH, { ...SSH_CTX, strata: { [key]: { proven: true, precision: 0.996, n: 1204 } } });
  assert.equal(yes.state, "not_affected"); assert.deepEqual(yes.proven, { precision: 0.996, n: 1204 });
  const gate4 = matchVerdict(it, "CVE-2024-6387", SSH, { ...SSH_CTX, strata: { [key]: { proven: true, precision: 0.996, n: 1204 } }, clear_ok: false });
  assert.deepEqual(st(gate4), ["check", ["UNPROVEN"]]); assert.equal(gate4.proven, undefined);
});
test("the same function in the browser's shape: workbench-lib.js exposes matchVerdict and stratumKey, and is pure", () => {
  assert.equal(typeof W.matchVerdict, "function"); assert.equal(typeof W.stratumKey, "function");
  const before = JSON.stringify(SSH);
  const a = matchVerdict({ name: "openssh", version: "8.5p1" }, "CVE-2024-6387", SSH, SSH_CTX), b = matchVerdict({ name: "openssh", version: "8.5p1" }, "CVE-2024-6387", SSH, SSH_CTX);
  assert.deepEqual(a, b); assert.equal(JSON.stringify(SSH), before, "the ranges are not changed");
  assert.equal(matchVerdict({ name: "openssh", version: "8.5p1" }, "CVE-2099-0001", SSH, SSH_CTX).reasons[0], "NAME_ONLY", "another CVE's ranges are left out");
});
