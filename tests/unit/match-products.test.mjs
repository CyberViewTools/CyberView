// The product dictionary (match schema 3.1-3.6, 12.3a; design section 3): scripts/lib/products.mjs, built by
// scripts/products.mjs. No AI model, no network. Every input is a real source document saved unmodified: NVD Products API
// replies in tests/fixtures/nvd-cpes/, CVE List records, an OSV record, CSAF examples and a KEV file in
// tests/fixtures/products/ (each folder's README says where and when it was fetched), and the Scanner's own rule tables.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, readdirSync, existsSync, statSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import * as P from "../../scripts/lib/products.mjs";
import { compact, nvdEntries, rangeRecords } from "../../scripts/lib/cve.mjs";

const FX = new URL("../fixtures/", import.meta.url);
const fx = (p) => JSON.parse(readFileSync(new URL(p, FX), "utf8"));
const dir = (p) => readdirSync(new URL(p, FX)).filter((f) => f.endsWith(".json")).sort();
const NVD_FILES = dir("nvd-cpes/");
const RECORDS = dir("products/cvelist/").map((f) => fx(`products/cvelist/${f}`));
const PKG_RECORDS = dir("products/cvelist-packages/").map((f) => fx(`products/cvelist-packages/${f}`));
const rec = (id) => RECORDS.find((r) => r.cveMetadata.cveId === id) || PKG_RECORDS.find((r) => r.cveMetadata.cveId === id);
const KEV = dir("products/kev/").map((f) => fx(`products/kev/${f}`));
const CSAF = dir("products/csaf/").map((f) => fx(`products/csaf/${f}`));
const OSV = [fx("products/osv/GHSA-jfh8-c2jp-5v3q.json")];
const VENDORS = JSON.parse(readFileSync(new URL("../../config/match/vendors.json", import.meta.url), "utf8"));
const RENAMES = JSON.parse(readFileSync(new URL("../../config/match/renames.json", import.meta.url), "utf8"));
const RULES = await P.loadScannerRules(), SCANNER = P.scannerSeeds(RULES);

function nvdStore(files = NVD_FILES) { const s = P.emptyNvdStore(); for (const f of files) P.mergeNvd(s, P.nvdRows(fx(`nvd-cpes/${f}`))); return s; }
function inputs(extra = {}) {
  return { nvd: nvdStore(), entries: [...RECORDS, ...PKG_RECORDS].flatMap((r) => P.entriesFromRecord(r)), scanner: SCANNER, kev: KEV, csaf: CSAF, osv: OSV,
    config: { vendors: VENDORS, renames: RENAMES }, ...extra };
}
const BUILT = P.buildDictionary(inputs());
const to = (d, key) => (d.aliases.get(key) || []).map((t) => `${t.id}|${t.strength}|${t.basis}`).sort();

test("CPE names in both formats: NVD's 2.3 names and the 2.2 URIs CVE records carry", () => {
  const pan = fx("nvd-cpes/pan-os.json").products.map((p) => p.cpe.cpeName).find((c) => c.includes(":paloaltonetworks:pan-os:"));
  assert.equal(P.parseCpe(pan).part, "o"); assert.equal(P.cpeId(pan), "paloaltonetworks:pan-os");
  const rhel = rec("CVE-2024-6387").containers.cna.affected.find((a) => a.product === "Red Hat Enterprise Linux 9").cpes[0];
  assert.deepEqual(P.parseCpe(rhel), { part: "a", vendor: "redhat", product: "enterprise_linux", version: "9", update: "", target_sw: "", target_hw: "" });
  // an escaped version ("12.0\(1\)xe") and a target_hw field (Microsoft's cpeApplicability)
  const ios = fx("nvd-cpes/ios-xe.json").products.map((p) => p.cpe.cpeName).find((c) => c.includes("\\("));
  assert.ok(/\(/.test(P.parseCpe(ios).version) && !/\\/.test(P.parseCpe(ios).version));
  const win = rec("CVE-2024-30078").containers.cna.cpeApplicability[0].nodes[0].cpeMatch.map((m) => m.criteria).find((c) => /:x86:\*$/.test(c));
  assert.equal(P.parseCpe(win).target_hw, "x86");
  // a Scanner rule whose "cpe" is a note, not a CPE (scanner/lib/fp-apps.mjs)
  const note = RULES.flat().find((r) => /<model>/.test(r.cpe || "")).cpe;
  assert.equal(P.parseCpe(note), null); assert.ok(!SCANNER.some((s) => s.vp.includes("<")));
  assert.equal(P.parseCpe(""), null);
});

test("3.4 step 4: package URLs from packageName + collectionURL on real records; registries only", () => {
  const pk = Object.fromEntries(PKG_RECORDS.flatMap((r) => P.entriesFromRecord(r)).filter((e) => e.packageName).map((e) => [`${e.packageName}|${e.collectionURL}`, P.purlFromPackage(e.packageName, e.collectionURL)]));
  assert.equal(pk["@penpot/mcp|https://www.npmjs.com"], "pkg:npm/%40penpot/mcp");
  assert.equal(pk["ansible-core|https://pypi.org/project/ansible-core/"], "pkg:pypi/ansible-core");
  assert.equal(pk["apache-airflow-core|https://pypi.python.org"], "pkg:pypi/apache-airflow-core");
  assert.equal(pk["de.tum.in.ase:artemis-java-test-sandbox|https://repo.maven.apache.org/maven2"], "pkg:maven/de.tum.in.ase/artemis-java-test-sandbox");
  assert.equal(pk["audited|https://rubygems.org"], "pkg:gem/audited");
  assert.equal(pk["github.com/netbirdio/netbird|https://pkg.go.dev"], "pkg:golang/github.com/netbirdio/netbird");
  assert.equal(pk["PeterO.Cbor|https://nuget.org/packages"], "pkg:nuget/petero.cbor");
  assert.equal(pk["symfony/security-http|https://packagist.org/packages/symfony/security-http"], "pkg:composer/symfony/security-http");
  assert.equal(pk["ash|https://repo.hex.pm"], "pkg:hex/ash");
  assert.equal(pk["Dancer|https://cpan.org/modules"], "pkg:cpan/Dancer");
  assert.equal(pk["libssh|https://access.redhat.com/downloads/content/package-browser/"], "pkg:rpm/redhat/libssh");
  assert.equal(pk["libssh|https://www.libssh.org"], null);                          // a project's home page is no registry
  assert.equal(pk["OpenSC|https://github.com/OpenSC/OpenSC"], null);                // nor is a source repository
  assert.equal(P.purlId("pkg:npm/%40penpot/mcp"), "npm:@penpot/mcp");
  assert.equal(P.purlId("pkg:maven/de.tum.in.ase/artemis-java-test-sandbox"), "maven:de.tum.in.ase/artemis-java-test-sandbox");
  assert.equal(P.purlId("not a purl"), null);
  const osv = P.osvPackages(OSV[0]);
  assert.ok(osv.some((p) => p.purl === "pkg:maven/org.apache.logging.log4j/log4j-core" && p.name === "org.apache.logging.log4j:log4j-core"));
  assert.ok(osv.every((p) => p.cve === "CVE-2021-44228"));
  assert.equal(new Set(osv.map((p) => p.purl)).size, osv.length);                   // one per package, repeats folded
});

test("3.4 step 5: CSAF product trees give vendor and product names (real OASIS examples)", () => {
  const [cisco, rh] = CSAF;
  assert.deepEqual(P.csafProducts(cisco).map((p) => `${p.vendor}|${p.product}|${p.cpe}|${p.purl}`).sort(), ["Cisco|Cisco IOS XE Software|null|null", "Cisco|IOS|null|null"]);
  assert.deepEqual(P.csafProducts(rh).map((p) => `${p.vendor}|${p.product}`), ["Red Hat|Red Hat OpenShift Enterprise"]);   // a product_family with no product_name under it
  assert.deepEqual(P.csafProducts(null), []);
});

test("NVD Products API replies are read into a compact store; merging is idempotent", () => {
  const rows = NVD_FILES.flatMap((f) => P.nvdRows(fx(`nvd-cpes/${f}`)));
  assert.equal(rows.length, NVD_FILES.reduce((n, f) => n + fx(`nvd-cpes/${f}`).products.length, 0));
  const ssh = rows.filter((r) => r.vp === "openbsd:openssh");
  assert.ok(ssh.length > 100 && ssh.every((r) => !/\d/.test(r.stem)), "the version is cut from every title");
  assert.ok(ssh.some((r) => r.stem === "OpenBSD OpenSSH"));
  // "Cisco IOS 12.0.1 XE" for cisco:ios:12.0(1)xe is Cisco IOS, not "Cisco IOS XE"
  assert.ok(rows.filter((r) => r.vp === "cisco:ios").every((r) => r.stem === "Cisco IOS"));
  // NVD's deprecations: PulseSecure's product moved to Ivanti's, a misfiled vendor to Palo Alto Networks
  assert.ok(rows.some((r) => r.vp === "pulsesecure:pulse_connect_secure" && r.deprecated && r.by.includes("ivanti:connect_secure")));
  assert.ok(rows.some((r) => r.vp === "altaware:palo_alto_networks_panos" && r.by.includes("paloaltonetworks:pan-os")));
  const s = nvdStore(), once = JSON.stringify(s); for (const f of NVD_FILES) P.mergeNvd(s, P.nvdRows(fx(`nvd-cpes/${f}`)));
  assert.equal(JSON.stringify(s), once);
  assert.equal(s.products["openbsd:openssh"].p, "a"); assert.equal(s.products["openbsd:openssh"].a, 1);
  assert.equal(s.products["altaware:palo_alto_networks_panos"].a, 0);
  assert.ok(Object.values(s.products).every((x) => x.t.length <= P.NVD_STEMS));
});

test("CVE JSON 5 records give identity entries for the assigner and CISA's ADP container, and cpeApplicability", () => {
  const e = P.entriesFromRecord(rec("CVE-2024-6387"));
  assert.ok(e.every((x) => x.cve === "CVE-2024-6387"));
  const rhel = e.find((x) => x.product === "Red Hat Enterprise Linux 9");
  assert.equal(rhel.src, "cna"); assert.equal(rhel.vendor, "Red Hat"); assert.equal(rhel.packageName, "openssh");
  assert.ok(e.find((x) => !x.product && x.packageName === "OpenSSH"), "an entry with only a package name is kept");
  assert.ok(P.entriesFromRecord(rec("CVE-2024-3400")).filter((x) => x.src === "adp").every((x) => x.vendor === "paloaltonetworks" && x.product === "pan-os"));
  // Microsoft states its CPEs in cpeApplicability, not on each affected entry
  const app = P.entriesFromRecord(rec("CVE-2024-38063")).find((x) => x.applicability);
  assert.ok(app.cpes.some((c) => P.cpeId(c) === "microsoft:windows_10_22h2"));
  // "n/a" vendors and products are no name at all
  assert.ok(!P.entriesFromRecord(rec("CVE-2023-44487")).some((x) => x.vendor === "n/a" || x.product === "n/a"));
  assert.deepEqual(P.entriesFromRecord(null), []);
});

test("corpus rows in the shape scripts/lib/cve.mjs keeps (rng, nrng) give one identity entry per affected entry", () => {
  // B's real fixtures: a CVE List record through compact(), NVD's reply through nvdEntries()
  for (const id of ["CVE-2024-3400", "CVE-2024-6387", "CVE-2021-44228", "CVE-2023-20198", "CVE-2025-0282"]) {
    const row = { ...compact(fx(`cve-ranges/${id}.json`)), nrng: nvdEntries(fx(`nvd/${id}.json`).vulnerabilities[0].cve) };
    const e = P.corpusEntries(row), recs = rangeRecords(row);
    assert.equal(e.length, row.rng.length + row.nrng.e.length, id);
    assert.ok(e.every((x) => x.cve === id));
    // every NVD entry's CPE id survives the round trip
    assert.deepEqual(e.filter((x) => x.src === "nvd").map((x) => P.cpeId(x.cpes[0])), row.nrng.e.map((x) => x.cpes[0]));
    // the same entries rangeRecords() writes: each record's product_ref names an entry's vendor/product/package
    for (const r of recs) assert.ok(e.some((x) => x.src === r.src && x.vendor === r.product_ref.vendor && x.product === r.product_ref.product), `${id} ${r.product_ref.product}`);
  }
  const ssh = P.corpusEntries({ ...compact(fx("cve-ranges/CVE-2024-6387.json")), nrng: nvdEntries(fx("nvd/CVE-2024-6387.json").vulnerabilities[0].cve) });
  const rhel = ssh.find((x) => x.product === "Red Hat Enterprise Linux 9");
  assert.equal(P.cpeId(rhel.cpes[0]), "redhat:enterprise_linux"); assert.equal(rhel.packageName, "openssh");
  assert.ok(ssh.some((x) => x.src === "nvd" && P.cpeId(x.cpes[0]) === "openbsd:openssh"));
  // an older row (before CORPUS_VERSION 3): its first vendor/product and NVD's ranges as our KEV file holds them
  const kev = KEV.find((k) => k.cve === "CVE-2026-123158"), { rng, ...old } = compact(rec("CVE-2026-123158"));
  assert.deepEqual(P.corpusEntries({ ...old, aff: kev.affected }).filter((x) => x.src === "nvd").map((x) => P.cpeId(x.cpes[0])), ["openbsd:openssh"]);
  assert.deepEqual(P.corpusEntries({ ...compact(fx("cve-ranges/CVE-2024-3400.json")), state: "R" }), []);   // rejected CVEs are left out
});

test("every range record of the corpus fixtures finds its product id in a dictionary built from those rows", () => {
  const ids = ["CVE-2024-3400", "CVE-2024-6387", "CVE-2021-44228", "CVE-2023-20198", "CVE-2025-0282"];
  const rows = ids.map((id) => ({ ...compact(fx(`cve-ranges/${id}.json`)), nrng: nvdEntries(fx(`nvd/${id}.json`).vulnerabilities[0].cve) }));
  const d = P.buildDictionary(inputs({ entries: rows.flatMap((r) => P.corpusEntries(r)) }));
  let n = 0, a = 0;
  for (const r of rows.flatMap((row) => rangeRecords(row))) { const x = P.productIdFor(d, r.product_ref); n++; assert.ok(x && d.products.has(x.id), r.product_ref.product); if (x.strength === "A") a++; }
  assert.ok(n > 50 && a > 0);
  assert.equal(P.productIdFor(d, { vendor: "Palo Alto Networks", product: "PAN-OS", cpe: [] }).id, "paloaltonetworks:pan-os");
});

test("3.4 step 1: NVD's product list seeds one product per vendor:product, with its titles as aliases (A)", () => {
  const ssh = BUILT.products.get("openbsd:openssh");
  assert.equal(ssh.name, "OpenSSH"); assert.equal(ssh.vendor, "OpenBSD"); assert.equal(ssh.kind, "application");
  assert.deepEqual(ssh.cpe, ["openbsd:openssh"]); assert.equal(ssh.scheme, "openssh"); assert.deepEqual(ssh.basis, ["cpe"]);
  assert.ok(to(BUILT, "openssh").includes("openbsd:openssh|A|cpe"));
  assert.equal(BUILT.products.get("paloaltonetworks:pan-os").kind, "os");
  assert.equal(BUILT.products.get("cisco:ios_xe").scheme, "cisco_ios");
  assert.deepEqual(to(BUILT, "ios_xe"), ["cisco:ios_xe|A|cpe"]);
  assert.ok(to(BUILT, "pulse_connect_secure").includes("pulsesecure:pulse_connect_secure|A|cpe"));
  // the CPEs in a record's cpeApplicability are product codes too
  assert.ok(to(BUILT, "windows_10_22h2").includes("microsoft:windows_10_22h2|A|cpe"));
  assert.equal(BUILT.products.get("microsoft:windows_10_22h2").scheme, "windows_build");
  for (const [k, list] of BUILT.aliases) for (const t of list) assert.ok(BUILT.products.has(t.id), `alias ${k} points at a product: ${t.id}`);
  for (const p of BUILT.products.values()) assert.match(p.id, P.ID_RE);
});

test("3.4 step 2: a record giving both a name and a CPE teaches an alias of the CPE's product (A, basis cpe)", () => {
  assert.ok(to(BUILT, "enterprise_linux_9").includes("redhat:enterprise_linux|A|cpe"));
  assert.ok(to(BUILT, "openshift_container_platform").includes("redhat:openshift|A|cpe"));
  assert.ok(to(BUILT, "ceph_storage_5").includes("redhat:ceph_storage|A|cpe"));
  assert.ok(BUILT.products.has("redhat:ceph_storage"), "a CPE known only from a CVE record still becomes a product");
  assert.equal(BUILT.aliases.get("enterprise_linux_9").find((t) => t.id === "redhat:enterprise_linux").vendor_key, "redhat");
  assert.ok(BUILT.stats.record_cpe_pairs >= 10);
});

test("3.4 step 3: the Scanner's rule tables load, and their CPEs become aliases (A, basis scanner)", () => {
  assert.ok(SCANNER.length >= 30);
  assert.ok(SCANNER.every((s) => P.ID_RE.test(s.vp)));
  assert.ok(SCANNER.some((s) => s.vp === "apache:axis2" && s.product === "Axis2"));
  assert.ok(to(BUILT, "axis2").includes("apache:axis2|A|scanner"));
  assert.ok(BUILT.products.get("apache:axis2").basis.includes("scanner"));
});

test("3.4 step 4: packages become purl-based products (A, basis package); distribution builds only by their purl", () => {
  const npm = BUILT.products.get("npm:@penpot/mcp");
  assert.deepEqual(npm.purl, ["pkg:npm/%40penpot/mcp"]); assert.equal(npm.kind, "package"); assert.equal(npm.scheme, "semver");
  assert.equal(BUILT.products.get("pypi:ansible-core").scheme, "python");
  assert.equal(BUILT.products.get("maven:org.apache.logging.log4j/log4j-core").scheme, "maven");
  assert.ok(to(BUILT, "log4j_core").includes("maven:org.apache.logging.log4j/log4j-core|A|package"));
  assert.ok(to(BUILT, "log4j_core").length > 1, "the same artifact in several groups stays several ids");
  assert.equal(BUILT.purl.get("pkg:rpm/redhat/openssh"), "rpm:redhat/openssh");
  assert.equal(BUILT.products.get("rpm:redhat/openssh").scheme, "rpm");
  assert.ok(!to(BUILT, "openssh").some((x) => x.startsWith("rpm:")), "Red Hat's openssh package does not shadow OpenSSH");
});

test("3.4 step 5: CSAF names without a helper go through the rules (B)", () => {
  assert.deepEqual(BUILT.joins.get("cisco|ios"), { id: "cisco:ios", strength: "B", via: "keys" });
  assert.ok(BUILT.products.has("redhat:openshift_enterprise"));
});

test("3.4 step 6: CISA KEV names join the CPE of the entry's CVE (B); a KEV entry without NVD's CPEs goes to the rules", () => {
  // "Ivanti Connect Secure" with NVD's ivanti:connect_secure ranges; "OpenBSD OpenSSH" with openbsd:openssh
  assert.ok(to(BUILT, "connect_secure").includes("ivanti:connect_secure|B|cpe"));
  assert.equal(BUILT.stats.kev_joined, 2);
  // CVE-2021-44228's file carries no NVD ranges: "Apache Log4j2" goes to the rules
  assert.equal(BUILT.stats.kev_rule, 1);
  assert.ok(BUILT.joins.has("apache|log4j2"));
});

test("3.4 step 7: equal vendor and product keys join (B); a unique product key of 6+ letters joins alone (C); else a new id", () => {
  assert.deepEqual(BUILT.joins.get("paloaltonetworks|pan_os"), { id: "paloaltonetworks:pan-os", strength: "B", via: "keys" });
  // the release-named Windows products join the codes Microsoft states in cpeApplicability
  assert.equal(BUILT.joins.get("microsoft|windows_10_22h2").id, "microsoft:windows_10_22h2");
  assert.equal(BUILT.joins.get("microsoft|windows_10_1809").id, "microsoft:windows_10_1809");
  // "Ivanti Connect Secure" joins the id NVD moved PulseSecure's product to
  assert.deepEqual(BUILT.joins.get("ivanti|connect_secure"), { id: "ivanti:connect_secure", strength: "B", via: "keys" });
  // "Cisco IOS XE Software" joins cisco:ios_xe
  assert.equal(BUILT.joins.get("cisco|ios_xe_software").id, "cisco:ios_xe");
  // the package-only "OpenSSH" (no vendor): openssh:openssh was renamed to openbsd:openssh, so the key is unique
  assert.deepEqual(BUILT.joins.get("|openssh"), { id: "openbsd:openssh", strength: "C", via: "unique-key" });
  // a short product key never joins by itself: "MaxKB" (5 letters) stays a rule-made id
  const maxkb = BUILT.unresolved.find((u) => u.product === "MaxKB");
  assert.ok(maxkb && maxkb.id === "1paneldev:maxkb" && maxkb.cves === 1);
  // names nothing joins get a new rule-made id (B with a vendor) and are listed with their CVE count
  const sinec = BUILT.unresolved.find((x) => x.id === "siemens:sinec_nms");
  assert.equal(sinec.cves, 1); assert.equal(sinec.vendor_key, "siemens"); assert.equal(sinec.key, "sinec_nms"); assert.deepEqual(sinec.sources, ["adp"]);
  assert.deepEqual(BUILT.products.get("siemens:sinec_nms").basis, ["rule"]);
  assert.ok(to(BUILT, "sinec_nms").includes("siemens:sinec_nms|B|rule"));
  assert.ok(BUILT.stats.unresolved_cves_distinct > 0 && BUILT.stats.unresolved_cves_distinct <= BUILT.stats.cves);
});

test("3.5: renames (successor) from NVD's deprecations and from the hand table", () => {
  assert.equal(BUILT.products.get("pulsesecure:pulse_connect_secure").successor, "ivanti:connect_secure");
  assert.equal(BUILT.products.get("altaware:palo_alto_networks_panos").successor, "paloaltonetworks:pan-os");
  assert.equal(BUILT.products.get("openssh:openssh").successor, "openbsd:openssh");
  assert.equal(BUILT.products.get("openbsd:openssh").successor, null);
  // without NVD's reply for it, the hand table (config/match/renames.json shape) gives the same rename
  const hand = P.buildDictionary(inputs({ nvd: nvdStore(NVD_FILES.filter((f) => f !== "connect-secure.json")),
    config: { vendors: VENDORS, renames: { renames: [{ from: "pulsesecure:pulse_connect_secure", to: "ivanti:connect_secure" }] } } }));
  assert.equal(hand.products.get("pulsesecure:pulse_connect_secure").successor, "ivanti:connect_secure");
});

test("3.5 families: NVD's release products join their base (windows_10_22h2 in microsoft:windows_10)", () => {
  assert.ok(BUILT.products.has("microsoft:windows_10"));                         // from NVD's reply for the base product
  assert.equal(BUILT.products.get("microsoft:windows_10_22h2").family, "microsoft:windows_10");
  assert.equal(BUILT.products.get("microsoft:windows_11_22h2").family, null);    // NVD's list here has no windows_11 base
  assert.equal(BUILT.products.get("microsoft:windows_10").family, null);
  // the assigner's names alone (Microsoft's cpeApplicability left out): a release NVD lists joins it; a release it does not
  // list gets its own id in the family of the base, and is not listed as unresolved
  // (also the CPEs applicability() in scripts/lib/cve.mjs joined to named entries, `appl_cpes`)
  const names = inputs(); names.entries = names.entries.filter((e) => !e.applicability).map((e) => (e.appl_cpes ? { ...e, cpes: e.cpes.filter((c) => !e.appl_cpes.includes(c)) } : e));
  const d = P.buildDictionary(names);
  assert.deepEqual(d.joins.get("microsoft|windows_10_22h2"), { id: "microsoft:windows_10_22h2", strength: "B", via: "keys" });
  assert.deepEqual(d.joins.get("microsoft|windows_10_21h2"), { id: "microsoft:windows_10_21h2", strength: "B", via: "family" });
  assert.equal(d.products.get("microsoft:windows_10_21h2").family, "microsoft:windows_10");
  assert.deepEqual(d.products.get("microsoft:windows_10_21h2").basis, ["rule"]);
  assert.ok(!d.unresolved.some((u) => u.id === "microsoft:windows_10_21h2"));
  assert.equal(P.resolveName(d, "Microsoft", "Windows 10 Version 21H2 for x64-based Systems").id, "microsoft:windows_10_21h2");
});

test("3.4 step 5, A path: a CSAF product's CPE or purl helper names its product (Red Hat RHSA-2024:4312)", () => {
  const rh = P.csafProducts(CSAF.find((d) => /4312/.test(JSON.stringify(d.document && d.document.tracking && d.document.tracking.id))));
  assert.deepEqual(rh.filter((p) => p.cpe).map((p) => `${p.product}|${p.cpe}`).sort(), ["Red Hat Enterprise Linux AppStream (v. 9)|redhat:enterprise_linux", "Red Hat Enterprise Linux BaseOS (v. 9)|redhat:enterprise_linux"]);
  assert.ok(rh.some((p) => p.purl === "pkg:rpm/redhat/openssh-askpass"));
  assert.ok(to(BUILT, "enterprise_linux_appstream").includes("redhat:enterprise_linux|A|cpe"));
  assert.ok(BUILT.products.get("rpm:redhat/openssh-askpass").basis.includes("package"));
  assert.ok(!BUILT.aliases.has("openssh_askpass"), "a distribution package is reached by its purl only");
});

test("3.1: product records carry exactly the schema's fields, platforms from the sources, sorted lists", () => {
  const w = BUILT.products.get("microsoft:windows_10_22h2");
  assert.deepEqual(Object.keys(w), ["id", "name", "vendor", "kind", "cpe", "purl", "scheme", "platforms", "editions", "family", "successor", "basis"]);
  assert.equal(w.name, "Windows 10 Version 22H2"); assert.equal(w.vendor, "Microsoft"); assert.equal(w.kind, "os");
  const apps = BUILT.products.get("microsoft:365_apps_for_enterprise");
  assert.deepEqual(apps.platforms, ["x64", "x86"]);                                // "32-bit Systems", "x64-based Systems"
  assert.equal(apps.name, "365 Apps for Enterprise");
  const pan = BUILT.products.get("paloaltonetworks:pan-os");
  assert.equal(pan.name, "PAN-OS"); assert.equal(pan.vendor, "Palo Alto Networks"); // the vendor's own spelling, not the CPE code
  for (const p of BUILT.products.values()) for (const k of ["cpe", "purl", "platforms"]) assert.deepEqual(p[k], [...p[k]].sort());
});

test("the build is deterministic: input order does not change the output", () => {
  const shuffled = inputs(); shuffled.entries = shuffled.entries.slice().reverse(); shuffled.csaf = CSAF.slice().reverse();
  assert.equal(JSON.stringify(P.serialise(P.buildDictionary(shuffled))), JSON.stringify(P.serialise(P.buildDictionary(inputs()))));
});

test("resolution by the alias index (6.3 steps 4 and 5): vendor first, product key alone only when unique", () => {
  assert.deepEqual(P.resolveName(BUILT, "Palo Alto Networks", "PAN-OS"), { id: "paloaltonetworks:pan-os", strength: "A", basis: "cpe", key: "pan_os" });
  assert.equal(P.resolveName(BUILT, "OpenBSD", "OpenSSH").strength, "A");
  assert.deepEqual(P.resolveName(BUILT, "", "OpenSSH"), { id: "openbsd:openssh", strength: "C", basis: "cpe", key: "openssh" });  // no vendor: C at best
  assert.equal(P.resolveName(BUILT, "Microsoft", "Windows 10 Version 22H2 for x64-based Systems").id, "microsoft:windows_10_22h2");
  assert.ok(P.resolveName(BUILT, "", "log4j-core").ambiguous.length > 1);
  assert.equal(P.resolveName(BUILT, "Siemens", "SINEC NMS").strength, "B");
  assert.equal(P.resolveName(BUILT, "", "CyberView"), null);
});

test("12.3a identity test: hide the CPE, resolve the name with the rules, compare; per strength and per vendor", () => {
  const r = P.identityTest(inputs());
  assert.ok(r.pairs >= 10);
  assert.equal(r.pairs, r.resolved + r.none + r.ambiguous);
  for (const s of ["A", "B", "C"]) assert.ok(r.by_strength[s].n >= r.by_strength[s].correct);
  assert.ok(r.by_vendor.paloaltonetworks.correct >= 1);                            // pan-os resolves without its CPE (NVD knows it)
  assert.ok(r.by_vendor.redhat.pairs > 0);
  assert.deepEqual(r.trusted_b_vendors, []);                                     // nobody has 300 held-out B pairs here
  // the gate itself, on the same real pairs with the bar lowered: only vendors at 99% with enough B pairs pass
  const g = P.identityTest(inputs(), { minPairs: 1 });
  for (const v of g.trusted_b_vendors) assert.ok(g.by_vendor[v].b_n >= 1 && g.by_vendor[v].b_correct / g.by_vendor[v].b_n >= 0.99);
  for (const [v, x] of Object.entries(g.by_vendor)) if (x.b_n && x.b_correct / x.b_n < 0.99) assert.ok(!g.trusted_b_vendors.includes(v));
  assert.ok(Object.values(g.by_vendor).some((x) => x.b_n > 0));
});

test("the NVD Products API step: the CVE step's paging and pauses, resumes where it stopped, then reads only changes", async () => {
  const pages = NVD_FILES.map((f) => fx(`nvd-cpes/${f}`)), calls = [], sleeps = [];
  const fetchJson = async (url) => { calls.push(url); const i = Number(new URL(url).searchParams.get("startIndex")) / 200; return pages[i] ? { ...pages[i], totalResults: pages.length * 200 } : null; };
  const store = P.emptyNvdStore();
  const r1 = await P.fetchNvdProducts({ store, fetchJson, sleep: async (ms) => sleeps.push(ms), now: () => Date.parse("2026-11-28T10:00:00Z"), key: "", pageSize: 200 });
  assert.equal(r1.complete, true); assert.equal(r1.pages, pages.length);
  assert.ok(calls[0].startsWith("https://services.nvd.nist.gov/rest/json/cpes/2.0?resultsPerPage=200&startIndex=0"));
  assert.deepEqual(sleeps, Array(pages.length - 1).fill(6500));                  // the CVE step's pause without an API key
  assert.equal(store.since, "2026-11-28T10:00:00Z"); assert.equal(store.next, null);
  assert.ok(store.products["openbsd:openssh"]);
  calls.length = 0;
  await P.fetchNvdProducts({ store, fetchJson, sleep: async () => {}, now: () => Date.parse("2026-11-29T10:00:00Z"), key: "k", pageSize: 200 });
  assert.match(calls[0], /lastModStartDate=2026-11-28T09:55:00\.000Z&lastModEndDate=2026-11-29T10:00:00\.000Z/);
  // a page that fails four times stops the run; the next run resumes at that page
  const fresh = P.emptyNvdStore();
  const flaky = async (url) => (new URL(url).searchParams.get("startIndex") === "400" ? null : fetchJson(url));
  const r3 = await P.fetchNvdProducts({ store: fresh, fetchJson: flaky, sleep: async () => {}, now: () => 0, key: "", pageSize: 200 });
  assert.equal(r3.complete, false); assert.equal(fresh.next, 400); assert.equal(fresh.since, null);
  // a time budget stops a long full read between pages
  const slow = P.emptyNvdStore(); let t = 0;
  const r4 = await P.fetchNvdProducts({ store: slow, fetchJson, sleep: async () => {}, now: () => (t += 11 * 6e4), key: "", pageSize: 200, maxMinutes: 10 });
  assert.equal(r4.complete, false); assert.equal(slow.next, 200);
});

test("written files: products by SHA-1, aliases and unresolved names by first character, under the size limits", () => {
  const out = mkdtempSync(join(tmpdir(), "products-"));
  const meta = P.writeDictionary(out, BUILT, { builtAt: "2026-11-28T00:00:00Z", identity: P.identityTest(inputs()) });
  assert.equal(meta.v, 1); assert.equal(meta.built_at, "2026-11-28T00:00:00Z"); assert.equal(meta.counts.products, BUILT.products.size);
  for (const f of ["meta.json", "unresolved.json", "vendors.json"]) assert.ok(existsSync(join(out, f)));
  const shards = readdirSync(join(out, "products"));
  assert.ok(shards.every((f) => /^[0-9a-f]{2,}\.json$/.test(f))); assert.equal(meta.product_shards.length, shards.length);
  const ssh = JSON.parse(readFileSync(join(out, "products", P.productShard("openbsd:openssh") + ".json"), "utf8"));
  assert.ok(ssh.products.some((p) => p.id === "openbsd:openssh"));
  assert.equal(P.aliasShard("365_apps_for_enterprise"), "0"); assert.equal(P.aliasShard("openssh"), "o"); assert.equal(P.aliasShard(""), "_");
  const o = JSON.parse(readFileSync(join(out, "aliases", "o.json"), "utf8"));
  assert.ok(o.aliases.find((a) => a.k === "openssh").to.some((t) => t.id === "openbsd:openssh" && t.strength === "A" && t.basis === "cpe" && t.vendor_key === "openbsd"));
  for (const d of ["products", "aliases", "unresolved"]) for (const f of readdirSync(join(out, d))) assert.ok(statSync(join(out, d, f)).size < P.LIMITS.product_shard);
  const un = JSON.parse(readFileSync(join(out, "unresolved.json"), "utf8"));
  assert.equal(un.names, BUILT.unresolved.length); assert.ok(un.top.length && un.by_vendor.length);
  assert.equal(un.shards.flatMap((k) => JSON.parse(readFileSync(join(out, "unresolved", k + ".json"), "utf8")).unresolved).length, BUILT.unresolved.length);
  // shards carry no build time: a second build of the same input writes the same bytes
  const before = readFileSync(join(out, "aliases", "o.json"), "utf8");
  P.writeDictionary(out, P.buildDictionary(inputs()), { builtAt: "2026-11-29T00:00:00Z" });
  assert.equal(readFileSync(join(out, "aliases", "o.json"), "utf8"), before);
  // a shard over the limit is split one hex digit further
  assert.ok([...P.shardBy([...BUILT.products.values()], (p, len) => P.productHash(p.id).slice(0, Math.max(2, len)), 2, 200).keys()].some((k) => k.length > 2));
});
