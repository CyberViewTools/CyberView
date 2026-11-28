// Name normalisation (match schema 3.3): W.normName / W.splitName / W.normVendor in site/workbench-lib.js, the ONE function
// the product dictionary build (scripts/products.mjs) and the browser both use. The step tests below use the spec's own 3.3
// examples (marked "spec example") and a few short strings for a single rule; the last test takes every name from real
// source documents in tests/fixtures/ (CVE List records, NVD Products API replies, a Red Hat CSAF advisory).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";

const sandbox = { window: {} };
vm.runInNewContext(readFileSync(new URL("../../site/workbench-lib.js", import.meta.url), "utf8"), sandbox);
const W = sandbox.window.CVWorkbench;
const VENDORS = JSON.parse(readFileSync(new URL("../../config/match/vendors.json", import.meta.url), "utf8"));
const plain = (x) => JSON.parse(JSON.stringify(x));
const key = (product, vendor) => W.normName(product, { vendor: vendor || "", vendors: VENDORS });

test("3.3 step 1 (rule cases): NFKD, accents dropped, lowercase", () => {
  assert.equal(key("Société Générale Café"), "societe_generale_cafe");
  assert.equal(key("ＯｐｅｎＳＳＨ"), "openssh");                     // full-width letters fold under NFKD
});

test("3.3 step 2 (rule cases): trademark marks removed", () => {
  assert.equal(key("Intel® Xeon™ Processor"), "intel_xeon_processor");
  assert.equal(key("Acrobat(R) Reader(TM)"), "acrobat_reader");
});

test("3.3 step 3 (spec example \"Red Hat, Inc.\" and rule cases): legal forms removed from vendors, and the leading 'the'", () => {
  assert.equal(W.normVendor("Red Hat, Inc.", VENDORS), "redhat");
  assert.equal(W.normVendor("Siemens AG", VENDORS), "siemens");
  assert.equal(W.normVendor("Acme Widgets Co., Ltd.", VENDORS), "acmewidgets");
  assert.equal(W.normVendor("Example S.A.", VENDORS), "example");
  assert.equal(W.normVendor("The Document Foundation", VENDORS), "documentfoundation");
  assert.equal(W.normVendor("Foo GmbH", VENDORS), "foo");
  assert.equal(W.normVendor("", VENDORS), "");
});

test("3.3 step 4 (spec examples: the vendor table entries named in 3.3): the vendor alias table", () => {
  assert.equal(W.normVendor("The Apache Software Foundation", VENDORS), "apache");
  assert.equal(W.normVendor("Apache Software Foundation", VENDORS), "apache");
  assert.equal(W.normVendor("Microsoft Corporation", VENDORS), "microsoft");
  assert.equal(W.normVendor("Palo Alto Networks", VENDORS), "paloaltonetworks");
  assert.equal(W.normVendor("F5 Networks", VENDORS), "f5");
  assert.equal(W.normVendor("F5, Inc.", VENDORS), "f5");
  // a vendor the table does not know: its words run together, as NVD writes vendors
  assert.equal(W.normVendor("Acme Software", VENDORS), "acmesoftware");
  // Broadcom's VMware products keep the vmware vendor (successor handling is in the dictionary)
  assert.equal(W.normVendor("Broadcom", VENDORS, "VMware ESXi"), "vmware");
  assert.equal(W.normVendor("Broadcom", VENDORS, "Brocade Fabric OS"), "broadcom");
  assert.equal(key("VMware ESXi", "Broadcom"), "esxi");
});

test("3.3 step 5 (spec examples \"6.17 for RHEL 9\", \"Windows 10 Version 22H2 for x64-based Systems\", and rule cases): version, build and platform tokens are cut into fields", () => {
  const s = plain(W.splitName("Red Hat Satellite 6.17 for RHEL 9", { vendor: "Red Hat", vendors: VENDORS }));
  assert.equal(s.key, "satellite"); assert.equal(s.version, "6.17"); assert.deepEqual(s.distro, { name: "rhel", release: "9" });
  const w = plain(W.splitName("Windows 10 Version 22H2 for x64-based Systems", { vendor: "Microsoft", vendors: VENDORS }));
  assert.equal(w.key, "windows_10"); assert.equal(w.release, "22h2"); assert.deepEqual(w.platforms, ["x64"]);
  assert.equal(plain(W.splitName("7-Zip (64-bit)")).key, "7_zip");
  assert.deepEqual(plain(W.splitName("7-Zip (64-bit)")).platforms, ["x64"]);
  assert.deepEqual(plain(W.splitName("Foo Agent x86_64")).platforms, ["x64"]);
  assert.deepEqual(plain(W.splitName("Foo Agent amd64")).platforms, ["x64"]);
  assert.deepEqual(plain(W.splitName("Foo Agent arm64")).platforms, ["arm64"]);
  assert.deepEqual(plain(W.splitName("Foo Agent (x86)")).platforms, ["x86"]);
  assert.equal(plain(W.splitName("Foo Agent (x64)")).key, "foo_agent");
  assert.equal(plain(W.splitName("Office 2016 for 32-bit Systems")).key, "office_2016");
  assert.deepEqual(plain(W.splitName("Office 2016 for 32-bit Systems")).platforms, ["x86"]);
  const l = plain(W.splitName("Adobe Reader en-US (English)"));
  assert.equal(l.key, "adobe_reader"); assert.equal(l.lang, "en-us");
  assert.equal(key("Firefox for Android"), "firefox");
  assert.deepEqual(plain(W.splitName("Firefox for Android")).platforms, ["android"]);
  const b = plain(W.splitName("Backup Exec 22.1 (build 1234)"));
  assert.equal(b.key, "backup_exec"); assert.equal(b.version, "22.1"); assert.equal(b.build, "1234");
  assert.equal(plain(W.splitName("Java SE 8 Update 381")).update, "update 381");
  const sc = plain(W.splitName("Windows Server 2025 (Server Core installation)", { vendor: "Microsoft", vendors: VENDORS }));
  assert.equal(sc.key, "windows_server_2025"); assert.equal(sc.edition, "server core");
  const v = plain(W.splitName("Red Hat Network Satellite Server v 5.4", { vendor: "Red Hat", vendors: VENDORS }));
  assert.equal(v.key, "network_satellite_server"); assert.equal(v.version, "5.4");
  assert.equal(plain(W.splitName("Windows Server 2008 R2 Service Pack 1")).update, "sp1");
  assert.equal(plain(W.splitName("Windows Server 2008 R2 SP1")).key, "windows_server_2008_r2");
  const e = plain(W.splitName("IntelliJ IDEA Ultimate 2024.1", { editions: ["ultimate", "community"] }));
  assert.equal(e.key, "intellij_idea"); assert.equal(e.edition, "ultimate"); assert.equal(e.version, "2024.1");
  // names that only look like versions stay: a product's own number, model numbers, a leading number
  assert.equal(key("Windows 10"), "windows_10");
  assert.equal(key("SIMATIC S7-1500 CPU 1518-4 PN/DP MFP", "Siemens"), "simatic_s7_1500_cpu_1518_4_pn_dp_mfp");
  assert.equal(key("Microsoft 365 Apps for Enterprise", "Microsoft"), "365_apps_for_enterprise");
  assert.equal(key("HP-UX"), "hp_ux");
  assert.equal(key("Windows Update"), "windows_update");
  // CPE product strings use '_' for spaces and normalise the same way
  assert.equal(key("enterprise_linux", "redhat"), "enterprise_linux");
  assert.equal(key("windows_10_22h2", "microsoft"), "windows_10");
  assert.equal(W.aliasKey(W.splitName("windows_10_22h2", { vendor: "microsoft" })), "windows_10_22h2");
  assert.equal(W.aliasKey(W.splitName("Windows 10 Version 22H2", { vendor: "Microsoft" })), "windows_10_22h2");
});

test("3.3 step 6 (spec example \"Microsoft Edge\" and rule cases): the vendor repeated at the start of the product is removed", () => {
  assert.equal(key("Microsoft Edge", "Microsoft"), "edge");
  assert.equal(key("Red Hat Enterprise Linux 9", "Red Hat"), "enterprise_linux_9");
  assert.equal(key("Redhat OpenShift", "Red Hat, Inc."), "openshift");
  assert.equal(key("PAN-OS", "Palo Alto Networks"), "pan_os");
  assert.equal(key("Joomla", "Joomla"), "joomla");                 // never down to nothing
  assert.equal(key("Microsoft Edge"), "microsoft_edge");           // no vendor given: nothing to remove
});

test("3.3 step 7 (spec examples + # .net, and rule cases): punctuation to spaces; + as plus, # as sharp, .net as dotnet", () => {
  assert.equal(key("Notepad++"), "notepadplusplus");
  assert.equal(key("notepad\\+\\+"), "notepadplusplus");          // a CPE-escaped product string
  assert.equal(key("C#"), "csharp");
  assert.equal(key("ASP.NET Core"), "aspdotnet_core");
  assert.equal(key(".NET Framework"), "dotnet_framework");
  assert.equal(key("asp.net", "microsoft"), "aspdotnet");
  assert.equal(key("node.js"), "node_js");
  assert.equal(key("  Apache   HTTP   Server  ", "Apache Software Foundation"), "http_server");
});

test("3.3 step 8 (rule cases): the key is the remaining words joined by _; empty input gives an empty key", () => {
  assert.equal(key("OpenSSH"), "openssh");
  assert.equal(key(""), "");
  assert.equal(key(null), "");
  assert.equal(key("n/a"), "n_a");
  assert.equal(typeof W.normName("x".repeat(5000)), "string");
  assert.ok(W.normName("x ".repeat(5000)).length <= 200);
});

test("normalisation is the same code path for build and browser: same input, same key, no state kept", () => {
  const a = key("Red Hat Satellite 6.17 for RHEL 9", "Red Hat"), b = key("Red Hat Satellite 6.17 for RHEL 9", "Red Hat");
  assert.equal(a, b);
  assert.equal(W.normName("OpenSSH"), "openssh");                  // works without a vendor table too
});

test("real names from the fixture documents normalise as the dictionary needs", () => {
  const fx = (p) => JSON.parse(readFileSync(new URL("../fixtures/" + p, import.meta.url), "utf8"));
  const cna = (id) => fx(`products/cvelist/${id}.json`).containers.cna.affected;
  const adp = (id) => fx(`products/cvelist/${id}.json`).containers.adp.flatMap((c) => c.affected || []);
  const pick = (list, product) => { const a = list.find((x) => x.product === product); assert.ok(a, `the fixture names "${product}"`); return a; };
  const sp = (a) => plain(W.splitName(a.product, { vendor: a.vendor, vendors: VENDORS }));
  // Microsoft (CVE-2024-38063)
  let s = sp(pick(cna("CVE-2024-38063"), "Windows 10 Version 22H2"));
  assert.equal(s.key, "windows_10"); assert.equal(s.release, "22h2"); assert.equal(W.aliasKey(s), "windows_10_22h2");
  s = sp(pick(cna("CVE-2024-38063"), "Windows Server 2019 (Server Core installation)"));
  assert.equal(s.key, "windows_server_2019"); assert.equal(s.edition, "server core");
  s = sp(pick(cna("CVE-2024-38063"), "Windows 10 Version 1809"));
  assert.equal(W.aliasKey(s), "windows_10_1809");
  // Microsoft Office (CVE-2024-21413): the vendor is cut from the name, the platforms from the entry are separate
  assert.equal(sp(pick(cna("CVE-2024-21413"), "Microsoft 365 Apps for Enterprise")).key, "365_apps_for_enterprise");
  assert.equal(sp(pick(cna("CVE-2024-21413"), "Microsoft Office 2016")).key, "office_2016");
  // Red Hat (CVE-2024-6387): a dotted release is a version, the product words stay
  s = sp(pick(cna("CVE-2024-6387"), "Red Hat Enterprise Linux 9.2 Extended Update Support"));
  assert.equal(s.key, "enterprise_linux_extended_update_support"); assert.equal(s.version, "9.2");
  assert.equal(sp(pick(cna("CVE-2024-6387"), "Red Hat Enterprise Linux 9")).key, "enterprise_linux_9");
  // Palo Alto Networks (CVE-2024-3400): the assigner's spelling and CISA's CPE-style spelling give the same keys
  const pa = pick(cna("CVE-2024-3400"), "PAN-OS"), pc = pick(adp("CVE-2024-3400"), "pan-os");
  assert.equal(sp(pa).key, sp(pc).key); assert.equal(W.normVendor(pa.vendor, VENDORS), W.normVendor(pc.vendor, VENDORS));
  // Apache (CVE-2021-44228), Cisco (CVE-2023-20198), Siemens (CVE-2023-44487 ADP)
  assert.equal(sp(pick(cna("CVE-2021-44228"), "Apache Log4j2")).key, "log4j2");
  assert.equal(W.normVendor("Apache Software Foundation", VENDORS), "apache");
  assert.equal(sp(pick(cna("CVE-2023-20198"), "Cisco IOS XE Software")).key, "ios_xe_software");
  assert.equal(sp(pick(adp("CVE-2023-44487"), "SIMATIC S7-1500 CPU 1518-4 PN/DP MFP")).key, "simatic_s7_1500_cpu_1518_4_pn_dp_mfp");
  // NVD titles (Products API replies): "Microsoft Windows 10 64-bit", the CPE product "pulse_connect_secure"
  const t = fx("nvd-cpes/windows-10-base.json").products.map((p) => p.cpe.titles.find((x) => x.lang === "en").title).find((x) => /64-bit/.test(x));
  s = plain(W.splitName(t, { vendor: "microsoft", vendors: VENDORS }));
  assert.equal(s.key, "windows_10"); assert.deepEqual(s.platforms, ["x64"]);
  assert.equal(W.normName("pulse_connect_secure", { vendor: "pulsesecure", vendors: VENDORS }), "pulse_connect_secure");
  // Red Hat's CSAF (RHSA-2024:4312): "(v. 9)" is a version
  s = plain(W.splitName("Red Hat Enterprise Linux AppStream (v. 9)", { vendor: "Red Hat", vendors: VENDORS }));
  assert.ok(JSON.stringify(fx("products/csaf/rhsa-2024_4312.json")).includes("Red Hat Enterprise Linux AppStream (v. 9)"));
  assert.equal(s.key, "enterprise_linux_appstream"); assert.equal(s.version, "9");
});
