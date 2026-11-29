// The name-shape rules of the product dictionary (scripts/lib/name-rules.mjs, match schema 3.4 step 7, docs/schema.md
// "Name-shape rules"). No AI model, no network. Every name below is read from a real CVE List record saved unmodified in
// tests/fixtures/products/name-rules/, and every product they join to is a real record of CyberView's published product
// dictionary saved in tests/fixtures/products/name-rules-dictionary/ (README there says where and when).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import * as P from "../../scripts/lib/products.mjs";
import * as N from "../../scripts/lib/name-rules.mjs";
import { idsForRef, idForRef } from "../../scripts/match-build.mjs";

const FX = new URL("../fixtures/products/", import.meta.url);
const json = (u) => JSON.parse(readFileSync(u, "utf8"));
const RECORDS = readdirSync(new URL("name-rules/", FX)).filter((f) => f.endsWith(".json")).sort().map((f) => json(new URL(`name-rules/${f}`, FX)));
const rec = (id) => RECORDS.find((r) => r.cveMetadata.cveId === id);
const names = (id) => { const c = rec(id).containers; return [c.cna, ...(c.adp || [])].flatMap((x) => (x && x.affected) || []).map((a) => [a.vendor, a.product]); };
const DICT_PRODUCTS = json(new URL("name-rules-dictionary/products.json", FX)).products;
const cfg = (f) => json(new URL(`../../config/match/${f}`, import.meta.url));
const VENDORS = cfg("vendors.json"), NAMES = cfg("names.json"), NR = N.nameRulesConfig(NAMES);
const VK = (v) => P.W.normVendor(v, VENDORS);
const PART = { hardware: "h", firmware: "o", os: "o" };
// the published products stand for NVD's own entries (step 1): vendor:product, part, no title stems
function nvdOf(products) { const s = P.emptyNvdStore(); P.mergeNvd(s, products.map((p) => ({ vp: p.id, part: PART[p.kind] || "a", stem: "", deprecated: false, by: [] }))); return s; }
const inputs = (config = {}) => ({ nvd: nvdOf(DICT_PRODUCTS), entries: RECORDS.flatMap((r) => P.entriesFromRecord(r)), scanner: [], kev: [], csaf: [], osv: [],
  config: { vendors: VENDORS, names: NAMES, ...config } });
const D = P.buildDictionary(inputs());
const joinOf = (d, vendor, product) => d.joins.get(`${VK(vendor)}|${P.W.aliasKey(P.W.splitName(product, { vendor, vendors: VENDORS }))}`);
const isUnresolved = (d, product) => d.unresolved.some((u) => u.product === product);

test("readings: an order number in brackets is the model, the name before it the product (vendor table only)", () => {
  const [v, p] = names("CVE-2023-52927").find(([, p]) => /\(6ES7518-4AX00-1AB0\)$/.test(p));
  assert.deepEqual(N.nameReadings(p, VK(v), NR)[0], { rule: "order-number", names: ["SIMATIC S7-1500 CPU 1518-4 PN/DP MFP"], model: "6ES7518-4AX00-1AB0" });
  // a vendor the table does not describe: no order-number reading, whatever the bracket holds
  assert.equal(N.nameReadings(p, "microsoft", NR).filter((r) => r.rule === "order-number").length, 0);
  assert.equal(N.nameReadings(p, VK(v), N.nameRulesConfig({})).filter((r) => r.rule === "order-number").length, 0);
});

test("readings: restated acronym, running on Windows, tagline after an en dash, slash and 'and' lists", () => {
  const wlc = names("CVE-2019-15276")[0][1];
  assert.equal(N.withoutRestated(wlc), "Cisco Wireless LAN Controller");
  const ie = names("CVE-2019-1367").find(([, p]) => p === "Internet Explorer 11 on Windows Server 2012")[1];
  assert.deepEqual(N.nameReadings(ie, "microsoft", NR).find((r) => r.rule === "running-on"), { rule: "running-on", names: ["Internet Explorer 11"], platform: "Windows Server 2012" });
  assert.equal(N.nameReadings(ie, "adobe", NR).filter((r) => r.rule === "running-on").length, 0);   // only the table's vendors
  const lp = names("CVE-2024-8522").find(([, p]) => /–/.test(p))[1];
  assert.deepEqual(N.nameReadings(lp, "thimpress", NR).find((r) => r.rule === "tagline").names, ["LearnPress"]);
  const [uv, up] = names("CVE-2022-47454")[0];
  assert.deepEqual(N.listParts(up), ["SC9863A", "SC9832E", "SC7731E", "T610", "T310", "T606", "T760", "T618", "T612", "T616", "T770", "T820", "S8000"]);
  assert.deepEqual(N.listParts(names("CVE-2019-7068")[0][1]), ["Adobe Acrobat", "Reader"]);
  // a hyphen is not a tagline, and a slash inside a phrase is not a list
  const sub = names("CVE-2023-52927").find(([, p]) => /GNU\/Linux/.test(p))[1];
  assert.deepEqual(N.nameReadings(sub, "siemens", NR), []);
  assert.equal(N.listParts("Linux"), null);
  assert.ok(uv);
});

test("build: Siemens order-number variants join the product NVD knows, the order number kept as the model", () => {
  for (const [v, p] of names("CVE-2023-52927").filter(([, p]) => /\(6[A-Z]{2}\d/.test(p))) {
    const base = p.replace(/\s*\([^()]*\)$/, ""), want = DICT_PRODUCTS.find((x) => P.W.normName(x.id.split(":")[1], { vendor: "siemens" }) === P.W.normName(base, { vendor: v, vendors: VENDORS })).id;
    const j = joinOf(D, v, p);
    assert.deepEqual([j.id, j.strength, j.via], [want, "B", "order-number"], p);
    const key = P.W.aliasKey(P.W.splitName(p, { vendor: v, vendors: VENDORS })), a = D.aliases.get(key).find((t) => t.id === want);
    assert.equal(a.rule, "order-number"); assert.match(a.model, /^6[A-Z]{2}\d/); assert.equal(a.basis, "rule");
    assert.equal(isUnresolved(D, p), false, p);
    assert.equal(P.resolveName(D, v, p).id, want);
  }
  // "SIMATIC S7-1500 TM MFP - GNU/Linux subsystem": the product exists, but no rule reads a hyphen: stays for the desk
  assert.equal(isUnresolved(D, "SIMATIC S7-1500 TM MFP - GNU/Linux subsystem"), true);
  // without the vendor table the same names are not joined
  const bare = P.buildDictionary(inputs({ names: null }));
  assert.equal(isUnresolved(bare, "SIMATIC S7-1500 CPU 1518-4 PN/DP MFP (6ES7518-4AX00-1AB0)"), true);
});

test("build: a list joins every product it names (vendor alias Unisoc), and resolves as a list, never as one product", () => {
  const [v, p] = names("CVE-2022-47454")[0];
  assert.equal(VK(v), "unisoc");   // config/match/vendors.json: "unisoc shanghai technologies"
  const j = joinOf(D, v, p);
  assert.equal(j.via, "list"); assert.equal(j.id, null);
  assert.deepEqual(j.ids, DICT_PRODUCTS.filter((x) => x.id.startsWith("unisoc:")).map((x) => x.id).sort());
  const r = P.resolveName(D, v, p);
  assert.equal(r.id, undefined); assert.equal(r.list, true); assert.equal(r.ambiguous.length, 13);
  assert.equal(isUnresolved(D, p), false);
  const [av, ap] = names("CVE-2019-7068")[0];
  assert.deepEqual(joinOf(D, av, ap).ids, ["adobe:acrobat", "adobe:reader"]);
  // the published lookup (scripts/match-build.mjs) gives a range of a list name to each product; one id stays one id
  const lookup = { products: D.products, cpe: D.cpe, purl: D.purl, aliases: D.aliases, vendors: D.vendors, config: D.config };
  assert.equal(idForRef(lookup, { vendor: av, product: ap }), null);
  assert.deepEqual(idsForRef(lookup, { vendor: av, product: ap }), ["adobe:acrobat", "adobe:reader"]);
  assert.deepEqual(idsForRef(lookup, { vendor: "Cisco", product: "Cisco Wireless LAN Controller (WLC)" }), ["cisco:wireless_lan_controller"]);
});

test("build: restated, running-on and tagline names join; a name without a vendor is never joined by its shape", () => {
  assert.deepEqual(Object.values(joinOf(D, "Cisco", "Cisco Wireless LAN Controller (WLC)")), ["cisco:wireless_lan_controller", "B", "restated"]);
  for (const [v, p] of names("CVE-2019-1367").filter(([, p]) => / on Windows/.test(p))) {
    const j = joinOf(D, v, p); assert.deepEqual([j.id, j.via], ["microsoft:internet_explorer", "running-on"], p);
  }
  const lp = names("CVE-2024-8522").find(([, p]) => /–/.test(p));
  assert.deepEqual([joinOf(D, ...lp).id, joinOf(D, ...lp).via], ["thimpress:learnpress", "tagline"]);
  assert.equal(N.ruleJoin("Cisco Wireless LAN Controller (WLC)", "", () => "cisco:wireless_lan_controller", NR), null);
  assert.ok(D.stats.joined_shape["order-number"] >= 5 && D.stats.joined_shape.list >= 2);
});

test("identity test (12.3a): the rules never lower precision at any strength on the real records", () => {
  const base = { nvd: nvdOf(DICT_PRODUCTS), scanner: [], kev: [], csaf: [], osv: [] };
  // every saved CVE List record of the product fixtures, with and without the rules' tables
  const all = ["cvelist", "cvelist-packages", "name-rules"].flatMap((d) => readdirSync(new URL(`${d}/`, FX)).filter((f) => f.endsWith(".json")).map((f) => json(new URL(`${d}/${f}`, FX))));
  const entries = all.flatMap((r) => P.entriesFromRecord(r));
  const before = P.identityTest({ ...base, entries, config: { vendors: VENDORS } }, { minPairs: 1 });
  const after = P.identityTest({ ...base, entries, config: { vendors: VENDORS, names: NAMES } }, { minPairs: 1 });
  for (const s of ["A", "B", "C"]) if (after.by_strength[s].n) assert.ok(after.by_strength[s].precision >= (before.by_strength[s].precision ?? 0), s);
  assert.ok(after.pairs > 0);
});
