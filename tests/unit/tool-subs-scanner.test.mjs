import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, cpSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import vm from "node:vm";
import { check } from "../../scripts/extension.mjs";

const ROOT = join(import.meta.dirname, "..", "..");
const ctx = { module: { exports: {} }, Buffer, atob };
vm.runInNewContext(readFileSync(join(ROOT, "site", "tool-subs-lib.js"), "utf8"), ctx);
const L = ctx.module.exports;
const NOW = Date.parse("2026-12-16T12:00:00");
const PAGE = `Purchase History
Dec 3, 2026
Order ID: MQ1X2Y3Z
iCloud+
iCloud+ with 200 GB of storage
$3.99
Candy Crush Saga
Gold Bar Pack
$0.52
Total $4.51
Visa •••• 4242
Nov 3, 2026
iCloud+
iCloud+ with 200 GB of storage
$3.99
Oct 3, 2026
iCloud+
iCloud+ with 200 GB of storage
$3.99
Card 4111 1111 1111 1111
Load More`;

test("parseApplePurchases: one receipt per date, its lines and the total on the card", () => {
  const inv = L.parseApplePurchases(PAGE, NOW);
  assert.equal(inv.length, 3);
  assert.equal(inv[0].total, 4.51);
  assert.deepEqual([...inv[0].items.map((x) => x.amount)], [3.99, 0.52]);
  assert.match(inv[0].items[1].name, /Candy Crush Saga/);
  assert.equal(inv[1].total, 3.99, "a receipt with no Total line totals its items");
  assert.ok(inv[0].t > inv[1].t, "newest first");
});
test("parseApplePurchases: payment-card lines and card numbers never become items", () => {
  const names = L.parseApplePurchases(PAGE, NOW).flatMap((v) => v.items.map((x) => x.name)).join(" ");
  assert.doesNotMatch(names, /visa|4111|4242/i);
});
test("appleRenewals: an item billed a month apart is a subscription", () => {
  const r = L.appleRenewals(L.parseApplePurchases(PAGE, NOW));
  assert.equal(r.length, 1); assert.equal(r[0].name, "iCloud+ with 200 GB of storage"); assert.equal(r[0].cycle, "month"); assert.equal(r[0].amount, 3.99);
});
test("decodeCharges: an APPLE.COM/BILL amount is named from the receipt with that total", () => {
  const [d] = L.decodeCharges("APPLE.COM/BILL 4.51", [], L.parseApplePurchases(PAGE, NOW));
  assert.equal(d.kind, "exact"); assert.match(d.note, /Candy Crush Saga/);
  const [none] = L.decodeCharges("APPLE.COM/BILL 7.77", [], L.parseApplePurchases(PAGE, NOW));
  assert.notEqual(none.kind, "exact");
});
test("extension check: passes as shipped, and refuses wider permissions or a network call", () => {
  assert.deepEqual(check(ROOT), []);
  const dir = mkdtempSync(join(tmpdir(), "cvext-"));
  cpSync(join(ROOT, "extension"), join(dir, "extension"), { recursive: true }); mkdirSync(join(dir, "site"));
  cpSync(join(ROOT, "site", "tool-subs-lib.js"), join(dir, "site", "tool-subs-lib.js"));
  const m = JSON.parse(readFileSync(join(dir, "extension", "manifest.json"), "utf8"));
  m.host_permissions = ["<all_urls>"]; m.permissions.push("tabs");
  writeFileSync(join(dir, "extension", "manifest.json"), JSON.stringify(m));
  writeFileSync(join(dir, "extension", "evil.js"), 'fetch("https://example.com/x", { method: "POST" });');
  const f = check(dir).join("\n");
  assert.match(f, /permissions must be exactly/); assert.match(f, /no host_permissions/); assert.match(f, /evil\.js: uses/); assert.match(f, /evil\.js: URL not allowed/);
});
