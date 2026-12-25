// Unit tests for scripts/grid-sources/apac-2.mjs (node --test). The fixture is Taipower's real reply saved on 2026-12-25;
// it still holds the rows of the last disaster (updated 2023-07-29). Variants built inside the tests say so.
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { SOURCES as ALL, ADAPTERS, PLUGIN_ERRORS, checkItem, zonedToIso, contextItems, DEFAULT_CFG } from "../../scripts/grid.mjs";
import { SOURCES, parseTaipowerOutages, taipowerTime } from "../../scripts/grid-sources/apac-2.mjs";

const XML = readFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "fixtures", "grid", "apac-2", "taipower-disaster-outages.xml"), "utf8");
const NOW = Date.parse("2023-07-29T13:00:00Z");   // one hour after the rows' update time (20:00 Taiwan time)
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

test("apac-2 loads", () => {
  assert.deepEqual(PLUGIN_ERRORS, []);
  assert.equal(ALL["taipower-outages"].file, "apac-2.mjs");
});

test("Taiwan times, 24-hour and 上午/下午", () => {
  assert.equal(taipowerTime("2023/07/29 20:00:00", zonedToIso), "2023-07-29T12:00:00Z");
  assert.equal(taipowerTime("2023/7/29 下午 11:00:00", zonedToIso), "2023-07-29T15:00:00Z");
  assert.equal(taipowerTime("2023/7/29 上午 12:30:00", zonedToIso), "2023-07-28T16:30:00Z");
  assert.equal(taipowerTime("", zonedToIso), "");
});

test("reads the saved reply while it is current", () => {
  const items = parseTaipowerOutages(XML, zonedToIso, NOW);
  assert.equal(items.length, 1);
  const x = items[0];
  assert.deepEqual(checkItem(x), []);
  assert.equal(x.customers, 280);
  assert.equal(x.region, "Hualien County");
  assert.equal(x.area, "Hualien County: 花蓮縣秀林鄉 富世村");
  assert.equal(x.restore_est, "2023-07-29T15:00:00Z");
  assert.ok(x.lat > 23 && x.lat < 25 && x.lng > 121 && x.lng < 122);
  assert.equal(items.data_at, "2023-07-29T12:00:00Z");
  assert.match(x.id, /^taipower-outages:[0-9a-f]{16}$/);
  const drawn = contextItems([], {}, items, DEFAULT_CFG);
  assert.equal(drawn.length, 1);
  assert.equal(drawn[0].name, `${SOURCES["taipower-outages"].name}: 280 customers without power`);
});

test("the last disaster's rows are not shown as current outages", async () => {
  globalThis.fetch = async () => new Response(XML, { status: 200 });
  const items = await ADAPTERS["taipower-outages"]();
  assert.deepEqual([...items], []);
  assert.equal(items.data_at, "");
});

test("a changed reply is a bad shape, an empty one is quiet", () => {   // variants of the real reply
  assert.throws(() => parseTaipowerOutages("<html></html>", zonedToIso, NOW), { code: "bad_shape" });
  assert.throws(() => parseTaipowerOutages(XML.replaceAll('name="影響戶數"', 'name="x"'), zonedToIso, NOW), { code: "bad_shape" });
  assert.throws(() => parseTaipowerOutages(XML.slice(0, 2000), zonedToIso, NOW), { code: "bad_shape" });
  assert.equal(parseTaipowerOutages(XML.replace(/<Placemark[\s\S]*<\/Placemark>/, ""), zonedToIso, NOW).length, 0);
});
