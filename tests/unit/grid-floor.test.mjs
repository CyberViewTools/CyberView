import test from "node:test";
import assert from "node:assert/strict";
import { globeFloor, floorOf, isUnusual, FLOOR_DEFAULTS } from "../../scripts/lib/grid-floor.mjs";
import { loadConfig, SOURCES, checkConfig } from "../../scripts/grid.mjs";

const out = (source, customers, more = {}) => ({ id: `grid-o-${source}-${customers}`, scope: "outage", source, region: "Somewhere", customers, ...more });
const cfg = { globe_min_customers: 1000, globe_min_share: 0.01 };
const quiet = (items, opts = {}) => globeFloor(items, { cfg, ...opts }).items.map((x) => !!x.quiet);

test("globe floor: single outages under the absolute size are not drawn, the rest are", () => {
  const r = globeFloor([out("hydroquebec", 101), out("hydroquebec", 999), out("hydroquebec", 1000), out("eversource", 22995)], { cfg });
  assert.deepEqual(r.items.map((x) => !!x.quiet), [true, true, false, false]);
  assert.equal(r.quiet, 2);
  assert.equal(r.items.length, 4);                      // nothing is removed
});

test("globe floor: where the operator's customers are known, a share of them is enough", () => {
  const served = (k) => ({ small: 18000, large: 5000000 })[k];
  assert.deepEqual(quiet([out("small", 180), out("small", 179), out("large", 999), out("unknown", 999)], { served }), [false, true, true, true]);
});

test("globe floor: incidents and grid signals are always drawn", () => {
  const items = [{ id: "grid-a", scope: "incident", source: "eskom", customers: null }, { id: "grid-b", source: "pema-pa", customers: 40 }];
  assert.deepEqual(quiet(items), [false, false]);
});

test("globe floor: what grid-analysis flags as unusual is drawn whatever its size", () => {
  const items = [out("bchydro", 120), out("hydroquebec", 130, { region: "Quebec" }), out("hydroquebec", 140, { region: "Laval" })];
  const anomalies = [{ id: items[0].id }, { id: "", source: "hydroquebec", region: "Quebec" }];
  assert.deepEqual(quiet(items, { anomalies }), [false, false, true]);
  // an anomaly that names an incident marks that incident only, not every outage of its region
  assert.equal(isUnusual(items[1], [{ id: "grid-hydroquebec-quebec-1", source: "hydroquebec", region: "Quebec" }]), false);
});

test("globe floor: a stale mark is recomputed, and a floor of 0 turns it off", () => {
  assert.equal("quiet" in globeFloor([out("a", 5000, { quiet: true })], { cfg }).items[0], false);
  assert.equal(globeFloor([out("a", 1)], { cfg: { globe_min_customers: 0 } }).quiet, 0);
});

test("globe floor: dials come from config/grid.json, with defaults for a missing or bad value", () => {
  assert.deepEqual(floorOf({}), FLOOR_DEFAULTS);
  assert.deepEqual(floorOf({ globe_min_customers: "many", globe_min_share: -1 }), FLOOR_DEFAULTS);
  const c = loadConfig();
  assert.equal(c.globe_min_customers, 1000);
  assert.equal(c.globe_min_share, 0.01);
  assert.deepEqual(checkConfig(c), []);
  assert.match(checkConfig({ ...c, globe_min_share: 2 }).join(), /globe_min_share/);
  assert.ok(SOURCES.hydroquebec);
});
