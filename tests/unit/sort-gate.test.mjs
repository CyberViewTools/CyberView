// Sort first (2026-12-05): the research plan takes stories the sorter kept and those that must be read now; the rest wait for
// the next sort, but only while the sorter is running (scripts/sweep-plan.mjs sortGate).
import test from "node:test";
import assert from "node:assert/strict";
import { sortGate, readNow } from "../../scripts/sweep-plan.mjs";

const NOW = Date.parse("2026-12-05T20:00:00Z");
const s = (id, o = {}) => ({ id, score: 5, publishers: 1, kinds: [], tiers: ["news"], incident: false, ...o });
const Q = [s("kept"), s("weak"), s("inc", { incident: true }), s("kev", { kinds: ["exploited"] }), s("gov", { tiers: ["gov"] }), s("wide", { publishers: 3 }), s("strong", { score: 12 })];

test("a fresh sort holds back only unsorted weak stories", () => {
  const g = sortGate(Q, { kept: "2026-12-05T19:40:00Z" }, "2026-12-05T19:40:00Z", NOW);
  assert.equal(g.gated, true); assert.equal(g.held, 1);
  assert.deepEqual(g.queue.map((x) => x.id), ["kept", "inc", "kev", "gov", "wide", "strong"]);
});
test("a late or missing sorter holds nothing back", () => {
  assert.equal(sortGate(Q, {}, "2026-12-05T17:00:00Z", NOW).queue.length, Q.length);
  assert.equal(sortGate(Q, {}, "", NOW).gated, false);
});
test("readNow: incidents, exploited flaws, strong, official and widely reported stories", () => {
  assert.deepEqual(Q.filter(readNow).map((x) => x.id), ["inc", "kev", "gov", "wide", "strong"]);
});

test("a sorter that runs but keeps nothing holds nothing back", () => {
  // last_sort_at is fresh, but the newest kept story is a day and a half old: the triagers are failing
  const g = sortGate(Q, { kept: "2026-12-04T07:00:00Z" }, "2026-12-05T19:40:00Z", NOW);
  assert.equal(g.gated, false);
  assert.equal(g.queue.length, Q.length);
});
