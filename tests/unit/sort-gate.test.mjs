// Sort first (2026-12-05): the research plan takes stories the sorter kept and those that must be read now; the rest wait for
// the next sort, but only while the sorter is running (scripts/sweep-plan.mjs sortGate).
import test from "node:test";
import assert from "node:assert/strict";
import { sortGate, readNow, waitsForSort } from "../../scripts/sweep-plan.mjs";
import { onFileList } from "../../scripts/lib/research-mode.mjs";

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

test("a story told only in another language waits for the sorter, even when it reads like an incident", () => {
  const q = [s("ja-inc", { incident: true, langs: ["ja"] }), s("mixed", { incident: true, langs: ["en", "ko"] }), s("en-inc", { incident: true, langs: ["en"] }), s("nolang", { incident: true, langs: [] }),
    s("ar-kev", { kinds: ["exploited"], langs: ["ar"] }), s("ru-wide", { publishers: 3, incident: true, langs: ["ru"] }), s("es-kept", { incident: true, langs: ["es"] })];
  assert.deepEqual(q.filter(waitsForSort).map((x) => x.id), ["ja-inc", "es-kept"]);
  const g = sortGate(q, { "es-kept": "2026-12-05T19:40:00Z" }, "2026-12-05T19:40:00Z", NOW);
  // a triager may not close an exploited or widely reported story, so those are read at once; a kept story is read
  assert.deepEqual(g.queue.map((x) => x.id), ["mixed", "en-inc", "nolang", "ar-kev", "ru-wide", "es-kept"]);
  assert.equal(g.held, 1);
  // a late sorter holds nothing back, in any language
  assert.equal(sortGate(q, {}, "2026-12-05T17:00:00Z", NOW).queue.length, q.length);
});
test("the triagers' on-file list: every event of the window, newest first, no duplicates, capped", () => {
  const ev = (id, first_seen, o = {}) => ({ id, first_seen, ...o });
  const evs = [ev("old", "2026-11-20T00:00:00Z"), ev("a", "2026-12-01T00:00:00Z"), ev("b", "2026-12-05T10:00:00Z"), ev("dup", "2026-12-05T11:00:00Z", { duplicate_of: "b" }), null, { first_seen: "2026-12-05T12:00:00Z" }];
  assert.deepEqual(onFileList(evs, NOW), ["b", "a"]);
  assert.deepEqual(onFileList(evs, NOW, 10, 1), ["b"]);
  const many = Array.from({ length: 1400 }, (_, i) => ev("e" + i, new Date(NOW - i * 6e5).toISOString()));
  assert.equal(onFileList(many, NOW).length, 1400);   // 400 hid the event a triager needed on a busy day
});
