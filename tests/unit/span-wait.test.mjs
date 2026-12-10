import { test } from "node:test";
import assert from "node:assert/strict";
import { spanTail } from "../../scripts/span-wait.mjs";

test("spanTail: ends with the span's own CyberView sweep line, or says the span ended", () => {
  assert.deepEqual(spanTail("a\nCyberView sweep: 3 cycles, 4 new\nlater\n"), ["CyberView sweep: 3 cycles, 4 new"]);
  assert.deepEqual(spanTail(""), ["CyberView sweep: research span ended"]);
  assert.deepEqual(spanTail("HEADLESS UNAVAILABLE: x\n"), ["HEADLESS UNAVAILABLE: x", "CyberView sweep: research span ended"]);
});

// chaining (10 Dec 2026): research sat idle 15 to 31 minutes between spans; a span that ends with the next wake more
// than chain_min_gap_minutes away chains one more, once per wake
import { minutesToNextWake, shouldChain } from "../../scripts/span-wait.mjs";
test("minutesToNextWake: minutes to the next of the wake minutes, across the hour", () => {
  assert.equal(minutesToNextWake(Date.parse("2026-12-10T21:35:00Z"), [5, 50]), 15);
  assert.equal(minutesToNextWake(Date.parse("2026-12-10T21:55:00Z"), [5, 50]), 10);
  assert.equal(minutesToNextWake(Date.parse("2026-12-10T21:05:00Z"), [5, 50]), 0);
  assert.equal(minutesToNextWake(Date.parse("2026-12-10T21:05:00Z"), []), Infinity);
});
test("shouldChain: chains unless a wake is about to start the next span, and chained spans chain again within the cap", () => {
  const flow = { chain_spans: true, launcher_wakes: [5, 35, 50], chain_min_gap_minutes: 3, chain_max_minutes: 120 };
  const span = { pid: 1, started: "2026-12-10T21:50:00Z" };
  assert.equal(shouldChain(span, Date.parse("2026-12-10T22:24:00Z"), flow), true, "the 22:05 wake was spent during the span: chain");
  assert.equal(shouldChain(span, Date.parse("2026-12-10T22:33:00Z"), flow), false, "the 22:35 wake starts the next span");
  assert.equal(shouldChain({ pid: 2, chained: true, started: "2026-12-10T22:24:00Z", chain_from: "2026-12-10T21:50:00Z" }, Date.parse("2026-12-10T22:55:00Z"), flow), true);
  assert.equal(shouldChain({ pid: 3, chained: true, started: "2026-12-10T23:30:00Z", chain_from: "2026-12-10T21:50:00Z" }, Date.parse("2026-12-11T00:00:00Z"), flow), false, "past the 120-minute cap the turn ends");
  assert.equal(shouldChain(span, Date.parse("2026-12-10T22:24:00Z"), { ...flow, chain_spans: false }), false);
});
