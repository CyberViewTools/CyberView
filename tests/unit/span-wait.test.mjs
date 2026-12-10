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
test("shouldChain: only when switched on, the next wake is far enough away, and the span was not itself chained", () => {
  const flow = { chain_spans: true, launcher_wakes: [5, 50], chain_min_gap_minutes: 10 }, span = { pid: 1 };
  assert.equal(shouldChain(span, Date.parse("2026-12-10T21:35:00Z"), flow), true);
  assert.equal(shouldChain(span, Date.parse("2026-12-10T21:45:00Z"), flow), false, "the wake is 5 minutes away: it starts the next span");
  assert.equal(shouldChain({ pid: 1, chained: true }, Date.parse("2026-12-10T21:35:00Z"), flow), false);
  assert.equal(shouldChain(span, Date.parse("2026-12-10T21:35:00Z"), { ...flow, chain_spans: false }), false);
});
