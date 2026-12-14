// The sorting desk rides the research span on the subscription (owner, 2026-12-08), unless switched off.
import test from "node:test";
import assert from "node:assert/strict";
import { sortInSpan, sortTriagers } from "../../scripts/run-job.mjs";

test("the sorting desk runs in the span by default", () => {
  assert.equal(sortInSpan({}), true);
  assert.equal(sortInSpan({ flow: {} }), true);
  assert.equal(sortInSpan(undefined), true);
});
test("flow.sort_in_span false turns it off", () => {
  assert.equal(sortInSpan({ flow: { sort_in_span: false } }), false);
});
test("triagers take at most half the parallel slots", () => {
  assert.equal(sortTriagers({ catch_up: { backlog_triagers: 8 } }, 8), 4);
  assert.equal(sortTriagers({ catch_up: { backlog_triagers: 2 } }, 8), 2);
  assert.equal(sortTriagers({}, 8), 4);
  assert.equal(sortTriagers({}, 1), 1);
});
