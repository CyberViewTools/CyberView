// The sorting desk rides the research span on the subscription (owner, 2026-12-08), unless switched off.
import test from "node:test";
import assert from "node:assert/strict";
import { sortInSpan } from "../../scripts/run-job.mjs";

test("the sorting desk runs in the span by default", () => {
  assert.equal(sortInSpan({}), true);
  assert.equal(sortInSpan({ flow: {} }), true);
  assert.equal(sortInSpan(undefined), true);
});
test("flow.sort_in_span false turns it off", () => {
  assert.equal(sortInSpan({ flow: { sort_in_span: false } }), false);
});
