// More research per span (owner, 2026-12-11: clear the backlog at about 1.5x usage, no stories closed for it).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { maxParallel } from "../../scripts/run-job.mjs";
import { route } from "../../scripts/sweep-plan.mjs";
import { checkChange } from "../../scripts/improve.mjs";

const PIPE = JSON.parse(readFileSync(new URL("../../config/pipeline.json", import.meta.url), "utf8"));
const S = (id, o = {}) => ({ id, title: "T " + id, score: 5, open: 1, event: "", claim_only: false, regions: [], langs: [], publishers: 1, urls: ["https://x.example/" + id], ...o });

test("a span plans 48 stories: 16 researchers of 3", () => {
  assert.equal(PIPE.sweep.researchers, 16);
  assert.equal(PIPE.sweep.stories_per_researcher, 3);
  assert.equal(PIPE.sweep.researchers * PIPE.sweep.stories_per_researcher, 48, "was 32 before 2026-12-11");
  const stories = Array.from({ length: 48 }, (_, i) => S("s" + i));
  const n = Math.max(1, Math.min(16, Math.ceil(stories.length / 3) + 1));   // the plan's batch count (sweep-plan.mjs main)
  const batches = route(stories, n, 3);
  assert.equal(batches.length, 16);
  assert.equal(batches.reduce((t, b) => t + b.stories.length, 0), 48, "every planned story goes to a researcher");
  assert.ok(batches.every((b) => b.stories.length === 3), "each researcher keeps the same load as before (3 stories)");
});

test("max_parallel: 18 workers at once, so the 16 researchers do not wait behind 12 slots", () => {
  assert.equal(PIPE.max_parallel, 18);
  assert.equal(maxParallel(PIPE), 18);
  assert.equal(maxParallel({ max_parallel: 40 }), 18, "the code cap is 18");
  assert.equal(maxParallel({ max_parallel: 12 }), 12);
  assert.equal(maxParallel({}), 6, "default");
  assert.equal(maxParallel({ max_parallel: 0 }), 6);
  assert.equal(maxParallel(undefined), 6);
});

test("the improver's bounds allow the owner's 18 and nothing past it", () => {
  const cfg = { max_parallel: 18 }, guard = { blocked: false };
  assert.equal(checkChange({ key: "pipeline.max_parallel", to: 17, reason: "one slot fewer for a test of the bound" }, cfg, { roles: {} }, guard), "");
  assert.match(checkChange({ key: "pipeline.max_parallel", to: 19, reason: "one slot more for a test of the bound" }, cfg, { roles: {} }, guard), /between 2 and 18/);
});
