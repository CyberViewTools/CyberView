// How much research a span plans. More per span on 2026-12-11 (owner: clear the backlog of about 1,420 stories at
// about 1.5x usage, no stories closed for it); back to 16 researchers of 2 and 12 parallel slots on 2026-12-14 (owner:
// usage near 10% of the plan a day and the backlog clear at 0 waiting). The wakes, span length and publish cadence are
// unchanged by either change; only the batch size moves.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { maxParallel } from "../../scripts/run-job.mjs";
import { route } from "../../scripts/sweep-plan.mjs";
import { checkChange } from "../../scripts/improve.mjs";

const PIPE = JSON.parse(readFileSync(new URL("../../config/pipeline.json", import.meta.url), "utf8"));
const S = (id, o = {}) => ({ id, title: "T " + id, score: 5, open: 1, event: "", claim_only: false, regions: [], langs: [], publishers: 1, urls: ["https://x.example/" + id], ...o });

test("a span plans 32 stories: 16 researchers of 2", () => {
  assert.equal(PIPE.sweep.researchers, 16);
  assert.equal(PIPE.sweep.stories_per_researcher, 2);
  assert.equal(PIPE.sweep.researchers * PIPE.sweep.stories_per_researcher, 32, "was 48 from 2026-12-11 to 2026-12-14");
  const per = PIPE.sweep.stories_per_researcher;
  const stories = Array.from({ length: 32 }, (_, i) => S("s" + i));
  const n = Math.max(1, Math.min(16, Math.ceil(stories.length / per) + 1));   // the plan's batch count (sweep-plan.mjs main)
  const batches = route(stories, n, per);
  assert.ok(batches.length >= 1 && batches.length <= PIPE.sweep.researchers, "never more batches than researchers");
  assert.equal(batches.reduce((t, b) => t + b.stories.length, 0), 32, "every planned story goes to a researcher");
  // split() deals round-robin into at most ceil(stories/3) batches, so a batch holds 3 at this size; the config's
  // stories_per_researcher sets how many stories a run picks at all (sweep-plan.mjs MAX_STORIES), which is what moved.
  assert.ok(batches.every((b) => b.stories.length <= 3), "no researcher is handed more than split() deals");
});

test("max_parallel: 12 slots, and the code still caps anything higher at 18", () => {
  assert.equal(PIPE.max_parallel, 12);
  assert.equal(maxParallel(PIPE), 12);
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

test("a run picks at most 32 stories (researchers x stories_per_researcher)", async () => {
  const { MAX_STORIES, PER, BATCHES } = await import("../../scripts/sweep-plan.mjs");
  assert.equal(PER, 2);
  assert.equal(BATCHES, 16);
  assert.equal(MAX_STORIES, 32, "was 48 from 2026-12-11 to 2026-12-14; the cap binds only on an hour with more than 32 waiting");
});
