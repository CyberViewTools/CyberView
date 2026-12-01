// Research by subagents (since 2026-11-28) never wrote last_researcher_at: finish.mjs sets it from the run logs written.
import { test } from "node:test";
import assert from "node:assert/strict";
import { researcherHeartbeat } from "../../scripts/lib/stages.mjs";

const NOW = "2026-12-01T02:10:00Z";
test("a researcher's run log written this run sets the researcher heartbeat", () => {
  assert.equal(researcherHeartbeat({ a: 1 }, ["runs/2026-12-01/0102-sweep-r7.json"], NOW).last_researcher_at, NOW);
  assert.equal(researcherHeartbeat({}, ["?? runs/2026-12-01/0105-backlog-r2.json"], NOW).last_researcher_at, NOW);
});
test("other run logs leave the status unchanged", () => {
  const st = { last_researcher_at: "2026-11-28T21:47:59Z" };
  assert.deepEqual(researcherHeartbeat(st, ["runs/2026-12-01/0106-triage.json", "runs/2026-12-01/0108-review-r1.json"], NOW), st);
});
