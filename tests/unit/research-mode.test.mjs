// Where sweep research runs (scripts/lib/research-mode.mjs): subagent dispatch after a bounded span, the always-on
// runner's restart delay. Owner, 2026-11-28: researchers were cut off by the launcher's 10-minute shell call.
import { test } from "node:test";
import assert from "node:assert/strict";
import { researchBy, subagentPer, agentModel, researchDispatchLines, runnerDelayMs } from "../../scripts/lib/research-mode.mjs";

const MODELS = { roles: { researcher: { model: "sonnet" }, "researcher-deep": { model: "sonnet" }, analysis: { model: "opus" } } };

test("research mode: only an explicit \"subagents\" switches research out of the flow", () => {
  assert.equal(researchBy({}), "workers");
  assert.equal(researchBy({ flow: { research_by: "workers" } }), "workers");
  assert.equal(researchBy({ flow: { research_by: "Subagents" } }), "workers", "exact value only");
  assert.equal(researchBy({ flow: { research_by: "subagents" } }), "subagents");
});

test("subagent batch size: default 5, clamped to 1-12", () => {
  assert.equal(subagentPer({}), 5);
  assert.equal(subagentPer({ sweep: { subagent_stories_per_researcher: 8 } }), 8);
  assert.equal(subagentPer({ sweep: { subagent_stories_per_researcher: 40 } }), 12);
  assert.equal(subagentPer({ sweep: { subagent_stories_per_researcher: -3 } }), 1);
});

test("agent model follows config/models.json, so a deep batch is not sent to Opus by default", () => {
  assert.equal(agentModel("researcher-deep", MODELS), "sonnet");
  assert.equal(agentModel("analysis", MODELS), "opus");
  assert.equal(agentModel("missing-role", MODELS), "sonnet");
});

test("dispatch lines: start with DISPATCH, one template for every batch, check then finish, and short enough for tail -15", () => {
  const plan = { stories: [{ id: "a", batch: 2 }, { id: "b", batch: 1 }, { id: "c", batch: 2 }], deep: [2] };
  const lines = researchDispatchLines({ root: "/r", plan, models: MODELS, flowTail: "x\nCyberView sweep: flow span done", fixer: "FIX" });
  assert.match(lines[0], /^DISPATCH sweep \(research by subagents/);
  assert.match(lines[0], /CyberView sweep: flow span done/);
  assert.match(lines.join("\n"), /one for EACH batch number N in: 1 2$/m);
  assert.match(lines.join("\n"), /--batch N`.*Do not run any git command/);
  assert.ok(!/opus/.test(lines.join("\n")), "deep batches stay on the configured Sonnet");
  const at = (re) => lines.findIndex((l) => re.test(l));
  assert.ok(at(/sweep-plan\.mjs check/) > 0 && at(/finish\.mjs sweep$/) > at(/sweep-plan\.mjs check/));
  assert.ok(lines.some((l) => /BUILD FAILED.*FIX/.test(l)));
  const many = { stories: Array.from({ length: 80 }, (_, i) => ({ id: "s" + i, batch: (i % 16) + 1 })), deep: [1, 3] };
  const big = researchDispatchLines({ root: "/r", plan: many, models: { roles: { "researcher-deep": { model: "opus" } } }, flowTail: "t", fixer: "FIX" });
  assert.ok(big.length <= 12, `the launcher reads the last 15 lines only (got ${big.length})`);
  assert.match(big.join("\n"), /for batches 1 3 use model "opus"/);
});

test("dispatch lines: an empty plan starts nothing and ends with the flow's own line", () => {
  const lines = researchDispatchLines({ root: "/r", plan: { stories: [] }, flowTail: "CyberView sweep: 0 new" });
  assert.match(lines[0], /^DISPATCH sweep/);
  assert.equal(lines.filter((l) => /Agent tool/.test(l)).length, 0);
  assert.match(lines.at(-1), /"CyberView sweep: 0 new"/);
  assert.match(researchDispatchLines({ root: "/r", plan: {}, flowTail: "" }).at(-1), /research queue empty/);
});

test("runner restart delay: a normal run restarts quickly, quick failures back off to at most 10 minutes", () => {
  assert.equal(runnerDelayMs(30 * 6e4, 0, 0), 20000);
  assert.equal(runnerDelayMs(5000, 1, 0), 30000);
  assert.equal(runnerDelayMs(5000, 1, 3), 240000);
  assert.equal(runnerDelayMs(5000, 1, 9), 600000);
});
