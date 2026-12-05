// Where sweep research runs (scripts/lib/research-mode.mjs): subagent dispatch after a bounded span, the always-on
// runner's restart delay. Owner, 2026-11-28: researchers were cut off by the launcher's 10-minute shell call.
import { test } from "node:test";
import assert from "node:assert/strict";
import { researchBy, subagentPer, agentModel, researchDispatchLines, runnerDelayMs, catchUp } from "../../scripts/lib/research-mode.mjs";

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
  assert.match(lines.join("\n"), /one for EACH batch number N in: 1 2;/m);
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

test("catch-up: wider research only while the backlog is over the threshold, then back to normal by itself", () => {
  const pipe = { catch_up: { above: 200, researchers: 16, subagent_stories_per_researcher: 6, backlog_triagers: 8, backlog_researchers: 8 },
    sweep: { researchers: 8, subagent_stories_per_researcher: 5 }, backlog: { triagers: 3, researchers: 4 } };
  const big = catchUp(pipe, 1890);
  assert.deepEqual([big.on, big.researchers, big.per, big.triagers, big.backlog_researchers], [true, 16, 6, 8, 8]);
  const normal = catchUp(pipe, 200);
  assert.deepEqual([normal.on, normal.researchers, normal.per, normal.triagers, normal.backlog_researchers], [false, 8, 5, 3, 4], "at the threshold it is off");
  assert.equal(catchUp({ ...pipe, catch_up: { ...pipe.catch_up, enabled: false } }, 5000).on, false, "the switch turns it off");
  assert.equal(catchUp({ catch_up: { researchers: 99 } }, 5000).researchers, 16, "code cap of 16");
  assert.equal(catchUp({}, 1).on, true, "no backlog (owner, 2026-11-29): with no threshold set, one waiting story turns it on");
  assert.equal(catchUp({}, 0).on, false, "nothing waiting: off");
});

test("dispatch lines: the commit step says to run it always", () => {
  const lines = researchDispatchLines({ root: "/r", plan: { stories: [{ id: "a", batch: 1 }] }, flowTail: "t" });
  assert.match(lines.find((l) => /finish\.mjs sweep/.test(l)), /ALWAYS run this/);
});

test("backlogPer: headless backlog researchers get a batch that fits the run's ~6.5 minute window (default 2)", async () => {
  const { backlogPer } = await import("../../scripts/lib/research-mode.mjs");
  assert.equal(backlogPer({}), 2);
  assert.equal(backlogPer({ backlog: { stories_per_researcher: 3 } }), 3);
  assert.equal(backlogPer({ backlog: { stories_per_researcher: 0 } }), 2);
  assert.equal(backlogPer({ backlog: { stories_per_researcher: 99 } }), 12);
  assert.equal(backlogPer({ backlog: { stories_per_researcher: 1 } }), 1);
});

test("researchDispatchLines: the backlog job gets its own name and finish step", () => {
  const plan = { stories: [{ id: "a", batch: 1 }, { id: "b", batch: 2 }] };
  const l = researchDispatchLines({ root: "/r", plan, models: {}, flowTail: "CyberView backlog: 2 planned", job: "backlog" }).join("\n");
  assert.match(l, /^DISPATCH backlog \(research by subagents/);
  assert.match(l, /node scripts\/finish\.mjs backlog/);
  assert.match(l, /"CyberView backlog: "/);
  assert.doesNotMatch(l, /finish\.mjs sweep/);
  const empty = researchDispatchLines({ root: "/r", plan: {}, flowTail: "CyberView backlog: nothing", job: "backlog" });
  assert.match(empty.at(-1), /CyberView backlog: nothing/);
  const sw = researchDispatchLines({ root: "/r", plan, models: {}, flowTail: "x" }).join("\n");
  assert.match(sw, /finish\.mjs sweep/);
});

test("reviewers and updaters go out as subagents in the same message, with the deep updater batches on their model (2026-12-05)", () => {
  const M = { roles: { researcher: { model: "sonnet" }, reviewer: { model: "sonnet" }, updater: { model: "sonnet" }, "updater-deep": { model: "opus" } } };
  const L = researchDispatchLines({ root: "/r", plan: { stories: [] }, models: M, flowTail: "CyberView sweep: span", fixer: "FIX", extra: [{ role: "reviewer", n: 2 }, { role: "updater", n: 2, deep: [2], deepRole: "updater-deep" }] });
  assert.match(L[0], /^DISPATCH sweep/);
  assert.ok(L.some((l) => /reviewers .* 1 2; .*job-prompt\.mjs reviewer --batch N/.test(l)));
  assert.ok(L.some((l) => /updaters .*for batches 2 use model "opus".*job-prompt\.mjs updater --batch N/.test(l)));
  assert.ok(L.some((l) => /finish\.mjs sweep/.test(l)));
  assert.ok(L.length <= 12, "fits the launcher's tail -15");
  // nothing to do at all: the empty line, as before
  assert.match(researchDispatchLines({ root: "/r", plan: { stories: [] }, models: M, flowTail: "CyberView sweep: span", extra: [{ role: "reviewer", n: 0 }] })[1], /End with exactly/);
});

test("the exploit analyst rides the research wake: started on its own model, only when a flaw waits (2026-12-05)", () => {
  const M = { roles: { researcher: { model: "sonnet" }, "exploit-analyst": { model: "opus" } } };
  const L = researchDispatchLines({ root: "/r", plan: { stories: [{ id: "a", batch: 1 }] }, models: M, flowTail: "CyberView sweep: span", fixer: "FIX", extra: [{ role: "exploit-analyst", n: 2 }] });
  assert.ok(L.some((l) => /exploit-analysts \(Agent tool, subagent_type "cv-worker", model "opus".*1 2; .*job-prompt\.mjs exploit-analyst --batch N/.test(l)));
  const none = researchDispatchLines({ root: "/r", plan: { stories: [] }, models: M, flowTail: "CyberView sweep: span", extra: [{ role: "exploit-analyst", n: 0 }] });
  assert.ok(!none.some((l) => /exploit-analyst/.test(l)), "no flaw waiting, no analyst");
});
