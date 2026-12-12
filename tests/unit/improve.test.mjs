// scripts/improve.mjs: the improver can only make small, bounded, explained changes. Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { checkChange } from "../../scripts/improve.mjs";

const cfg = { sweep: { researchers: 6, stories_per_researcher: 8, gap_workers: 2 }, max_parallel: 6 };
const models = { min_tier: { "exploit-analyst": "sonnet" }, roles: { researcher: { model: "sonnet", max_turns: 60 }, "exploit-analyst": { model: "sonnet", max_turns: 50 }, "backlog-triager": { model: "haiku", max_turns: 15 } } };
const off = { blocked: false }, on = { blocked: true, why: "second review corrected 44%" };
const why = "the queue stayed above 60 for six hours this week";

test("bounded numbers: one step at a time, inside the bounds, with a reason", () => {
  assert.equal(checkChange({ key: "pipeline.sweep.researchers", to: 7, reason: why }, cfg, models, off), "");
  assert.match(checkChange({ key: "pipeline.sweep.researchers", to: 17, reason: why }, { ...cfg, sweep: { ...cfg.sweep, researchers: 16 } }, models, off), /between/);
  assert.equal(checkChange({ key: "pipeline.sweep.review_workers", to: 7, reason: why }, { ...cfg, sweep: { ...cfg.sweep, review_workers: 6 } }, models, off), "");
  assert.match(checkChange({ key: "pipeline.sweep.stories_per_researcher", to: 12, reason: why }, cfg, models, off), /at most a quarter/);
  assert.match(checkChange({ key: "pipeline.sweep.researchers", to: 7, reason: "more" }, cfg, models, off), /reason/);
  assert.match(checkChange({ key: "pipeline.headless", to: 1, reason: why }, cfg, models, off), /not a key/);
});

test("models move one tier, never below a role's floor, and never down while the quality guard is on", () => {
  assert.equal(checkChange({ key: "models.roles.backlog-triager.model", to: "sonnet", reason: why }, cfg, models, off), "");
  assert.match(checkChange({ key: "models.roles.backlog-triager.model", to: "opus", reason: why }, cfg, models, off), /one tier/);
  assert.match(checkChange({ key: "models.roles.exploit-analyst.model", to: "haiku", reason: why }, cfg, models, off), /never goes below/);
  assert.match(checkChange({ key: "models.roles.researcher.model", to: "haiku", reason: why }, cfg, models, on), /quality guard/);
  assert.equal(checkChange({ key: "models.roles.researcher.model", to: "opus", reason: why }, cfg, models, on), "");
  assert.match(checkChange({ key: "models.roles.researcher.max_turns", to: 40, reason: why }, cfg, models, off), /a quarter/);
  assert.match(checkChange({ key: "pipeline.sweep.researchers", to: 5, reason: why }, cfg, models, on), /quality guard/);
  assert.match(checkChange({ key: "pipeline.sweep.researchers", to: 7, reason: why }, cfg, models, off, new Set(["pipeline.sweep.researchers"])), /already changed today/);
});

test("library roles are frozen: no model or max_turns change, up or down", () => {
  const roles = { "library-reader": "haiku", "library-writer": "sonnet", "library-reviewer": "sonnet", "library-auditor": "sonnet" };
  const m = { frozen: Object.keys(roles), min_tier: {}, roles: Object.fromEntries(Object.entries(roles).map(([k, v]) => [k, { model: v, max_turns: 1 }])) };
  const up = { haiku: "sonnet", sonnet: "opus" }, down = { sonnet: "haiku", haiku: "haiku" };
  for (const [r, tier] of Object.entries(roles)) {
    assert.match(checkChange({ key: `models.roles.${r}.model`, to: up[tier], reason: why }, cfg, m, off), /frozen/);
    if (tier === "sonnet") assert.match(checkChange({ key: `models.roles.${r}.model`, to: down[tier], reason: why }, cfg, m, off), /frozen/);
    assert.match(checkChange({ key: `models.roles.${r}.max_turns`, to: 12, reason: why }, cfg, m, off), /frozen/);
  }
});

test("a turn cap above the loop role's ceiling is refused before it becomes a pull request CI would fail (2026-12-12)", async () => {
  const { TURN_CEILING, jsonLike } = await import("../../scripts/improve.mjs");
  const m = { roles: { "researcher-deep": { model: "sonnet", max_turns: 44 }, verify: { model: "sonnet", max_turns: 60 } } }, why = "536 of 1104 runs ended as timeout this week";
  assert.match(checkChange({ key: "models.roles.researcher-deep.max_turns", to: 55, reason: why }, {}, m, { blocked: false }), /stays at 48 or under .*cut off by the clock/);
  assert.equal(checkChange({ key: "models.roles.researcher-deep.max_turns", to: 48, reason: why }, {}, m, { blocked: false }), "");
  assert.equal(checkChange({ key: "models.roles.verify.max_turns", to: 70, reason: why }, {}, m, { blocked: false }), "", "a role with no ceiling keeps the 10 to 80 bound");
  assert.equal(TURN_CEILING["researcher-deep"], 48);
  // the config files keep their own indentation, so a change is a few lines
  const one = JSON.stringify({ a: { b: [1, 2] } }, null, 1) + "\n";
  assert.equal(jsonLike({ a: { b: [1, 2] } }, one), one);
  assert.equal(jsonLike({ a: { b: 1 } }, '{\n    "a": {}\n}\n'), JSON.stringify({ a: { b: 1 } }, null, 4) + "\n");
  assert.equal(jsonLike({ a: 1 }), '{\n "a": 1\n}\n');
});
