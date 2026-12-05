// The run budget of one dispatch.mjs --exec call (scripts/lib/exec-budget.mjs). On GitHub Actions triage and analysis were
// stopped at the launcher's 560 s for days (2026-12-05); a runner now gets the workflow's time.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { execBudgetMs, ACTIONS_JOB_MIN, LAUNCHER_MS } from "../../scripts/lib/exec-budget.mjs";

const T0 = 1_000_000;
test("a launcher session keeps its 560 s; a runner gets the workflow's time; the Library its own minutes", () => {
  assert.equal(execBudgetMs("triage", T0, T0), LAUNCHER_MS);
  assert.equal(execBudgetMs("triage", T0, T0, { onActions: true }), ACTIONS_JOB_MIN * 60000);
  assert.equal(execBudgetMs("analysis", T0 + 60000, T0, { onActions: true }), (ACTIONS_JOB_MIN - 1) * 60000);
  assert.equal(execBudgetMs("library", T0, T0, { onActions: true, libraryMin: 18 }), 21 * 60000);
  assert.equal(execBudgetMs("triage", T0 + 9e9, T0), 60000, "never under a minute");
});
test("the workflow allows more than the budget plus the slowest role (25 min) and a commit", () => {
  const y = readFileSync(new URL("../../.github/workflows/ai-job.yml", import.meta.url), "utf8"), m = Number((y.match(/timeout-minutes: (\d+)/) || [])[1]);
  assert.ok(m >= ACTIONS_JOB_MIN + 5, `ai-job.yml timeout-minutes ${m}`);
  const roles = JSON.parse(readFileSync(new URL("../../config/models.json", import.meta.url), "utf8")).roles;
  for (const k of ["triage", "analysis", "brief", "improver", "security-review", "tabletop", "backlog-triager"]) assert.ok((roles[k].timeout_min || 20) < ACTIONS_JOB_MIN, k);
});
