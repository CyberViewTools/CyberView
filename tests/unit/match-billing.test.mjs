// The matching desks bill ONLY the API key, never the subscription (owner, 2026-11-28; match schema 13), each within its own
// monthly cap since 2026-11-29 (owner: "we don't have the budget right now"): they stop when the key has no credit left, hits
// its own limit or the desk reaches its cap. Their spend is counted per job, apart from
// the pipeline's fallback cap, and shown by `node scripts/budget.mjs status`. They ship switched off.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { matchDecision, matchApiConfig, jobSpend, fallbackSpend, MATCH_JOBS, CREDIT_RE, limitHits } from "../../scripts/lib/usage.mjs";
import { ledgerFor, oneShot, CREDIT_CODE } from "../../scripts/lib/oneshot.mjs";
import { noteOutcome, matchState, matchServedNow, limitState } from "../../scripts/run-job.mjs";
import { apiJobLines } from "../../scripts/budget.mjs";
import { STAGES, stageStates } from "../../scripts/lib/stages.mjs";

const ROOT = new URL("../../", import.meta.url).pathname;
const now = Date.parse("2026-11-28T18:00:00Z");
const line = (o) => ({ at: "2026-11-28T17:00:00Z", job: "match-range", served: "api", model: "haiku", in: 0, out: 0, ...o });

test("matchDecision: the API key or nothing; parks for no key, switched off, no credit, the key's limit or the desk's cap", () => {
  assert.equal(matchDecision({ keyPresent: true }), "api");
  for (const o of [{}, { keyPresent: false }, { keyPresent: true, enabled: false }, { keyPresent: true, keyLimited: true }, { keyPresent: true, noCredit: true }]) assert.equal(matchDecision(o), "park");
  assert.equal(matchDecision({ keyPresent: true, monthSpendUsd: 12, cap: 12 }), "park", "at the cap");
  assert.equal(matchDecision({ keyPresent: true, monthSpendUsd: 11.99, cap: 12 }), "api");
  assert.deepEqual(MATCH_JOBS, ["match-alias", "match-range", "match-gold"]);
});

test("matchApiConfig: each desk's cap, month_caps first; wave 1 is $25 a month for November and December 2026 (alias $12, range $8, gold $5)", () => {
  const match = JSON.parse(readFileSync(`${ROOT}config/pipeline.json`, "utf8")).match;
  for (const m of ["2026-11-15T00:00:00Z", "2026-12-31T23:00:00Z"]) {
    const caps = MATCH_JOBS.map((j) => matchApiConfig(match, j, Date.parse(m)).cap);
    assert.deepEqual(caps, [12, 8, 5]); assert.equal(caps.reduce((a, b) => a + b, 0), 25);
  }
  assert.equal(matchApiConfig(match, "match-alias", now).batches, true);
  const cfg = { api: { monthly_usd_cap: { "match-alias": 3 }, month_caps: { "2026-11": { "match-alias": 9, "match-range": "x" } } } };
  assert.equal(matchApiConfig(cfg, "match-alias", now).cap, 9, "this month's entry replaces the cap");
  assert.equal(matchApiConfig(cfg, "match-alias", Date.parse("2027-01-02T00:00:00Z")).cap, 3);
  assert.equal(matchApiConfig(cfg, "match-range", now).cap, 0, "no valid cap: start nothing");
  assert.equal(matchApiConfig({ api_enabled: false, ...cfg }, "match-alias", now).enabled, false);
});

test("jobSpend counts one job's API lines this month (the CLI's cost first); the pipeline's fallback cap leaves the desks out", () => {
  const lines = [line({ cost: 0.5 }), line({ cost: null, model: "sonnet", in: 0, cache_write: 1e6, out: 1e5 }), line({ at: "2026-10-31T23:00:00Z", cost: 9 }),
    line({ job: "match-alias", cost: 2 }), line({ served: "subscription", cost: 9 }), { at: "2026-11-28T17:00:00Z", job: "sweep", served: "api-fallback", model: "sonnet", in: 1e6, out: 0 }];
  const r = jobSpend(lines, "match-range", now);
  assert.equal(r.calls, 2); assert.equal(r.usd, 0.5 + 2.5 + 1, "sonnet: 1M cache writes at 1.25 x $2 + 100k out at $10/M");
  assert.equal(jobSpend(lines, "match-alias", now).usd, 2);
  assert.equal(fallbackSpend(lines, now).workers, 1, "only the sweep line counts toward the pipeline's fallback cap");
  const out = apiJobLines(lines, now);
  assert.deepEqual(out.map((l) => l.split(":")[0]), ["API library", "API match-alias", "API match-range", "API match-gold"]);
  assert.match(out[2], /\$4 this month \(2 call/);
});

test("a call refused for no credit is recorded as a short code, never the reply; it parks only the matching desks", () => {
  const env = JSON.stringify({ is_error: true, result: "Credit balance is too low", usage: { input_tokens: 0, output_tokens: 0 } });
  assert.ok(CREDIT_RE.test("Credit balance is too low") && !CREDIT_RE.test("rate limit"));
  const l = ledgerFor("match-range", "match-range-reader", "CVE-2026-1", "haiku", 900, env, null, "api", { code: 1 });
  assert.equal(l.error, CREDIT_CODE); assert.equal(l.last, ""); assert.ok(!JSON.stringify(l).includes("Credit balance"));
  assert.equal(limitHits([{ ...l, at: "2026-11-28T17:00:00Z" }]).length, 0, "no credit is not the plan's limit");
  const before = limitState();
  noteOutcome({ ...l, job: "match-range" }, "api");
  assert.deepEqual(matchState(), { matchKeyLimited: false, matchNoCredit: true });
  assert.deepEqual(limitState(), before, "the pipeline's own limit state is untouched");
  assert.equal(matchServedNow(), "park");
  noteOutcome({ job: "match-alias", limit: true, error: "usage limit reached" }, "api");
  assert.equal(matchState().matchKeyLimited, true);
});

test("oneShot on a desk job without the key starts nothing and says why (never the subscription)", async () => {
  const r = await oneShot("match-range-reader", "unused", { job: "match-range" });
  assert.equal(r.ok, false); assert.equal(r.limit, true); assert.match(r.note, /^(not started|no credit|usage limit reached)/);
});

const yml = readFileSync(`${ROOT}.github/workflows/match-desk.yml`, "utf8"), REG = JSON.parse(readFileSync(`${ROOT}routines.json`, "utf8")).routines;
test("match-desk.yml: one hourly schedule equal to routines.json, the API key only with the workspace header, no Claude Code, guarded by the routines", () => {
  const crons = [...yml.matchAll(/^\s*- cron: "([^"]+)"/gm)].map((m) => m[1]);
  for (const k of ["match-alias", "match-range"]) assert.deepEqual(crons, [REG.find((r) => r.key === k).cron]);
  assert.match(yml, /HAS_KEY: \$\{\{ secrets\.CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY != '' \}\}/);
  assert.doesNotMatch(yml, /secrets\.CLAUDE_CODE_OAUTH_TOKEN|secrets\.ANTHROPIC_API_KEY/);
  assert.match(yml, /unset ANTHROPIC_API_KEY CLAUDE_CODE_OAUTH_TOKEN/);
  assert.match(yml, /ANTHROPIC_WORKSPACE_ID: \$\{\{ vars\.ANTHROPIC_WORKSPACE_ID \}\}/, "the client sends it as the anthropic-workspace-id header");
  assert.doesNotMatch(yml, /claude-code|claude --version/, "the desks call the API directly");
  assert.match(yml, /const test = Number\(process\.env\.TEST_ITEMS\) > 0, go = r\.active === true \|\| test;/, "nothing runs while the routine is off, unless a person starts a test");
  assert.match(yml, /node scripts\/match-desk\.mjs run "\$JOB"/);
  assert.match(yml, /node scripts\/finish\.mjs "\$JOB"/);
  assert.match(yml, /node scripts\/match-desk\.mjs alert/);
  assert.match(yml, /if: env\.HAS_KEY == 'true' && steps\.gate\.outputs\.active == 'true' && env\.TEST_ITEMS == '0' && steps\.run\.outputs\.more == 'true'/, "only an active backfill re-dispatches");
  assert.match(yml, /actions\/cache\/restore@v4/); assert.doesNotMatch(yml, /actions\/cache\/save/, "the corpus is read, never saved, here");
});

test("routines: both desks ship off, with heartbeats longer than their hourly schedule, and stages that wait while they are off", () => {
  for (const k of ["match-alias", "match-range"]) {
    const r = REG.find((x) => x.key === k);
    assert.equal(r.active, false); assert.equal(r.tier, "ai"); assert.equal(r.workflow, "match-desk.yml");
    assert.equal(r.status_key, `last_${k.replace("-", "_")}_at`); assert.ok(r.max_age_hours >= 1.15);
    assert.ok(STAGES.some((s) => s.key === k && s.routine === k && s.status === r.status_key));
  }
  assert.ok(!stageStates({}, REG, now).some((s) => s.key.startsWith("match-")), "a desk that is off is never late");
  const on = REG.map((r) => (r.key.startsWith("match-") ? { ...r, active: true } : r));
  assert.ok(stageStates({}, on, now).some((s) => s.key === "match-range" && s.state === "never"));
});
