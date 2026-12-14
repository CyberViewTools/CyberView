// Where sweep research runs (owner, 2026-11-28). No AI model; pure helpers for scripts/dispatch.mjs, scripts/run-job.mjs
// and scripts/research-runner.mjs.
//
// A launcher's research span is about 7 minutes: the scheduled task runs dispatch.mjs in ONE shell call, capped at 10
// minutes. Researchers take about 2.5 minutes per story (median of finished run logs, 24-28 November; 4 at p75), so a
// researcher handed a batch inside a span was usually stopped before it wrote anything: sweeps handled 0 to 18 of 64
// planned stories a run from 26 to 28 November and the backlog reached 1,678 stories.
//
// flow.research_by (config/pipeline.json):
//   "workers"    (the old way) the bounded flow starts headless researcher workers inside its span.
//   "subagents"  the bounded flow runs every other desk (collect, review, update, follow-up, grid, outage, claims), plans
//                the research and returns; dispatch.mjs then prints DISPATCH instructions and the launcher session starts
//                one researcher subagent per batch. A subagent is not one shell call, so the 10-minute cap does not apply.
// An always-on runner (scripts/research-runner.mjs) has no hard stop at all and keeps headless workers in the flow.

/** Pure: the research mode in force. Anything but "subagents" is "workers". */
export const researchBy = (pipe = {}) => ((pipe.flow || {}).research_by === "subagents" ? "subagents" : "workers");

/** Pure: stories per researcher for a subagent batch (sweep.subagent_stories_per_researcher, 1 to 12, default 5). */
export const subagentPer = (pipe = {}) => Math.max(1, Math.min(12, Number((pipe.sweep || {}).subagent_stories_per_researcher) || 5));

/** Pure: stories per headless researcher in the backlog desk (backlog.stories_per_researcher, 1 to 12, default 2).
 *  The backlog job's workers run inside its span (about 6.5 minutes before they are stopped) and a story takes about
 *  2.5 minutes (median; 4 at p75). It was fixed at 8: on 2026-11-30 at 21:55 and 23:56 UTC every one of the 8 catch-up
 *  researchers timed out (0 of 8 finished, 64 stories leased and handed back), so the "being checked" list grew. */
export const backlogPer = (pipe = {}) => Math.max(1, Math.min(12, Number((pipe.backlog || {}).stories_per_researcher) || 2));

/** Pure: catch-up mode (owner, 2026-11-28: "do it all now and then go back to the schedule"). While more than
 *  catch_up.above stories wait for a decision (scripts/backlog.mjs status), research runs wider: catch_up.researchers
 *  researcher subagents of catch_up.subagent_stories_per_researcher stories each per sweep, and the backlog desk runs
 *  catch_up.backlog_triagers triagers and catch_up.backlog_researchers researchers. At or under the threshold everything
 *  is back to its normal setting by itself. catch_up.enabled false turns it off. */
export function catchUp(pipe = {}, waiting = 0) {
  const c = pipe.catch_up || {}, sw = pipe.sweep || {}, bl = pipe.backlog || {}, above = Math.max(0, Number(c.above ?? 0));
  const on = c.enabled !== false && Number(waiting) > above;
  const clamp = (v, lo, hi, d) => Math.max(lo, Math.min(hi, Number(v) || d));
  return {
    on, waiting: Number(waiting) || 0, above,
    researchers: on ? clamp(c.researchers, 1, 16, 16) : clamp(sw.researchers, 1, 16, 2),
    per: on ? clamp(c.subagent_stories_per_researcher, 1, 12, 6) : subagentPer(pipe),
    triagers: on ? clamp(c.backlog_triagers, 1, 8, 8) : clamp(bl.triagers, 1, 8, 3),
    backlog_researchers: on ? clamp(c.backlog_researchers, 1, 8, 8) : clamp(bl.researchers, 1, 8, 4),
  };
}

/** Pure: the Agent tool's model name for a role, from config/models.json roles (opus, haiku, else sonnet). The deep
 *  researcher runs on Sonnet since 2026-11-23 (owner); this reads it instead of assuming Opus. */
export function agentModel(role, models = {}) {
  const m = String((((models.roles || {})[role]) || {}).model || "sonnet");
  return /opus/.test(m) ? "opus" : /haiku/.test(m) ? "haiku" : "sonnet";
}

/** Pure: the task text one researcher subagent gets. */
export const researcherTask = (root, batch) =>
  `You are a CyberView researcher. In ${root} run \`node scripts/job-prompt.mjs researcher --batch ${batch}\` and carry out the printed instructions exactly and completely. Do not run any git command. End with the one line the instructions ask for.`;

const AGENT = (m) => `Agent tool, subagent_type "cv-worker", model "${m}", run_in_background false`;

/** Pure: the DISPATCH lines for researcher subagents after a bounded flow span. plan: data/sweep-plan.json ({stories:
 *  [{batch}], deep: [batch...]}); flowTail: the flow's last line(s); fixer: the build-fixer task text. Returns the lines
 *  to print; the first starts "DISPATCH", which the launcher prompt acts on. The launcher reads the output through
 *  `tail -15`, so the lines never grow with the number of researchers: one task template and the batch numbers. */
/** Pure: the task text one reviewer or updater subagent gets (they read data/review-plan.json and data/update-plan.json). */
export const workerTask = (root, role, batch) =>
  `You are a CyberView ${role}. In ${root} run \`node scripts/job-prompt.mjs ${role} --batch ${batch}\` and carry out the printed instructions exactly and completely. Do not run any git command. End with the one line the instructions ask for.`;

/** Pure: the DISPATCH lines for researcher subagents after a bounded flow span. plan: data/sweep-plan.json ({stories:
 *  [{batch}], deep: [batch...]}); flowTail: the flow's last line(s); fixer: the build-fixer task text. extra: reviewer and
 *  updater batches to start in the same message (2026-12-05; inside the span they were cut off): [{ role, n, deep: [batch],
 *  deepRole }]. Returns the lines to print; the first starts "DISPATCH", which the launcher prompt acts on. The launcher
 *  reads the output through `tail -15`, so the lines never grow with the number of workers: one task template per role
 *  and the batch numbers. */
export function researchDispatchLines({ root, plan = {}, models = {}, flowTail = "", fixer = "", job = "sweep", extra = [] }) {
  const batches = [...new Set((plan.stories || []).map((s) => s.batch))].filter((b) => b != null).sort((a, b) => a - b);
  const deep = new Set(plan.deep || []), n = (plan.stories || []).length;
  const tail = String(flowTail || "").trim().split("\n").filter(Boolean).slice(-1)[0] || "";
  const ex = (extra || []).filter((x) => x && x.n > 0);
  if (!batches.length && !ex.length) return [`DISPATCH ${job} (research by subagents): the research loop ran and no story is waiting for research. ${tail}`.trim(),
    `End with exactly: "${tail.startsWith(`CyberView ${job}:`) ? tail : `CyberView ${job}: research queue empty`}"`];
  const base = agentModel("researcher", models), dm = agentModel("researcher-deep", models);
  const other = dm !== base ? batches.filter((b) => deep.has(b)) : [];
  const total = batches.length + ex.reduce((s, x) => s + x.n, 0);
  const lines = [`DISPATCH ${job} (research by subagents, owner 2026-11-28). ${job === "sweep" ? "The bounded loop already ran the other desks" : "The run already triaged the backlog"} and committed: ${tail}`,
    `${n} stories are planned for ${batches.length} researcher(s)${ex.map((x) => `, ${x.n} ${x.role}(s)`).join("")}. Do not research, read data files or read job instructions yourself.`,
    `1. Start all ${total} subagents IN ONE MESSAGE so they run in parallel:`];
  if (batches.length) lines.push(`   researchers (${AGENT(base)}${other.length ? `; for batches ${other.join(" ")} use model "${dm}"` : ""}), one for EACH batch number N in: ${batches.join(" ")}; task text, N replaced by its batch number: ${researcherTask(root, "N")}`);
  for (const x of ex) {
    const m = agentModel(x.role, models), d = x.deepRole ? agentModel(x.deepRole, models) : m, deepB = d !== m ? (x.deep || []).filter((b) => b >= 1 && b <= x.n) : [];
    lines.push(`   ${x.role}s (${AGENT(m)}${deepB.length ? `; for batches ${deepB.join(" ")} use model "${d}"` : ""}), one for EACH batch number N in: ${Array.from({ length: x.n }, (_, i) => i + 1).join(" ")}; task text, N replaced by its batch number: ${workerTask(root, x.role, "N")}`);
  }
  lines.push("2. When ALL have returned, run: node scripts/sweep-plan.mjs check   (stories left unhandled stay in the queue for the next run; do not retry)");
  lines.push(`3. ALWAYS run this, even if a subagent failed or the check exited 1 (it commits the subagents' work; skipping it leaves it unpublished until the next job): node scripts/finish.mjs ${job}`);
  if (fixer) lines.push(`   If it prints BUILD FAILED: start ONE subagent (${AGENT("sonnet")}) with: ${fixer}  Then run: node scripts/finish.mjs ${job} --force`);
  lines.push(`4. End with exactly one line: "CyberView ${job}: " followed by the scorecard line and the line finish.mjs printed. If a subagent fails or returns nothing, say so in that line; do not do its work yourself.`);
  return lines;
}

/** Pure: how long the always-on runner waits before starting the flow again, after a run that took `ms` and ended with
 *  `code` (a quick failure backs off up to 10 minutes; a normal end restarts after 20 seconds). */
export function runnerDelayMs(ms, code, failures = 0) {
  if (code === 0 && ms > 60000) return 20000;
  return Math.min(10 * 6e4, 30000 * 2 ** Math.min(5, Math.max(0, failures)));
}

/** The triagers' "EVENTS ALREADY ON THE MAP" list: every event filed in the last ON_FILE_DAYS days, newest first, at most
 *  ON_FILE_MAX ids. It was the newest 400 until 2026-12-12; the map then took 1,313 events in ten days (404 in one day), so
 *  the list reached back a day or two and for 18 of 60 traced duplicates the event a triager needed was not on it. An id is
 *  a slug of about 56 characters, so the whole list is about 20,000 tokens for a Haiku triager. */
export const ON_FILE_DAYS = 10, ON_FILE_MAX = 1500;
/** Pure: events -> the ids for that list. */
export function onFileList(events, now = Date.now(), days = ON_FILE_DAYS, max = ON_FILE_MAX) {
  const since = now - days * 864e5;
  return (events || []).filter((e) => e && e.id && !e.duplicate_of && Date.parse(e.first_seen || 0) > since)
    .sort((a, b) => String(b.first_seen).localeCompare(String(a.first_seen))).slice(0, Math.max(0, max)).map((e) => e.id);
}
