// Sweep plan and scorecard, no AI model. Run: node scripts/sweep-plan.mjs [plan|check]
// The sweep used to decide for itself how much to look at, and looked at very little. Now the work is assigned and counted:
//   plan    picks this run's stories by rule and splits them into researcher batches (data/sweep-plan.json, working file):
//           every story scoring 12 or more, then the strongest by score, up to researchers x stories_per_researcher
//           (config/pipeline.json),
//           always including the 4 strongest from thinly covered regions or non-English sources; stories that need
//           judgment go to deep batches (researcher-deep, Opus), the rest to routine ones (scripts/lib/routing.mjs)
//   check   after the researchers finish: how many of the planned stories became events or were closed with a reason,
//           which were left untouched, and what was added; exit 1 if fewer than 80% were handled
import { leased } from "./lib/lease.mjs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { DATA, ROOT, readJson, writeJson, nowIso, listEventFiles, readStatus } from "./lib/store.mjs";
import { build, isOpen } from "./fuse.mjs";
import { backlog, readSorted } from "./backlog.mjs";
import { deepReason } from "./lib/routing.mjs";

const cfg = (readJson(join(ROOT, "config", "pipeline.json"), {}).sweep) || {};
// the cap on researchers per run (sweep.researchers) is the owner's dial; the code allows up to 16 (owner, 2026-11-21: "use
// whatever it needs", the usage stop level is the only protection left)
// SWEEP_PER and SWEEP_RESEARCHERS override stories_per_researcher and researchers for one plan (catch-up mode too): dispatch.mjs sets it to sweep.subagent_stories_per_researcher
// when researcher subagents (no 10-minute cap) take the batches (scripts/lib/research-mode.mjs)
export const PER = Math.max(1, Math.min(12, Number(process.env.SWEEP_PER) || Number(cfg.stories_per_researcher) || 6)), BATCHES = Math.max(1, Math.min(16, Number(process.env.SWEEP_RESEARCHERS) || Number(cfg.researchers) || 2)), MAX_STORIES = BATCHES * PER, THIN = ["africa", "latin-america", "middle-east", "south-asia", "southeast-asia"];

/** Pure: open stories (already sorted strongest first) -> the stories to work this run. */
export function pick(stories, max = MAX_STORIES, now = Date.now(), freshHours = 24) {
  // Newest first (owner, 10 Dec 2026: "so we are current and stay new"): with 2,900 stories waiting, the strongest old
  // stories took every slot and new reports waited behind them. Stories of the last `freshHours` hours go first, strongest
  // first; older ones fill what is left. A story with no publication time counts as new.
  const all = stories.filter((s) => isOpen(s) && !s.claim_only), chosen = new Map();
  const fresh = (s) => { const t = Date.parse(s.published || ""); return !(t > 0) || now - t < freshHours * 36e5; };
  const open = all.filter(fresh).concat(all.filter((s) => !fresh(s)));
  const take = (s, why) => { if (chosen.size < max && !chosen.has(s.id)) chosen.set(s.id, { ...s, picked: why }); };
  open.filter((s) => s.regions.some((r) => THIN.includes(r)) && s.regions.every((r) => THIN.includes(r) || r === "") || s.langs.some((l) => l && l !== "en")).slice(0, 4).forEach((s) => take(s, "thin region or non-English"));
  open.filter((s) => s.score >= 12 && fresh(s)).forEach((s) => take(s, "new, score 12 or more"));
  open.filter(fresh).forEach((s) => take(s, "new, next strongest"));
  open.filter((s) => s.score >= 12).forEach((s) => take(s, "score 12 or more"));
  open.forEach((s) => take(s, "next strongest"));
  return [...chosen.values()].sort((a, b) => b.score - a.score);
}
/** Pure: does a story read like an incident or an exploited flaw? When the plan's usage is tight (scripts/lib/usage.mjs)
 *  the research loop plans only these (`plan --urgent`); the rest wait in the queue for the next normal cycle. */
export const urgent = (s) => !!(s && (s.incident || (s.kinds || []).includes("exploited")));
/** Pure: a story a researcher reads without waiting for the sorter: an incident, an exploited flaw, a strong story, an
 *  official source, or one three or more publishers report. */
export const readNow = (s) => !!(s && (s.incident || (s.kinds || []).includes("exploited") || s.score >= 12 || s.publishers >= 3 || (s.tiers || []).includes("gov")));
/** Pure: a story told only in languages other than English that a triager is allowed to close (not exploited, under three
 *  publishers: scripts/backlog.mjs triageVerdict). It is sorted before a researcher reads it even when it must be read now. */
export const waitsForSort = (s) => !!(s && (s.langs || []).length > 0 && (s.langs || []).every((l) => l && l !== "en") && !(s.kinds || []).includes("exploited") && !(s.publishers >= 3));
/** Pure: sort first (2026-12-05). From 2 to 5 December researchers skipped about 80% of the stories they were handed (on
 *  file already, not cyber, commentary, database rows), all with a web-reading model, while the Haiku triagers close about
 *  60% of what they sort for about a cent a batch. When the sorter ran within `freshMin` minutes (status last_sort_at, job
 *  "sort" on GitHub Actions every 30 minutes) the plan takes only stories it kept (`sorted`, scripts/backlog.mjs) and those
 *  that must be read now (readNow); the rest wait for the next sort. When the sorter is late, off, or has kept nothing for
 *  `keptMin` minutes (its workers failing), nothing is held back. */
export function sortGate(queue, sorted = {}, lastSortAt = "", now = Date.now(), freshMin = 90, keptMin = 360) {
  const t = Date.parse(lastSortAt || "");
  if (!(t > 0) || now - t > freshMin * 6e4) return { queue, held: 0, gated: false };
  // A sorter whose workers all fail still writes last_sort_at ("0 new"). From 7 to 8 December the triagers were refused on
  // every run (API key out of credit, then the runner's sign-in refused the model) and the gate held 2,466 stories back
  // for a day and a half. So the sorter only counts as running when it also kept a story within keptMin minutes.
  const kept = Object.values(sorted || {}).reduce((m, v) => Math.max(m, Date.parse(v) || 0), 0);
  if (!(kept > 0) || now - kept > keptMin * 6e4) return { queue, held: 0, gated: false };
  // 2026-12-12: 43% of the stories researchers handled that day ended "already on file", and 57 of 60 traced were retellings
  // in another language of an event on the map, which no word rule can match; 34 of them never met a triager because they
  // read like incidents. A story with no English headline now waits for the sorter (who reads every language and closes it
  // against the event's id, handing its pages to the updater) unless a triager may not close it anyway (waitsForSort).
  const keep = queue.filter((s) => (readNow(s) && !waitsForSort(s)) || Object.prototype.hasOwnProperty.call(sorted || {}, s.id));
  return { queue: keep, held: queue.length - keep.length, gated: true };
}
/** Pure: deal stories round-robin so every researcher gets a mix of strong and weak. */
export function split(stories, n = BATCHES) {
  const k = Math.max(1, Math.min(n, Math.ceil(stories.length / 3))), out = Array.from({ length: k }, () => []);
  stories.forEach((s, i) => out[i % k].push(s));
  return out.filter((b) => b.length);
}
/** Pure: the run's batches with each one's model route (scripts/lib/routing.mjs). Stories that need judgment (incidents,
 *  exploited flaws, official reports, two or more publishers) are dealt to deep batches (role researcher-deep, Opus), the
 *  rest to routine batches (role researcher, Sonnet), never mixed, so the expensive model reads only what needs it. At most
 *  n batches in all; each kind gets at least one batch when it has stories. -> [{deep, stories}] (deep batches first). */
export function route(stories, n = BATCHES, per = PER) {
  const deep = stories.filter((s) => deepReason(s)), plain = stories.filter((s) => !deepReason(s));
  let kd = deep.length ? Math.ceil(deep.length / per) : 0, kp = plain.length ? Math.ceil(plain.length / per) : 0;
  while (kd + kp > Math.max(1, n) && (kd > 1 || kp > 1)) { if (kd >= kp && kd > 1) kd--; else kp--; }
  return [...(kd ? split(deep, kd).map((b) => ({ deep: true, stories: b })) : []), ...(kp ? split(plain, kp).map((b) => ({ deep: false, stories: b })) : [])];
}
/** Pure: plan + current stories + events -> scorecard. */
export function score(plan, stories, events) {
  const now = new Map(stories.map((s) => [s.id, s])), urlsUsed = new Set(events.flatMap((e) => (e.sources || []).map((s) => s.url)));
  const rows = plan.stories.map((p) => {
    const s = now.get(p.id);
    // a story is handled when none of its leads is open any more (each is an event source or logged with a reason), or it matched an event
    const handled = !s || !isOpen(s) || (p.urls || []).some((u) => urlsUsed.has(u));
    return { id: p.id, title: p.title, score: p.score, batch: p.batch, handled };
  });
  const added = events.filter((e) => String(e.first_seen || "") >= plan.planned_at && !e.duplicate_of).map((e) => e.id);
  const done = rows.filter((r) => r.handled).length;
  return { planned: rows.length, handled: done, share: rows.length ? done / rows.length : 1, untouched: rows.filter((r) => !r.handled), added };
}

function main() {
  const cmd = process.argv[2] || "plan", pp = join(DATA, "sweep-plan.json");
  const d = build();
  if (cmd === "plan") {
    // the queue is what still needs a decision after the rules (scripts/backlog.mjs); researchers scale with it, up to the cap
    const only = process.argv.includes("--urgent");
    const all = backlog(d.stories), held = leased("story", all.map((s) => s.id), process.env.CYBERVIEW_RUN || ""), sg = sortGate(all.filter((s) => !held.has(s.id)), readSorted(), readStatus().last_sort_at), queue = sg.queue, chosen = pick(only ? queue.filter(urgent) : queue), routed = chosen.length ? route(chosen, Math.max(1, Math.min(BATCHES, Math.ceil(chosen.length / PER) + 1))) : [], batches = routed.map((r) => r.stories);
    // deep: the batch numbers whose researcher runs as researcher-deep (scripts/run-job.mjs researcherRole)
    const plan = { planned_at: nowIso(), deep: routed.map((r, i) => (r.deep ? i + 1 : 0)).filter(Boolean), stories: batches.flatMap((b, i) => b.map((s) => ({ id: s.id, title: s.title, score: s.score, batch: i + 1, urls: s.urls, ...(routed[i].deep ? { deep: deepReason(s) } : {}) }))) };
    writeJson(pp, plan);
    console.log(`SWEEP PLAN: ${chosen.length} stories for ${batches.length} researcher(s), ${plan.deep.length} on the deep model${only ? " (usage tight: incidents and exploited flaws only)" : ""}; ${queue.length} waiting for a decision${queue.length > chosen.length ? ` (${queue.length - chosen.length} over this run's cap wait for the next run)` : ""}${sg.gated ? `; ${sg.held} not yet sorted wait for the sorter` : ""}.`);
    batches.forEach((b, i) => { console.log(`\nRESEARCHER ${i + 1}${routed[i].deep ? " (deep)" : ""} (${b.length} stories):`); b.forEach((s) => console.log(`  ${s.id}  [${s.score}] ${s.title.slice(0, 96)}  (${s.publishers} publisher${s.publishers === 1 ? "" : "s"}${s.langs.filter((l) => l !== "en").length ? ", " + s.langs.join("/") : ""}; ${s.picked}${routed[i].deep ? "; " + deepReason(s) : ""})`)); });
    if (!chosen.length) console.log("Nothing strong is waiting: a quiet hour. Do the gap pass only.");
    return;
  }
  if (cmd === "check") {
    const plan = readJson(pp, null); if (!plan) { console.error("no plan: run `node scripts/sweep-plan.mjs plan` first"); process.exit(1); }
    const r = score(plan, d.stories, listEventFiles().map((f) => f.e).filter(Boolean));
    console.log(`SWEEP SCORECARD: ${r.handled} of ${r.planned} planned stories handled (${Math.round(r.share * 100)}%); ${r.added.length} event(s) added since the plan: ${r.added.slice(0, 20).join(", ") || "none"}`);
    r.untouched.forEach((u) => console.log(`  NOT HANDLED (researcher ${u.batch}): ${u.id}  [${u.score}] ${u.title.slice(0, 90)}`));
    const sp = join(DATA, "status.json"), st = readStatus(); Object.assign(st, { sweep_planned: r.planned, sweep_handled: r.handled }); writeJson(sp, st);
    if (r.planned && r.share < 0.8) { console.log("Below 80%: assign the stories marked NOT HANDLED to researchers again, then run check once more."); process.exit(1); }
    return;
  }
  if (cmd === "retry") {   // mark the stories still open so one more researcher can take them (job-prompt.mjs researcher --batch retry)
    const plan = readJson(pp, null); if (!plan) process.exit(1);
    const r = score(plan, d.stories, listEventFiles().map((f) => f.e).filter(Boolean));
    plan.retry = r.untouched.map((u) => u.id).slice(0, 8); writeJson(pp, plan);
    console.log(`retry: ${plan.retry.length} stories assigned to one more researcher`); return;
  }
  console.error("usage: sweep-plan.mjs plan | check | retry"); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
