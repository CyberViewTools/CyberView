// Every stage of the data pipeline and where its heartbeat lives, in one table. No AI model.
// Read by the pipeline check (scripts/pipecheck.mjs, on the data branch), the build (health.json "stages", for the guard and
// the status page) and the guard (scripts/guard.mjs, from the live site). A stage whose heartbeat is older than its limit
// is "late"; `heal` names the workflow that restarts it (dispatched on main), or "" when only the ops session can.
// The limit comes from routines.json max_age_hours when the stage is a routine, so the two can never disagree again
// (2026-11-21: the guard warned about the brief after 7 hours while it runs every 12).
//   key        stage name (also the problem id: "stage-<key>")
//   status     the data/status.json key that holds its last run (the build copies it into health.json stages)
//   routine    routines.json key whose max_age_hours is the limit (else max_min)
//   when_work  only judged while there is work for it (researchers, reviewers, updaters, grid desk): their queues are
//              checked on their own (unreviewed events, the research queue, grid outages waiting)
// Routines not listed here are added by derivedStages() from routines.json (see UNJUDGED for the ones left out).
export const STAGES = [
  { key: "collect", label: "the lead collector (RSS feeds)", status: "last_collect_at", routine: "collect", heal: "collect.yml" },
  { key: "osint", label: "the other open-source collectors", status: "last_osint_at", routine: "osint", heal: "collect.yml" },
  { key: "x-leads", label: "X (Twitter) lead ingest (Grok handoff)", status: "last_x_leads_at", routine: "x-leads", heal: "collect.yml" },
  { key: "lead-triage", label: "the rules that clear leads already on file", status: "last_lead_triage_at", routine: "lead-triage", heal: "collect.yml" },
  { key: "fuse", label: "grouping leads into stories", status: "last_fuse_at", max_min: 180, heal: "collect.yml" },
  { key: "backlog-auto", label: "the rules that close routine items", status: "last_backlog_auto_at", max_min: 180, heal: "collect.yml" },
  { key: "sweep", label: "the research loop (commits)", status: "last_sweep_at", routine: "sweep", heal: "" },
  { key: "researchers", label: "researchers", status: "last_researcher_at", max_min: 24 * 60, heal: "", when_work: true },
  { key: "reviewers", label: "second reviewers in the loop", status: "last_reviewer_at", max_min: 24 * 60, heal: "", when_work: true },
  { key: "review-desk", label: "the review desk", status: "last_review_at", routine: "review", heal: "" },
  { key: "library", label: "the Library desk (ORKL report cards and stories)", status: "last_library_at", routine: "library", heal: "" },
  { key: "match-alias", label: "the match alias desk (AI-proposed product names for My software, checked by a second call)", status: "last_match_alias_at", routine: "match-alias", heal: "" },
  { key: "match-range", label: "the match range desk (versions from vendor advisories for My software, checked by a second call)", status: "last_match_range_at", routine: "match-range", heal: "" },
  { key: "match-gold", label: "the match gold set (two independent labellers check CyberView's verdicts against vendor advisories; the proof of 99%)", status: "last_match_gold_at", routine: "match-gold", heal: "" },
  { key: "updaters", label: "updaters", status: "last_updater_at", max_min: 48 * 60, heal: "", when_work: true },
  { key: "followup", label: "the follow-up desk", status: "last_followup_at", routine: "followup", heal: "" },
  { key: "grid", label: "the power grid collector", status: "last_grid_at", routine: "grid", heal: "collect.yml" },
  { key: "grid-news", label: "power outages in the news", status: "last_grid_news_at", max_min: 120, heal: "collect.yml" },
  { key: "grid-analysis", label: "the power grid analysis", file: "grid/analysis.json", field: "updated_at", health: "grid_analysis_at", max_min: 120, heal: "collect.yml" },
  { key: "grid-desk", label: "the grid researchers", status: "last_grid_research_at", max_min: 24 * 60, heal: "", when_work: true },
  { key: "outage", label: "the outage desk", status: "last_outage_at", routine: "outage", heal: "" },
  { key: "cve", label: "the CVE corpus", status: "last_cve_at", routine: "cve", heal: "cve.yml" },
  { key: "products", label: "the product dictionary (My software matching)", status: "last_products_at", max_min: 6 * 60, heal: "cve.yml" },
  { key: "ranges", label: "the CSAF, OSV and KEV range sources (My software matching)", status: "last_ranges_at", max_min: 6 * 60, heal: "cve.yml" },
  { key: "verdict-build", label: "the My software match build (verdicts measured on the gold set, gates, lookup files)", status: "last_match_build_at", max_min: 6 * 60, heal: "cve.yml" },
  { key: "feeds", label: "the vulnerability feeds", status: "last_feeds_at", routine: "feeds", heal: "feeds.yml" },
  { key: "kev", label: "CISA's known-exploited catalog", status: "last_kev_at", max_min: 8 * 60, heal: "feeds.yml" },
  { key: "context", label: "the map context layers (IODA, GDACS)", status: "last_context_at", max_min: 6 * 60, heal: "feeds.yml" },
  { key: "cams", label: "the World cams camera list (TfL, Caltrans, Fintraffic, Hong Kong TD)", status: "last_cams_at", max_min: 36 * 60, heal: "feeds.yml" },
  { key: "exploits", label: "the exploit watch", status: "last_exploits_at", routine: "exploit-watch", heal: "feeds.yml" },
  { key: "linkcheck", label: "the source link check", status: "last_linkcheck_at", routine: "link-check", heal: "linkcheck.yml" },
  { key: "pipecheck", label: "the pipeline check", status: "last_pipecheck_at", routine: "pipecheck", heal: "pipecheck.yml" },
];

// Routines with a status_key and max_age_hours that the check does NOT judge, and why. The hand table above only covered 14
// of 34 (2026-11-23: verify and advisory were 30 h silent, unalerted), so every other active routine is now derived from
// routines.json (derivedStages). Left out only where the heartbeat is not written by the routine's own schedule, so its
// max_age_hours would judge something else:
export const UNJUDGED = {
  moderator: "stamped by the flow loop on every sixth cycle (also when no post waits), not by its own schedule; the sweep stage covers the loop",
  claims: "stamped by the flow loop each cycle (cron is empty); a dead claims desk is the loop's death, which the sweep stage already reports",
  "gdelt-gkg": "collect.yml skips the script while the research loop holds its leader lease, so the heartbeat stops by design for hours",
};

/** Pure: a stage for every active, non-retired routine with a status_key and max_age_hours that the hand table does not
 *  already judge (same heartbeat or same routine) and that is not in UNJUDGED. Key = the routine's key, heal "" (a routine
 *  is restarted by its own schedule or the ops session). `since` (active_since) lets a routine that never ran be told apart
 *  from one that has not had its first run yet. */
export function derivedStages(routines) {
  const taken = new Set(STAGES.map((s) => s.key)), status = new Set(STAGES.map((s) => s.status).filter(Boolean)), by = new Set(STAGES.map((s) => s.routine).filter(Boolean));
  return (routines || []).filter((r) => r && r.active === true && !r.retired && r.status_key && r.max_age_hours > 0 && !UNJUDGED[r.key]
    && !status.has(r.status_key) && !by.has(r.key) && !taken.has(r.key))
    .map((r) => ({ key: r.key, label: `the ${String(r.name || r.key).replace(/^the /i, "")} routine`, status: r.status_key, routine: r.key, heal: "", derived: true, since: r.active_since || "" }));
}

/** Pure: the hand table plus the derived stages. */
export const allStages = (routines) => [...STAGES, ...derivedStages(routines)];

/** Pure: each stage's limit in minutes (routines.json max_age_hours wins over the table's max_min). */
export function limits(routines) {
  const by = new Map((routines || []).map((r) => [r.key, r]));
  return Object.fromEntries(allStages(routines).map((s) => { const r = s.routine && by.get(s.routine); return [s.key, r && r.max_age_hours ? r.max_age_hours * 60 : s.max_min || 24 * 60]; }));
}

/** Pure: the stage table. last: {stageKey: iso or ""}; routines: routines.json routines; busy: {stageKey: true} for the
 *  when_work stages that have work waiting. -> [{key, label, last_at, max_min, age_min, state: ok|late|never|idle, heal}] */
export function stageStates(last, routines, now = Date.now(), busy = {}, lim = limits(routines)) {
  const out = [];
  const inactive = new Set((routines || []).filter((r) => r.active === false).map((r) => r.key));
  for (const s of allStages(routines)) {
    if (s.routine && inactive.has(s.routine)) continue;
    const at = (last && last[s.key]) || "", t = Date.parse(at), age = isFinite(t) ? Math.round((now - t) / 6e4) : null, max = lim[s.key];
    if (!(max > 0)) continue;
    let state = age === null ? "never" : age > max ? "late" : "ok";
    if (s.when_work && state !== "ok" && !busy[s.key]) state = "idle";
    // a derived routine within its first max_age of being switched on is not "never ran" yet, just waiting for its first run
    const born = Date.parse(s.since || ""), young = isFinite(born) && (now - born) / 6e4 <= max;
    if (s.derived && state === "never" && young) state = "idle";
    out.push({ key: s.key, label: s.label, last_at: isFinite(t) ? at : "", max_min: max, age_min: age, state, heal: s.heal, ...(s.derived ? { derived: true, since: s.since || "" } : {}) });
  }
  return out;
}

/** Pure: {stageKey: iso} from data/status.json (and the files named in the table, read by the caller into `files`). */
export function lastRuns(status, files = {}, stages = STAGES) {
  const out = {};
  for (const s of stages) out[s.key] = s.status ? String((status && status[s.status]) || "") : String((files[s.file] && files[s.file][s.field]) || "");
  return out;
}

/** Pure: research by subagents (flow.research_by "subagents", 2026-11-28) runs outside run-job.mjs, which wrote
 *  last_researcher_at; finish.mjs passes the run logs this run wrote, and a researcher's (sweep-rN, backlog-rN) sets it. */
export function researcherHeartbeat(status, runFiles, nowIso) {
  const f = (runFiles || []).map((x) => String(x).trim()), has = (re) => f.some((x) => re.test(x));
  let out = status;
  if (has(/-(sweep|backlog)-r\d+\.json$/)) out = { ...out, last_researcher_at: nowIso };
  // reviewers and updaters as subagents too (2026-12-05): their run logs (review-rN, update-uN) set their heartbeats
  if (has(/-review-r\d+\.json$/)) out = { ...out, last_reviewer_at: nowIso };
  if (has(/-update-u\d+\.json$/)) out = { ...out, last_updater_at: nowIso };
  return out;
}
