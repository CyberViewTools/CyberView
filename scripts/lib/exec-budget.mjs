// How long one `dispatch.mjs <job> --exec` call may run before its workers are stopped. No AI model; pure.
// In a launcher session the whole wake is one shell call capped at 10 minutes, so the run gets 560 s from the start of that
// call. On a GitHub Actions runner there is no such cap: the job's workflow allows ACTIONS_JOB_MIN minutes (ai-job.yml
// timeout-minutes, with time for checkout, install and commit). Until 2026-12-05 every job but the Library got the launcher's
// 560 s on a runner too, so the triage worker (445 s) and the Opus analysis worker (469 s) were stopped before they wrote
// anything on every run for days while the workflow showed success.
export const LAUNCHER_MS = 560000, ACTIONS_JOB_MIN = 32;
/** Pure: the budget in ms for `job`, from `t0` (start of the shell call) at `now`. onActions: running on a GitHub runner;
 *  libraryMin: config/pipeline.json library.run_minutes. */
export function execBudgetMs(job, now, t0, { onActions = false, libraryMin = NaN } = {}) {
  if (onActions && job === "library" && Number.isFinite(libraryMin) && libraryMin > 0) return Math.max(60000, t0 + (Math.min(22, libraryMin) + 3) * 60000 - now);
  if (onActions) return Math.max(60000, t0 + ACTIONS_JOB_MIN * 60000 - now);
  return Math.max(60000, t0 + LAUNCHER_MS - now);
}
