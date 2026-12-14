// Who wrote an event, when the writer's own run log does not say. No AI model.
// The accuracy report (scripts/review.mjs writersFrom, scripts/evals.mjs writerIndex) names an event's writer from the run
// logs that list it in `added`. On 2026-12-01, 160 of 984 events reviewed in 7 days were in no log: the researcher wrote
// the event file and ended (cut off or at its turn cap) before writing its log. finish.mjs sees every new event file at
// commit time, so it records those under the job, with the role the job's workers have and no guessed model.

const ID = /^[a-z0-9][a-z0-9-]{2,119}$/;
const idOf = (x) => (typeof x === "string" ? x : x && typeof x === "object" ? String(x.id || x.event || x.event_id || "") : "");

/** Pure: ids of new event files (git status --porcelain lines, "?? events/<month>/<id>.json") that no run log of this run
 *  lists in added, updated or events_updated. */
export function unloggedAdded(porcelain, logs) {
  const named = new Set();
  for (const l of logs || []) for (const k of ["added", "updated", "events_updated"]) for (const x of Array.isArray(l && l[k]) ? l[k] : []) named.add(idOf(x));
  const out = [];
  for (const line of porcelain || []) {
    const m = /^(\?\?|A ) (?:data\/)?events\/[^/]+\/([^/]+)\.json$/.exec(String(line).trimEnd());
    if (m && ID.test(m[2]) && !named.has(m[2]) && !out.includes(m[2])) out.push(m[2]);
  }
  return out;
}

/** Pure: the run log finish.mjs writes for them (data/runs/<day>/<HHMM>-<job>-unlogged.json). */
export function unloggedLog(job, ids, at) {
  return { job: `${job}-unlogged`, worker_role: "researcher", worker_model: "unknown", started_at: at, finished_at: at,
    added: ids, updated: [], skipped: [], open_leads: [], pages_read: [],
    notes: `${ids.length} event(s) committed by ${job} that no run log lists: the worker wrote them and left no run log (cut off or at its turn cap). Recorded by finish.mjs so the accuracy report can name the job.` };
}
