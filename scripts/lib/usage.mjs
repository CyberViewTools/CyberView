// Plan usage, read from the headless workers' ledger (data/usage/<YYYY-MM>.jsonl, one line per worker, written by
// scripts/run-job.mjs: at, job, role, batch, model, ms, ok, turns, cost, in, out, cache_read, cache_write, error, last).
// No AI model, no network.
// CyberView runs on a Max plan: no dollar limit, but a 5-hour and a weekly usage window, and running out of either stalls
// the research loop (the worst outcome). The plan does not publish its limits, so the budget is twofold:
//   - estimates in config/pipeline.json usage_budget (window_tokens, week_tokens, window_cost, week_cost), derived from
//     the observed peaks x 1.5; the loop slows down ("tight") as usage nears them
//   - real limit hits: a worker that failed with a rate-limit or usage-limit error means the plan said no; the loop then
//     starts no workers ("stop") until the reset time the error gives, else for limit_backoff_minutes (60)
// The ledger only counts headless workers: the ops session and interactive sessions use the same plan and are not in it,
// which is one more reason the estimates keep a margin.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { DATA, ROOT, readJson } from "./store.mjs";

const HOUR = 36e5;
const iso = (t) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z");

/** The ledger lines of every month that overlaps [from, to]. Never throws (a missing or broken line is skipped). */
export function readUsage(from, to = Date.now(), dir = join(DATA, "usage")) {
  const months = new Set(); for (let t = Date.UTC(new Date(from).getUTCFullYear(), new Date(from).getUTCMonth(), 1); t <= to; t = Date.UTC(new Date(t).getUTCFullYear(), new Date(t).getUTCMonth() + 1, 1)) months.add(iso(t).slice(0, 7));
  const out = [];
  for (const m of months) {
    let txt = ""; try { txt = readFileSync(join(dir, `${m}.jsonl`), "utf8"); } catch { continue; }
    for (const l of txt.split("\n")) { if (!l.trim()) continue; try { const j = JSON.parse(l); if (j && typeof j.at === "string") out.push(j); } catch {} }
  }
  return out;
}
/** Pure: totals of the lines whose `at` lies in (from, to]. */
export function sumUsage(lines, from, to) {
  const r = { from: iso(from), to: iso(to), runs: 0, tokens: 0, in: 0, out: 0, cache_read: 0, cache_write: 0, cost: 0 };
  for (const l of lines || []) {
    const t = Date.parse(l.at); if (!(t > from && t <= to)) continue;
    r.runs++; for (const k of ["in", "out", "cache_read", "cache_write"]) r[k] += Number(l[k]) || 0;
    r.cost += Number(l.cost) || 0;
  }
  r.tokens = r.in + r.out + r.cache_read + r.cache_write; r.cost = +r.cost.toFixed(4);
  return r;
}
/** Pure: each role's measured cost per minute, from the finished workers in `lines` (median, by role and model).
 *  -> Map "<role>|<model>" -> USD per minute. Roles with fewer than 3 finished workers in the lines are left out. */
export function roleRates(lines) {
  const by = new Map();
  for (const l of lines || []) {
    const c = Number(l.cost), m = Number(l.ms) / 6e4;
    if (l.cost == null || l.cost_estimated || !(c > 0) || !(m > 0.2) || !l.role) continue;
    const k = `${l.role}|${l.model || ""}`; if (!by.has(k)) by.set(k, []); by.get(k).push(c / m);
  }
  const out = new Map();
  for (const [k, v] of by) { if (v.length < 3) continue; v.sort((a, b) => a - b); out.set(k, v[Math.floor(v.length / 2)]); }
  return out;
}
/** Pure: the estimated cost of a worker that was stopped before claude could report its usage (a timeout, a kill: the
 *  ledger then has cost null and no tokens, so those minutes were invisible to every usage number; 2026-12-05: 98 of 134
 *  in-span reviewers from 2 to 5 December). Its minutes x its role's measured median cost per minute; null when nothing to
 *  go on (no rate for the role, or the worker ran under 30 seconds). */
export function killedCost(line, rates) {
  if (!line || line.cost != null || !(Number(line.ms) >= 30000)) return null;
  const r = rates && (rates.get(`${line.role}|${line.model || ""}`) ?? rates.get(`${String(line.role || "").replace(/-deep$/, "")}|${line.model || ""}`));
  return r ? Math.round((Number(line.ms) / 6e4) * r * 1e4) / 1e4 : null;
}
/** Usage in the `hours` before now: { from, to, runs, tokens, in, out, cache_read, cache_write, cost }. lines: optional ledger lines (tests). */
export function windowUsage(now = Date.now(), hours = 5, lines = null) {
  const from = now - hours * HOUR;
  return sumUsage(lines || readUsage(from, now), from, now);
}
/** Usage in the 7 days before now, same shape. */
export function weekUsage(now = Date.now(), lines = null) { return windowUsage(now, 24 * 7, lines); }

// What the claude CLI and the API say when the plan or the rate limit says no. Matched only on workers that FAILED, so a
// researcher whose last line mentions a website's "429" never stops the loop. "overloaded" (529) is not a limit.
export const LIMIT_RE = /usage limit|rate[ _-]?limit|limit reached|hit your (?:usage )?limit|\b429\b|too many requests|out of (?:extra )?usage|(?:5-hour|weekly|session) limit/i;
const MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
const DAYS = ["sun", "mon", "tue", "wed", "thu", "fri", "sat"];
/** UTC offset in ms of an IANA zone at time t (0 when the zone is unknown). */
function zoneOffset(zone, t) {
  try {
    const p = Object.fromEntries(new Intl.DateTimeFormat("en-US", { timeZone: zone, hourCycle: "h23", year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", second: "2-digit" }).formatToParts(new Date(t)).map((x) => [x.type, x.value]));
    return Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute, +p.second) - Math.floor(t / 1000) * 1000;
  } catch { return null; }
}
/** Pure: the reset time an error text gives, as ms, or null. Understands "…|1763650800" (unix seconds), an ISO time, and
 *  "resets 3pm", "resets at 3:30 pm (Europe/London)", "resets Mon 9am (UTC)". A clock time is the next one after `at`. */
export function resetFrom(text, at) {
  const s = String(text || "");
  const unix = /\|\s*(\d{10})\b/.exec(s); if (unix) return +unix[1] * 1000;
  const isoT = /\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2})?(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))/.exec(s); if (isoT && isFinite(Date.parse(isoT[1]))) return Date.parse(isoT[1]);
  let m = /resets?\s+(?:at\s+|on\s+)?(?:(sun|mon|tue|wed|thu|fri|sat)[a-z]*\.?,?\s+(?:at\s+)?)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?(?:\s*\(([^)]+)\))?/i.exec(s);
  // "resets Nov 28, 8pm (UTC)": the weekly-limit form, a month-name date instead of a weekday
  const mo = /resets?\s+(?:on\s+)?(jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(?:at\s+)?(\d{1,2})(?::(\d{2}))?\s*(am|pm)?(?:\s*\(([^)]+)\))?/i.exec(s);
  const mon = mo ? MONTHS.indexOf(mo[1].toLowerCase()) : -1;
  if (mo) m = [mo[0], undefined, mo[3], mo[4], mo[5], mo[6]];
  if (!m) return null;
  let h = +m[2]; const min = +(m[3] || 0), ap = (m[4] || "").toLowerCase();
  if (ap === "pm" && h < 12) h += 12; if (ap === "am" && h === 12) h = 0;
  if (h > 23 || min > 59) return null;
  const zone = m[5] && !/^utc$|^gmt$/i.test(m[5].trim()) ? m[5].trim() : "UTC", off = zone === "UTC" ? 0 : zoneOffset(zone, at);
  if (off === null) return null;
  const local = at + off, d = new Date(local);
  let t = Date.UTC(d.getUTCFullYear(), d.getUTCMonth(), d.getUTCDate(), h, min) - off;
  if (mo) {   // next such date at or after `at`: a date already past is next year's
    const day = +mo[2], y = d.getUTCFullYear(); t = Date.UTC(y, mon, day, h, min) - off;
    if (new Date(Date.UTC(y, mon, day)).getUTCMonth() !== mon) return null;
    if (t <= at) t = Date.UTC(y + 1, mon, day, h, min) - off;
  } else if (m[1]) { const want = DAYS.indexOf(m[1].toLowerCase().slice(0, 3)); while (new Date(t + off).getUTCDay() !== want || t <= at) t += 24 * HOUR; }
  else while (t <= at) t += 24 * HOUR;
  return t;
}
/** Pure: the limit hits in the ledger: [{ at, until, text }] (until = the line's limit_until or the reset time in its error, else at + backoff). */
// a worker served well after a refusal proves the plan is not blocking any more, so the park ends there. Without this a
// single transient hit parks everything until a distant reset (a weekly reset is up to 5 days out), which would stop fresh
// data getting out; the grace ignores workers of the same batch that were already in flight when the refusal came.
export const LIMIT_CLEAR_GRACE_MIN = 5;
export function limitHits(lines, backoffMin = 60) {
  const all = lines || [];
  const served = all.filter((l) => l.ok).map((l) => Date.parse(l.at)).filter((t) => isFinite(t)).sort((a, b) => a - b);
  const out = [];
  for (const l of all) {
    if (l.ok || !l.error || !LIMIT_RE.test(String(l.error))) continue;
    if (l.served === "api") continue;   // the API key's own limit during an API-primary window is not the plan's limit
    const at = Date.parse(l.at); if (!isFinite(at)) continue;
    // a line that carries limit_until (run-job's ledgerLine sets it from the reply; the Library's one-shot lines keep it and
    // record a fixed error string instead of the reply) gives the reset itself; otherwise it is read from the error text
    const lu = Date.parse(l.limit_until), r = isFinite(lu) ? lu : resetFrom(l.error, at);
    const reset = r && r > at && r - at <= 8 * 24 * HOUR ? r : at + (/weekly limit/i.test(l.error) ? Math.max(backoffMin, 360) : backoffMin) * 6e4;   // a weekly window never resets in an hour
    const cleared = served.find((s) => s >= at + LIMIT_CLEAR_GRACE_MIN * 6e4);
    const until = cleared && cleared < reset ? cleared : reset;
    out.push({ at, until, text: String(l.error).slice(0, 160), ...(until !== reset ? { cleared_at: iso(cleared), reset: iso(reset) } : {}) });
  }
  return out;
}
export const DEFAULT_BUDGET = { window_hours: 5, window_tokens: 0, week_tokens: 0, window_cost: 0, week_cost: 0, tight_pct: 80, stop_pct: 120, limit_backoff_minutes: 60, pipeline_reserve_pct: 35, api_fallback: { enabled: true, monthly_usd_cap: 150 } };
export function budgetConfig() { return { ...DEFAULT_BUDGET, ...((readJson(join(ROOT, "config", "pipeline.json"), {}) || {}).usage_budget || {}) }; }
const pct = (used, cap) => (Number(cap) > 0 ? Math.round((used / cap) * 1000) / 10 : 0);
/** Where the plan's usage stands: { window_pct, week_pct, level: "ok"|"tight"|"stop", limited_until, reason, window, week }.
 *  pct: the larger of the token and cost shares of the estimate (0 when no estimate is set).
 *  stop:  a worker hit a real limit and its reset time has not come (limited_until), or the 5-hour window passed stop_pct
 *         of its estimate (the estimate is 1.5 x the observed peak, so 120% of it is far past anything seen without a limit).
 *         The weekly estimate never stops the loop on its own: a stop there would idle research for days on a guess.
 *  tight: either window at or above tight_pct of its estimate, or a real limit hit inside the last window (recovering).
 *  lines: optional ledger lines (tests); read from data/usage otherwise. */
export function budgetState(now = Date.now(), cfg = budgetConfig(), lines = null) {
  const c = { ...DEFAULT_BUDGET, ...(cfg || {}) }, wh = Math.max(1, Number(c.window_hours) || 5);
  const L = lines || readUsage(now - 7 * 24 * HOUR, now);
  // workers billed to the API in an api_primary window did not use the subscription, so they do not count against its estimate
  const S = L.filter((l) => !(l && l.served === "api"));
  const w = windowUsage(now, wh, S), k = weekUsage(now, S);
  const window_pct = Math.max(pct(w.tokens, c.window_tokens), pct(w.cost, c.window_cost)), week_pct = Math.max(pct(k.tokens, c.week_tokens), pct(k.cost, c.week_cost));
  const hits = limitHits(L.filter((l) => Date.parse(l.at) <= now), Number(c.limit_backoff_minutes) || 60), live = hits.filter((h) => h.until > now).sort((a, b) => b.until - a.until)[0];
  const recent = hits.some((h) => h.at > now - wh * HOUR);
  const tight = Number(c.tight_pct) || 80, stop = Number(c.stop_pct) || 120;
  let level = "ok", reason = "";
  if (live) { level = "stop"; reason = `a worker hit the plan's limit at ${iso(live.at)}: ${live.text}`; }
  else if (window_pct >= stop) { level = "stop"; reason = `5-hour usage at ${window_pct}% of the estimate (stop at ${stop}%)`; }
  else if (window_pct >= tight || week_pct >= tight) { level = "tight"; reason = `usage at ${window_pct}% of the 5-hour and ${week_pct}% of the weekly estimate (tight at ${tight}%)`; }
  else if (recent) { level = "tight"; reason = "recovering from a limit hit inside the last window"; }
  // a stop on the window estimate lasts until enough of the window's oldest usage has rolled out; the loop rechecks every cycle
  return { window_pct, week_pct, level, limited_until: live ? iso(live.until) : null, reason, window: w, week: k };
}
/** Pure: may work that is NOT the pipeline (a code build, a swarm of build agents) start more agents now?
 *  The 5-hour window is shared by everything on the plan. On 2026-11-22 a code-build swarm used all of it and the pipeline
 *  published nothing for 2.5 hours, so usage_budget.pipeline_reserve_pct (35) of the window estimate is kept for the
 *  pipeline: other work may run only while the window stands at or under (100 - reserve)% of the estimate, and not at all
 *  for an hour after the plan refused a pipeline worker (or until the reset time it gave, when that is later).
 *  lines: the pipeline's ledger (data/usage); buildLines: what build work recorded of its own usage with
 *  `node scripts/budget.mjs spent` (same line shape; a local file, never in data/). Build agents that record nothing are
 *  invisible here, which is why the real-limit rule exists.
 *  -> { ok, reason, window_pct, pipeline_pct, build_pct, ceiling_pct, reserve_pct, limited_until, level } */
export function canBuild(now = Date.now(), cfg = budgetConfig(), lines = null, buildLines = []) {
  const c = { ...DEFAULT_BUDGET, ...(cfg || {}) }, wh = Math.max(1, Number(c.window_hours) || 5);
  const r = Number(c.pipeline_reserve_pct), reserve = Math.max(0, Math.min(90, Number.isFinite(r) ? r : 35)), ceiling = 100 - reserve;
  const L = lines || readUsage(now - 7 * 24 * HOUR, now), b = budgetState(now, c, L);
  const bu = sumUsage(buildLines || [], now - wh * HOUR, now);
  const window_pct = Math.max(pct(b.window.tokens + bu.tokens, c.window_tokens), pct(b.window.cost + bu.cost, c.window_cost));
  const build_pct = Math.max(pct(bu.tokens, c.window_tokens), pct(bu.cost, c.window_cost));
  const hits = limitHits(L.filter((l) => Date.parse(l.at) <= now), Number(c.limit_backoff_minutes) || 60);
  const hit = hits.filter((h) => h.until > now || h.at > now - HOUR).sort((x, y) => y.at - x.at)[0];
  const until = hit ? Math.max(hit.until, hit.at + HOUR) : 0;
  let ok = true, reason = `the 5-hour window stands at ${window_pct}% of the estimate (pipeline ${b.window_pct}%, build work ${build_pct}%); build work may run up to ${ceiling}% (${reserve}% is kept for the pipeline)`;
  if (hit) { ok = false; reason = `usage limit reached: the plan refused a pipeline worker at ${iso(hit.at)} (${hit.text}); no build work until ${iso(until)}`; }
  else if (window_pct > ceiling) { ok = false; reason = `the 5-hour window stands at ${window_pct}% of the estimate (pipeline ${b.window_pct}%, build work ${build_pct}%), above the ${ceiling}% that build work may use (${reserve}% is kept for the pipeline)`; }
  return { ok, reason, window_pct, pipeline_pct: b.window_pct, build_pct, ceiling_pct: ceiling, reserve_pct: reserve, limited_until: hit ? iso(until) : null, level: b.level };
}
/** Pure: does the "tight" level cut work? Owner, 2026-11-21: "use whatever it needs"; only the stop level holds work back.
 *  usage_budget.tight_cuts_work (default false) restores the old tight behaviour (fewer workers, tight_skip_jobs wait). */
export const tightCuts = (cfg = budgetConfig()) => !!(cfg && cfg.tight_cuts_work === true);

// ---------- API-key fallback: bill the Anthropic API only while the subscription's usage window is exhausted ----------
// The pipeline runs on the Max subscription (budgetState above). The `claude` CLI uses ANTHROPIC_API_KEY ahead of the
// subscription OAuth, so the normal worker env has NO ANTHROPIC_API_KEY and workers use the subscription. The owner stores
// a fallback key under a NON-standard name, CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY (never ANTHROPIC_API_KEY, which would make
// the API primary). Only when the subscription window is exhausted (a worker hit the plan's real limit; budgetState
// limited_until is live) does scripts/run-job.mjs inject ANTHROPIC_API_KEY=<that key> into a worker, so publishing never
// stalls; when the reset passes a worker runs on the subscription again and the key is dropped. Guards: a monthly USD cap,
// an enable switch, and if the fallback key itself hits a limit the pool parks instead of looping. Owner-approved 2026-11-23.
export const FALLBACK_ENV = "CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY";
export const DEFAULT_FALLBACK = { enabled: true, monthly_usd_cap: 150 };
/** Pure: the fallback dials from usage_budget.api_fallback, with defaults. The env var NAME is fixed (FALLBACK_ENV); the
 *  key VALUE is never read here, never stored in config and never logged. */
export function fallbackConfig(budget = budgetConfig()) {
  const f = (budget && typeof budget.api_fallback === "object" && budget.api_fallback) || {};
  const cap = Number(f.monthly_usd_cap);
  const p = (f.api_primary && typeof f.api_primary === "object" && f.api_primary) || {};
  const t = (v) => (typeof v === "string" && /^\d{4}-\d{2}-\d{2}T/.test(v) && isFinite(Date.parse(v)) ? v : null);
  const from = t(p.from), until = t(p.until);
  return { enabled: f.enabled !== false, monthly_usd_cap: Number.isFinite(cap) && cap >= 0 ? cap : DEFAULT_FALLBACK.monthly_usd_cap, env_var: FALLBACK_ENV,
    api_on_actions: f.api_on_actions === true,
    api_primary: from && until && Date.parse(until) > Date.parse(from) ? { from, until } : null };
}
// ---------- API-primary window (owner, 2026-11-25: "lets test how much it costs to run for 24 hours") ----------
// usage_budget.api_fallback.api_primary { from, until }: between those times every pipeline worker is billed to the API key
// (served "api") instead of the subscription, so the real API cost of running CyberView can be measured
// (`node scripts/budget.mjs api-test`). Outside the window nothing changes. The monthly cap, the enable switch and a limit on
// the key itself still apply; when one of them stops the API, workers run on the subscription as before.
// ---------- API on GitHub Actions (owner, 2026-11-26: "connect them to the API, $200 budget there") ----------
// usage_budget.api_fallback.api_on_actions true + process.env.GITHUB_ACTIONS === "true" bills a worker to the API key
// (served "api"), same as an api_primary window but gated on the runner instead of a clock. Cloud launcher sessions run
// through a proxy that forces subscription billing, so only the .github/workflows/ai-launch.yml runner bills the API for
// real; the split keeps web research on the subscription (cloud) and runs web-independent jobs on Actions (API). The usual
// guards still apply: the enable switch, the monthly cap, and a limit on the key itself all fall back to the subscription.
/** Pure: is the API-primary window open now? */
export function apiPrimaryLive(fb, now = Date.now()) {
  const w = fb && fb.api_primary; if (!w) return false;
  return now >= Date.parse(w.from) && now < Date.parse(w.until);
}
/** Pure: what the API-primary window cost, from the ledger lines served "api" inside it. cost: what the CLI reported
 *  (total_cost_usd), or the PRICES x tokens estimate for a line the CLI gave no cost (unpriced, e.g. a timeout).
 *  per_24h_usd scales the measured hours (first API worker to the window's end or now) to one day.
 *  -> { from, until, first_at, hours, workers, ok, cost_usd, estimate_usd, unpriced, per_24h_usd, by_model, by_job } */
export function apiTestReport(lines, w, now = Date.now(), prices = PRICES) {
  if (!w) return null;
  const a = Date.parse(w.from), z = Date.parse(w.until), b = Math.min(z, now);
  const L = (lines || []).filter((l) => l && l.served === "api" && typeof l.at === "string" && Date.parse(l.at) >= a && Date.parse(l.at) <= z);
  const r2 = (x) => Math.round(x * 100) / 100, by_model = {}, by_job = {};
  let cost = 0, est = 0, ok = 0, unpriced = 0, first = null;
  for (const l of L) {
    const c = l.cost != null && isFinite(Number(l.cost)) ? Number(l.cost) : null, e = estimateCost(l, prices);
    if (c == null) unpriced++;
    const v = c != null ? c : e; cost += v; est += e; if (l.ok) ok++;
    if (!first || l.at < first) first = l.at;
    by_model[l.model || "?"] = r2((by_model[l.model || "?"] || 0) + v); by_job[l.job || "?"] = r2((by_job[l.job || "?"] || 0) + v);
  }
  const start = first ? Math.max(a, Date.parse(first)) : a, hours = Math.max(0, (b - start) / 36e5);
  return { from: w.from, until: w.until, first_at: first, hours: Math.round(hours * 10) / 10, workers: L.length, ok, cost_usd: r2(cost), estimate_usd: r2(est), unpriced,
    per_24h_usd: hours >= 1 ? r2((cost / hours) * 24) : null, by_model, by_job };
}
// API list price per MILLION tokens (input / output), one place. The owner updates these when Anthropic changes prices.
// Cache reads are billed at 0.1x the input rate, cache writes (5-minute) at 1.25x, unless an entry gives its own `read` and
// `write` price. Keyed by the model alias the workers spawn with (config/models.json): sonnet, opus (Opus 4.8), haiku; and by
// the Claude API model ids the matching desks call directly (scripts/lib/claude-api.mjs, config/models.json api_models), with
// their own cache prices: https://platform.claude.com/docs/about-claude/pricing (read 2026-11-29: Sonnet 5.5 $2 / $10, cache
// write $2.50, cache hit $0.10; Haiku 5.5 $0.10 / $0.50, $0.125, $0.01 for prompts up to 100K tokens; Opus 5.5 $4 / $20, $5,
// $0.20). An unknown model is priced as sonnet (never zero).
export const PRICES = { sonnet: { in: 2, out: 10 }, opus: { in: 5, out: 25 }, haiku: { in: 0.1, out: 0.5 },
  "claude-sonnet-5-5": { in: 2, out: 10, write: 2.5, read: 0.1 }, "claude-haiku-5-5": { in: 0.1, out: 0.5, write: 0.125, read: 0.01 }, "claude-opus-5-5": { in: 4, out: 20, write: 5, read: 0.2 } };
const CACHE_READ_MULT = 0.1, CACHE_WRITE_MULT = 1.25;
// The Message Batches API: "a 50 percent discount on both input and output tokens", and the cache multipliers "stack with other
// pricing modifiers such as the Batch API discount" (https://platform.claude.com/docs/about-claude/pricing and
// https://platform.claude.com/docs/en/build-with-claude/prompt-caching, read 2026-11-29). A ledger line of a batch result
// carries `via: "batch"`.
export const BATCH_DISCOUNT = 0.5;
/** Pure: the estimated API-list USD of one ledger line's tokens (PRICES x tokens), for the monthly fallback accrual and the
 *  matching desks' caps. A batch result (`via: "batch"`) is billed at half. */
export function estimateCost(line, prices = PRICES) {
  const p = (prices && prices[String((line && line.model) || "").toLowerCase()]) || (prices && prices.sonnet) || PRICES.sonnet;
  const n = (v) => Number(v) || 0, read = p.read != null ? p.read : p.in * CACHE_READ_MULT, write = p.write != null ? p.write : p.in * CACHE_WRITE_MULT;
  const usd = ((n(line && line.in) * p.in + n(line && line.out) * p.out + n(line && line.cache_read) * read + n(line && line.cache_write) * write) / 1e6) * (line && line.via === "batch" ? BATCH_DISCOUNT : 1);
  return Math.round(usd * 1e4) / 1e4;
}
/** Pure: the estimated API spend this calendar month, from the ledger lines marked served "api-fallback" or "api".
 *  -> { month: "YYYY-MM", usd, workers, last_at }. */
export function fallbackSpend(lines, now = Date.now(), prices = PRICES) {
  const mk = iso(now).slice(0, 7); let usd = 0, workers = 0, last_at = null;
  for (const l of lines || []) {
    if (!l || (l.served !== "api-fallback" && l.served !== "api") || typeof l.at !== "string" || l.at.slice(0, 7) !== mk) continue;
    if (l.job === "library" || MATCH_JOBS.includes(l.job)) continue;   // the Library and the matching desks bill the key on their own terms (librarySpend, matchDecision below)
    workers++; usd += estimateCost(l, prices); if (!last_at || l.at > last_at) last_at = l.at;
  }
  return { month: mk, usd: Math.round(usd * 100) / 100, workers, last_at };
}
// ---------- The Library's own API budget (owner, 2026-11-26: "this needs to go through the api", "cap it at $75 for now").
// config/pipeline.json library.api { enabled, monthly_usd_cap }. The Library desk bills ONLY the API key (never the subscription);
// its spend is counted apart from the pipeline's fallback cap, and at its cap it stops until the next calendar month.
export const DEFAULT_LIBRARY_API = { enabled: true, monthly_usd_cap: 75 };
const capOk = (v) => v !== null && v !== "" && typeof v !== "boolean" && Number.isFinite(Number(v)) && Number(v) >= 0;
/** Pure: the library.api block with defaults; a cap that is not a number >= 0 falls back to the default. `month_caps`
 *  ({ "YYYY-MM": usd }) replaces the cap for that UTC month only (owner, 2026-11-27: $15 more for November, then $75 again). */
export function libraryApiConfig(library = {}, now = Date.now()) {
  const a = (library && typeof library.api === "object" && library.api) || {};
  const base = capOk(a.monthly_usd_cap) ? Number(a.monthly_usd_cap) : DEFAULT_LIBRARY_API.monthly_usd_cap;
  const mc = a.month_caps && typeof a.month_caps === "object" ? a.month_caps[iso(now).slice(0, 7)] : undefined;
  return { enabled: a.enabled !== false, monthly_usd_cap: capOk(mc) ? Number(mc) : base };
}
/** Pure: the Library's API spend this calendar month (UTC), from ledger lines with job "library" served "api". A line's own
 *  cost (what the CLI reported) is used when it has one, else the PRICES x tokens estimate. */
export function librarySpend(lines, now = Date.now(), prices = PRICES) {
  const mk = iso(now).slice(0, 7); let usd = 0, workers = 0, last_at = null;
  for (const l of lines || []) {
    if (!l || l.job !== "library" || l.served !== "api" || typeof l.at !== "string" || l.at.slice(0, 7) !== mk) continue;
    const c = l.cost != null && l.cost !== "" && isFinite(Number(l.cost)) ? Number(l.cost) : estimateCost(l, prices);
    workers++; usd += c; if (!last_at || l.at > last_at) last_at = l.at;
  }
  return { month: mk, usd: Math.round(usd * 100) / 100, workers, last_at };
}
/** Pure decision for a Library call: "api" (bill the key) or "park" (start nothing). Never "subscription". */
export function libraryDecision({ keyPresent = false, enabled = true, monthSpendUsd = 0, cap = DEFAULT_LIBRARY_API.monthly_usd_cap, keyLimited = false } = {}) {
  if (!keyPresent || !enabled || keyLimited) return "park";
  const c = Number(cap); if (isFinite(c) && Number(monthSpendUsd) >= c) return "park";
  return "api";
}
// ---------- The matching desks (owner, 2026-11-28; match schema 13; scripts/match-desk.mjs). They bill ONLY the API key, like the
// Library, and stop early when the key has no credit left or hits its own limit (then a pipeline-alert). Since 2026-11-29
// (owner: "we don't have the budget right now") each desk also has its own monthly cap, config/pipeline.json
// match.api.monthly_usd_cap { job: usd } with match.api.month_caps { "YYYY-MM": { job: usd } } replacing it for one UTC month,
// like the Library's; a desk with no cap set starts nothing. Their spend is counted apart from the pipeline's fallback cap and
// shown per job by `node scripts/budget.mjs status`.
export const MATCH_JOBS = ["match-alias", "match-range", "match-gold"];
/** Pure: does a failed call's text say the API key has no credit left? (Matched only on failed calls, never logged.) */
export const CREDIT_RE = /credit balance is too low|insufficient[_ ]credit|purchase (?:more )?credits|billing[_ ]error/i;
/** Pure: one desk's API settings this month from config/pipeline.json `match`: { enabled, cap, batches }. cap: the month's
 *  entry in month_caps, else monthly_usd_cap, else 0 (start nothing); a value that is not a number >= 0 is ignored. */
export function matchApiConfig(match = {}, job, now = Date.now()) {
  const m = (match && typeof match === "object" && match) || {}, a = (m.api && typeof m.api === "object" && m.api) || {};
  const pick = (o) => (o && typeof o === "object" && capOk(o[job]) ? Number(o[job]) : null);
  const mc = pick(a.month_caps && typeof a.month_caps === "object" ? a.month_caps[iso(now).slice(0, 7)] : null), base = pick(a.monthly_usd_cap);
  return { enabled: m.api_enabled !== false && a.enabled !== false, cap: mc != null ? mc : base != null ? base : 0, batches: a.batches !== false };
}
/** Pure decision for a matching-desk call: "api" (bill the key) or "park" (start nothing). Never "subscription". With a cap
 *  (matchApiConfig), a desk whose spend this month (plus what its submitted batches may still bill) has reached it parks. */
export function matchDecision({ keyPresent = false, enabled = true, keyLimited = false, noCredit = false, monthSpendUsd = 0, cap = Infinity } = {}) {
  if (!(keyPresent && enabled && !keyLimited && !noCredit)) return "park";
  const c = Number(cap); return isFinite(c) && Number(monthSpendUsd) >= c ? "park" : "api";
}
/** Pure: one job's API spend this calendar month (UTC) from ledger lines served "api": the CLI's own cost when the line has one,
 *  else the PRICES x tokens estimate. -> { job, month, usd, calls, tokens, last_at } */
export function jobSpend(lines, job, now = Date.now(), prices = PRICES) {
  const mk = iso(now).slice(0, 7); let usd = 0, calls = 0, tokens = 0, last_at = null;
  for (const l of lines || []) {
    if (!l || l.job !== job || l.served !== "api" || typeof l.at !== "string" || l.at.slice(0, 7) !== mk) continue;
    usd += l.cost != null && l.cost !== "" && isFinite(Number(l.cost)) ? Number(l.cost) : estimateCost(l, prices);
    calls++; tokens += (Number(l.in) || 0) + (Number(l.out) || 0) + (Number(l.cache_read) || 0) + (Number(l.cache_write) || 0);
    if (!last_at || l.at > last_at) last_at = l.at;
  }
  return { job, month: mk, usd: Math.round(usd * 100) / 100, calls, tokens, last_at };
}

/** Pure decision: which credential the pipeline pool should use right now. The subscription stays primary; the API key
 *  bills ONLY while the subscription window is exhausted. Covers every branch:
 *    limited_until not live        -> "subscription" (the window is usable; no key injected)
 *    live, no key or disabled      -> "park"         (exactly the behaviour before this feature: #126 parks)
 *    live, the fallback key itself hit a limit -> "park" (don't loop on an exhausted key)
 *    live, spend has reached the cap           -> "park"
 *    live, key present, enabled, under cap     -> "api-fallback"
 *  Checked first: apiPrimary (the api_primary window is open), key present, enabled, under cap, key not limited -> "api".
 *  limited_until: the subscription's reset time (ISO string or ms), from budgetState().limited_until; null/past = usable. */
export function fallbackDecision({ limited_until = null, now = Date.now(), fallbackKeyPresent = false, enabled = true, monthSpendUsd = 0, cap = DEFAULT_FALLBACK.monthly_usd_cap, fallbackKeyLimited = false, apiPrimary = false } = {}) {
  const until = typeof limited_until === "number" ? limited_until : limited_until ? Date.parse(limited_until) : NaN;
  const capN = Number(cap), underCap = !(isFinite(capN) && Number(monthSpendUsd) >= capN);
  // inside the API-primary window the key bills first; if it cannot (no key, disabled, its own limit, the cap), the rules below apply
  if (apiPrimary && fallbackKeyPresent && enabled && !fallbackKeyLimited && underCap) return "api";
  if (!(isFinite(until) && until > now)) return "subscription";
  if (!fallbackKeyPresent || !enabled) return "park";
  if (fallbackKeyLimited) return "park";
  const c = Number(cap); if (isFinite(c) && Number(monthSpendUsd) >= c) return "park";
  return "api-fallback";
}
/** Pure: a worker on a GitHub Actions runner with no subscription token (ai-launch.yml signs the web-independent jobs in
 *  with the API key alone, owner 2026-11-26) has no subscription to fall back to: where the decision says "subscription"
 *  (key missing, disabled, limited or at its cap) it parks instead of starting a worker that cannot sign in. */
export const actionsServed = (served, { onActions = false, hasSubscription = true } = {}) => (onActions && !hasSubscription && served === "subscription" ? "park" : served);
/** One line for logs and the loop's heartbeat. */
export const budgetLine = (b) => `budget ${b.level}: 5 h ${b.window_pct}%, week ${b.week_pct}%${b.limited_until ? `, limited until ${b.limited_until}` : ""}${b.reason ? ` (${b.reason})` : ""}`;
/** Pure: the highest usage in any rolling `hours` within lines: { tokens, cost, at } (at: the end of that span). */
export function peakUsage(lines, hours) {
  const L = (lines || []).map((l) => ({ t: Date.parse(l.at), tok: (Number(l.in) || 0) + (Number(l.out) || 0) + (Number(l.cache_read) || 0) + (Number(l.cache_write) || 0), cost: Number(l.cost) || 0 })).filter((x) => isFinite(x.t)).sort((a, b) => a.t - b.t);
  const best = { tokens: 0, cost: 0, at: null }; let j = 0, tok = 0, cost = 0;
  for (const x of L) {
    tok += x.tok; cost += x.cost;
    while (L[j].t <= x.t - hours * HOUR) { tok -= L[j].tok; cost -= L[j].cost; j++; }
    if (tok > best.tokens) { best.tokens = tok; best.at = iso(x.t); }
    if (cost > best.cost) best.cost = +cost.toFixed(2);
  }
  return best;
}
// node scripts/lib/usage.mjs   prints the level now and the peaks the estimates in config/pipeline.json usage_budget come from
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const now = Date.now(), L = readUsage(now - 35 * 24 * HOUR, now), b = budgetState(now, budgetConfig(), L.filter((l) => Date.parse(l.at) > now - 7 * 24 * HOUR));
  console.log(budgetLine(b));
  console.log(`last 5 h: ${b.window.runs} worker(s), ${(b.window.tokens / 1e6).toFixed(1)} M tokens, $${b.window.cost}; last 7 days: ${b.week.runs} worker(s), ${(b.week.tokens / 1e6).toFixed(1)} M tokens, $${b.week.cost}`);
  for (const h of [5, 24, 168]) { const p = peakUsage(L, h); console.log(`peak rolling ${h} h (last 35 days): ${(p.tokens / 1e6).toFixed(1)} M tokens (ending ${p.at || "-"}), $${p.cost}`); }
}
