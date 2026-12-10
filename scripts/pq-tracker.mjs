// Post-quantum readiness tracker (owner, 2026-12-05), no AI model.
// Run: node scripts/pq-tracker.mjs            test every host in config/pq-tracker.json when the last run is `every_days` old
//      node scripts/pq-tracker.mjs --force    test now
//      node scripts/pq-tracker.mjs status     when it last ran and how many hosts were post-quantum
// (behind a proxy: NODE_USE_ENV_PROXY=1)
//
// Each listed public host is tested on port 443 by Cloudflare Radar's post-quantum TLS test (GET
// /client/v4/radar/post_quantum/tls/support, token RADAR_API_TOKEN with Account > Radar > Read; the same test the Post-quantum
// check app uses through the Worker) and the answers are kept in data/pq/tracker.json:
//   { updated_at, results: { host: { pq, kex, issues, checked_at } | { error, checked_at } }, history: [{ day, pq, tested }] }
// The build publishes it as site/data/pq-tracker.json for the app's Tracker tab. A host that fails keeps its last good
// answer (marked stale); a run with no token, or where every test fails, changes nothing and exits 1 so the pipeline check
// sees it. Heartbeat: status.json last_pq_tracker_at, written only when tests ran.
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { DATA, ROOT, readJson, writeJson, nowIso, writeRunLog, readStatus } from "./lib/store.mjs";
import { cleanHost, shape, RADAR } from "../workers/pq/src/index.mjs";

export const FILE = () => join(DATA, "pq", "tracker.json");
export const CONFIG = () => join(ROOT, "config", "pq-tracker.json");
const HISTORY_MAX = 104;          // two years of weekly points
const CONCURRENCY = 4;

/** Pure: the configured groups with every host cleaned; bad entries dropped and named. */
export function loadGroups(cfg) {
  const problems = [], groups = [];
  for (const g of (cfg && Array.isArray(cfg.groups) ? cfg.groups : [])) {
    if (!g || !/^[a-z0-9-]{1,40}$/.test(g.key || "") || !g.name) { problems.push(`group ${JSON.stringify(g && g.key)}: needs a key and a name`); continue; }
    const hosts = [];
    for (const h of Array.isArray(g.hosts) ? g.hosts : []) {
      const host = cleanHost(h && h.host);
      if (!host || !h.name) { problems.push(`${g.key}: ${JSON.stringify(h)} is not a public host with a name`); continue; }
      hosts.push({ name: String(h.name).slice(0, 80), host });
    }
    groups.push({ key: g.key, name: String(g.name).slice(0, 80), hosts });
  }
  return { groups, problems };
}

/** Pure: is a run due? */
export function due(prev, everyDays, now = Date.now()) {
  const t = Date.parse((prev && prev.updated_at) || 0);
  return !isFinite(t) || now - t >= (everyDays || 7) * 864e5 - 3600e3;   // an hour of slack so a 2-hourly schedule does not slip a day
}

/** Pure: merge this run's answers into the file; a failed host keeps its last good answer, marked stale. */
export function merge(prev, answers, groups, now) {
  const old = (prev && prev.results) || {}, results = {};
  for (const g of groups) for (const { host } of g.hosts) {
    const a = answers[host];
    if (a && !a.error) results[host] = a;
    else if (old[host] && !old[host].error) results[host] = { ...old[host], stale: true };
    else results[host] = { error: (a && a.error) || "not-tested", checked_at: now };
  }
  // an obsolete Kyber draft is not what current browsers get, so it does not count as post-quantum in the share
  const tested = Object.values(results).filter((r) => !r.error), pq = tested.filter((r) => r.pq && !r.draft).length;
  const day = now.slice(0, 10), history = ((prev && prev.history) || []).filter((h) => h.day !== day);
  history.push({ day, pq, tested: tested.length });
  return { updated_at: now, source: "Cloudflare Radar post-quantum TLS test, port 443", groups, results, history: history.slice(-HISTORY_MAX) };
}

/** Pure: the published copy (site/data/pq-tracker.json): only the fields the page shows, with limits. */
export function forSite(d) {
  if (!d || typeof d !== "object" || !Array.isArray(d.groups)) return null;
  const s = (v, n) => String(v == null ? "" : v).slice(0, n);
  const results = {};
  for (const [h, r] of Object.entries(d.results || {})) {
    if (!cleanHost(h) || !r) continue;
    results[h] = r.error ? { error: s(r.error, 30), checked_at: s(r.checked_at, 25) }
      : { pq: r.pq === true && !r.draft, kex: s(r.kex, 60), issues: (r.issues || []).filter((x) => ["hrrFailure", "splitClientHello", "unknownKeyshare"].includes(x)), checked_at: s(r.checked_at, 25), stale: !!r.stale };
  }
  return {
    updated_at: s(d.updated_at, 25), source: s(d.source, 120),
    groups: d.groups.map((g) => ({ key: s(g.key, 40), name: s(g.name, 80), hosts: (g.hosts || []).filter((x) => cleanHost(x.host)).map((x) => ({ name: s(x.name, 80), host: x.host })) })),
    results,
    history: (d.history || []).slice(-HISTORY_MAX).map((h) => ({ day: s(h.day, 10), pq: +h.pq || 0, tested: +h.tested || 0 })),
  };
}

async function test(host, token) {
  for (let attempt = 0; attempt < 2; attempt++) {
    try {
      const ac = new AbortController(), t = setTimeout(() => ac.abort(), 30000);
      const r = await fetch(RADAR + "?host=" + encodeURIComponent(host), { headers: { authorization: "Bearer " + token, accept: "application/json" }, signal: ac.signal }).finally(() => clearTimeout(t));
      if (r.status === 429) { await new Promise((ok) => setTimeout(ok, 60000)); continue; }
      const out = shape(host, await r.json().catch(() => null), new Date(), 443);
      if (out) { delete out.host; return out; }
      return { error: "unreachable", checked_at: nowIso() };
    } catch { if (attempt) return { error: "unreachable", checked_at: nowIso() }; }
  }
  return { error: "busy", checked_at: nowIso() };
}

async function main(args) {
  const prev = readJson(FILE(), null), cfg = readJson(CONFIG(), {});
  if (args[0] === "status") {
    const h = prev && prev.history && prev.history[prev.history.length - 1];
    console.log(prev ? `pq-tracker: last run ${prev.updated_at}; ${h ? `${h.pq} of ${h.tested} hosts post-quantum` : "no history"}` : "pq-tracker: never run");
    return 0;
  }
  const { groups, problems } = loadGroups(cfg);
  if (problems.length) console.warn("pq-tracker: config problems, those entries left out:\n- " + problems.join("\n- "));
  if (!args.includes("--force") && !due(prev, cfg.every_days)) { console.log(`pq-tracker: not due (last run ${prev.updated_at})`); return 0; }
  const token = process.env.RADAR_API_TOKEN;
  if (!token) { console.log("::warning::RADAR_API_TOKEN is not set; the post-quantum tracker did not run."); return 1; }
  const hosts = [...new Set(groups.flatMap((g) => g.hosts.map((x) => x.host)))], answers = {};
  const started = nowIso();
  for (let i = 0; i < hosts.length; i += CONCURRENCY) {
    await Promise.all(hosts.slice(i, i + CONCURRENCY).map(async (h) => { answers[h] = await test(h, token); }));
  }
  const ok = Object.values(answers).filter((a) => !a.error).length;
  if (!ok) { console.log(`::warning::pq-tracker: all ${hosts.length} tests failed; the last results are kept.`); writeRunLog("pq-tracker", { started_at: started, finished_at: nowIso(), tested: 0, failed: hosts.length }); return 1; }
  const now = nowIso(), out = merge(prev, answers, groups, now);
  writeJson(FILE(), out);
  const st = readStatus(); st.last_pq_tracker_at = now; writeJson(join(DATA, "status.json"), st);
  const last = out.history[out.history.length - 1];
  writeRunLog("pq-tracker", { started_at: started, finished_at: nowIso(), tested: ok, failed: hosts.length - ok, pq: last.pq });
  console.log(`pq-tracker: ${last.pq} of ${last.tested} hosts post-quantum; ${hosts.length - ok} test(s) failed and kept their last answer`);
  return 0;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(await main(process.argv.slice(2)));
