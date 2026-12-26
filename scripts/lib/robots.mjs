// robots.txt for the no-AI collectors, on every run (RFC 9309; docs/bot-auth.md). One implementation: the parsing and
// matching feed-check.mjs and ics.mjs use, and the gate every collector request passes (politeFetch).
//   2xx                obeyed, for CyberView's token (a group naming "cyberview...") AND for "*"; Crawl-delay spaces the host
//   404, 410, other 4xx  no restrictions
//   401, 403           config/pipeline.json robots.on_refused. "report" (default): requests go on, as RFC 9309 allows, and
//                      the host is reported "refused, not enforced". "enforce": nothing on the host is asked
//   429, 5xx, no reply the last good copy, else (not after a 429) one second try, else the host is skipped for this run
// robots.txt gets the patience a feed gets (fetchFeed, scripts/collect.mjs): 20 seconds, and a second try 5 seconds later.
// With 10 seconds and one try, slow sites failed here and never reached their feed (106 feeds, 25-26 December 2026).
// An answer is kept 24 hours in cache/robots.json (not committed: the workflows carry it in the GitHub Actions cache).
// A 429 or 503 with Retry-After holds that host for the wait it asked. A fault in this module never stops a collection:
// it is logged once and the request goes out as before (fail open).
import { readFileSync, writeFileSync, renameSync, mkdirSync, existsSync } from "node:fs";
import { basename, dirname, join, resolve } from "node:path";
import { botFetch } from "./bot-auth.mjs";
import { DATA, ROOT, readStatus, writeJson } from "./store.mjs";

export const TTL_MS = 24 * 36e5, BUDGET_MS = 5 * 60e3, ROBOTS_TIMEOUT_MS = 20e3, ROBOTS_RETRY_MS = 5e3;
const MAX_BYTES = 500 * 1024, KEEP_MS = 14 * 864e5, DEFAULT_UA = "cyberview-collector/1.0 (+https://cyberview.tools)";
const ours = (agent) => agent.startsWith("cyberview");

/** Pure: a Retry-After header (delay-seconds or an HTTP date) in milliseconds from now; 0 when absent or unreadable. */
export function retryAfterMs(v, now = Date.now()) {
  const s = String(v == null ? "" : v).trim();
  if (!s) return 0;
  if (/^\d+$/.test(s)) return Number(s) * 1000;
  const t = Date.parse(s);
  return isFinite(t) ? Math.max(0, t - now) : 0;
}

/** Pure: robots.txt -> [{ agents, rules: [{allow, path}], delay (seconds) }]. */
export function parseRobots(txt) {
  const groups = []; let cur = null, lastWasAgent = false;
  for (const raw of String(txt || "").replace(/^\uFEFF/, "").split(/\r\n|\r|\n/)) {
    const m = raw.replace(/#.*/, "").trim().match(/^([A-Za-z-]+)\s*:\s*(.*)$/);
    if (!m) continue;
    const k = m[1].toLowerCase(), v = m[2].trim();
    if (k === "user-agent") {
      if (!lastWasAgent) { cur = { agents: [], rules: [], delay: 0 }; groups.push(cur); }
      cur.agents.push(v.toLowerCase()); lastWasAgent = true;
    } else if (k === "allow" || k === "disallow" || k === "crawl-delay") {   // other records (Sitemap ...) do not end a group
      lastWasAgent = false;
      if (!cur) continue;
      if (k !== "crawl-delay") cur.rules.push({ allow: k === "allow", path: v });
      else if (/^\d+(\.\d+)?$/.test(v)) cur.delay = Math.max(cur.delay, Number(v));
    }
  }
  return groups;
}

/** Pure: the groups that name the reader (isMine), else the "*" groups, combined. */
export function selectGroup(groups, isMine) {
  const named = groups.filter((g) => g.agents.some((a) => a && a !== "*" && isMine(a)));
  const use = named.length ? named : groups.filter((g) => g.agents.includes("*"));
  return { rules: use.flatMap((g) => g.rules), delay: Math.max(0, ...use.map((g) => g.delay || 0)) };
}

/** Pure: robots.txt rules for one user-agent. [{allow, path}] */
export function robotsRules(txt, agent) {
  const a = String(agent).toLowerCase();
  return selectGroup(parseRobots(txt), (x) => a.includes(x) || x.includes(a)).rules;
}

// both sides percent-encoded the same way, so a rule written in raw UTF-8 matches the address as it is sent
const norm = (s) => String(s).replace(/[^\x21-\x7e]+/g, (x) => [...Buffer.from(x)].map((b) => "%" + b.toString(16).padStart(2, "0")).join(""))
  .replace(/%[0-9a-f]{2}/gi, (x) => x.toUpperCase());

// "*" is any run of characters, a final "$" the end of the path. No regular expression: the pattern is a stranger's text.
function matches(pattern, path) {
  const anchored = pattern.endsWith("$"), parts = (anchored ? pattern.slice(0, -1) : pattern).split("*");
  if (!path.startsWith(parts[0])) return false;
  let at = parts[0].length;
  if (parts.length === 1) return !anchored || at === path.length;
  for (let i = 1; i < parts.length; i++) {
    const p = parts[i];
    if (anchored && i === parts.length - 1) return path.length - p.length >= at && path.endsWith(p);
    const j = path.indexOf(p, at);
    if (j < 0) return false;
    at = j + p.length;
  }
  return true;
}

/** Pure: is `path` allowed by these rules? Longest match wins; Allow wins a tie; an empty Disallow allows everything. */
export function robotsAllows(rules, path) {
  const at = norm(path);
  let best = null, len = 0;
  for (const r of rules) {
    if (!r.path) continue;
    const p = norm(r.path);
    if (matches(p, at) && (!best || p.length > len || (p.length === len && r.allow))) { best = r; len = p.length; }
  }
  return !best || best.allow;
}

/** code "robots": robots.txt keeps this request out. code "robots_wait": Crawl-delay or Retry-After puts it off to the
 *  next run. Neither is ever retried within a run. */
export class RobotsError extends Error {
  constructor(code, message) { super(message); this.name = "RobotsError"; this.code = code; this.final = true; }
}

const isRun = () => !!process.argv[1] && dirname(resolve(process.argv[1])) === join(ROOT, "scripts") && !process.argv.includes("--test");
const relevant = (groups) => groups.filter((g) => g.agents.some((a) => a === "*" || ours(a)))
  .map((g) => ({ agents: g.agents.filter((a) => a === "*" || ours(a)), rules: g.rules.slice(0, 2000).map((r) => ({ allow: r.allow, path: r.path.slice(0, 500) })), delay: g.delay }));

/** The dial config/pipeline.json robots.on_refused: "enforce" or (anything else, or no file) "report". */
export function onRefusedDial(path = join(ROOT, "config", "pipeline.json")) {
  try { return JSON.parse(readFileSync(path, "utf8")).robots.on_refused === "enforce" ? "enforce" : "report"; } catch { return "report"; }
}

/** A gate with its own cache and pacing. file: where answers are kept between runs ("" = this process only). */
export function createGate({ fetchImpl, file = "", now = Date.now, sleep = (ms) => new Promise((r) => setTimeout(r, ms)), log = console.warn, budgetMs = BUDGET_MS, onRefused = "report" } = {}) {
  let refusedMode = onRefused;
  const cache = new Map(), asked = new Map(), next = new Map();
  const stats = { hosts: new Set(), excluded: new Map(), unenforced: new Map(), waiting: new Map() };
  let loaded = false, dirty = 0, savedAt = 0, deadline = 0, warned = false;

  const failOpen = (e) => {
    if (warned) return;
    warned = true;
    log(`robots: the check itself failed, requests go out as before: ${String((e && e.message) || e).slice(0, 160)}`);
  };
  const readFile = () => { try { const o = JSON.parse(readFileSync(file, "utf8")); return Object.entries(o.hosts || {}).filter(([, v]) => v && isFinite(v.t)); } catch { return []; } };
  function load() { if (loaded) return; loaded = true; if (file) for (const [k, v] of readFile()) cache.set(k, v); }
  function save() {
    if (!file || !dirty) return;
    try {
      for (const [k, v] of readFile()) if (!cache.has(k) || cache.get(k).t < v.t) cache.set(k, v);   // another collector's answers
      const hosts = Object.fromEntries([...cache].filter(([, v]) => now() - v.t < KEEP_MS).sort(([a], [b]) => (a < b ? -1 : 1)));
      mkdirSync(dirname(file), { recursive: true });
      writeFileSync(`${file}.tmp-${process.pid}`, JSON.stringify({ hosts }));
      renameSync(`${file}.tmp-${process.pid}`, file);
      dirty = 0; savedAt = now();
    } catch (e) { failOpen(e); }
  }

  // one request for robots.txt: { v } the answer to keep, or { why, wait } when it could not be read (wait: ms before a
  // second try may go out; -1, never: the host asked for time)
  async function ask(origin, ua) {
    let r, text = "";
    try {
      r = await botFetch(`${origin}/robots.txt`, { headers: { "user-agent": ua, accept: "text/plain, */*;q=0.5" }, signal: AbortSignal.timeout(ROBOTS_TIMEOUT_MS) }, { fetchImpl });
      if (r.ok) text = (await r.text()).slice(0, MAX_BYTES);
    } catch (e) { return { why: String((e && e.cause && e.cause.code) || (e && e.name) || "no reply").slice(0, 40), wait: ROBOTS_RETRY_MS }; }
    if (r.ok) return { v: { s: "ok", g: relevant(parseRobots(text)) } };
    if (r.status === 401 || r.status === 403) return { v: { s: "refused", code: r.status } };
    if (r.status >= 400 && r.status < 500 && r.status !== 429) return { v: { s: "none" } };
    const ra = retryAfterMs(r.headers && r.headers.get && r.headers.get("retry-after"));
    return { why: `HTTP ${r.status}`, wait: r.status === 429 || ra > 60e3 ? -1 : Math.max(ROBOTS_RETRY_MS, ra) };
  }
  async function read(origin, ua) {
    const good = cache.get(origin);
    let a = await ask(origin, ua);
    if (!a.v && !good && a.wait >= 0) { await sleep(a.wait); a = await ask(origin, ua); }
    if (!a.v) return good || { s: "unreachable", why: a.why };
    const v = a.v;
    v.t = now(); cache.set(origin, v);
    // robots.txt was itself a request: where a Crawl-delay is stated, the next one waits it out too
    const delay = v.s === "ok" ? Math.max(selectGroup(v.g, ours).delay, selectGroup(v.g, () => false).delay) * 1000 : 0;
    if (delay) { const h = new URL(origin).host; next.set(h, Math.max(next.get(h) || 0, now() + delay)); }
    if (++dirty >= 50 || now() - savedAt > 15e3) save();
    return v;
  }
  function entry(origin, ua) {
    load();
    const have = cache.get(origin);
    if (have && now() - have.t < TTL_MS) return have;
    if (!asked.has(origin)) asked.set(origin, read(origin, ua));      // read once per run, whatever it answers
    return asked.get(origin);
  }
  function exclude(host, why) {
    stats.excluded.set(host, why);
    throw new RobotsError("robots", why);
  }

  return {
    /** Call before every request: resolves when it may be sent, throws RobotsError when it may not. */
    async before(url, ua = DEFAULT_UA) {
      try {
        const u = new URL(url);
        if (!/^https?:$/.test(u.protocol) || u.pathname === "/robots.txt") return;
        const host = u.host;
        if (!deadline) deadline = now() + budgetMs;
        const e = await entry(u.origin, ua || DEFAULT_UA);
        stats.hosts.add(host);
        if (e.s === "refused") {
          if (refusedMode === "enforce") exclude(host, `${host} refuses automated readers (robots.txt answers ${e.code})`);
          stats.unenforced.set(host, `robots.txt refused, not enforced: ${host} answers ${e.code}`);
        }
        if (e.s === "unreachable") exclude(host, `${host}/robots.txt could not be read (${e.why})`);
        let delay = 0;
        if (e.s === "ok") {
          const mine = selectGroup(e.g, ours), all = selectGroup(e.g, () => false), path = u.pathname + u.search;
          // the reason never carries the query: an address can hold a key
          if (!robotsAllows(mine.rules, path) || !robotsAllows(all.rules, path)) exclude(host, `robots.txt disallows ${u.pathname.slice(0, 80)} on ${host}`);
          delay = Math.max(mine.delay, all.delay) * 1000;
        }
        const free = next.get(host) || 0;
        if (!delay && free <= now()) return;
        const at = Math.max(now(), free);
        if (at > now() && at > deadline) {
          const w = stats.waiting.get(host) || { n: 0 };
          stats.waiting.set(host, { n: w.n + 1, delay_s: Math.round(delay / 1000) });
          throw new RobotsError("robots_wait", `waits for the next run: ${host} asks for more time between requests`);
        }
        next.set(host, at + delay);
        if (at > now()) await sleep(at - now());
      } catch (e) { if (e instanceof RobotsError) throw e; failOpen(e); }
    },
    /** A host asked for a pause (Retry-After). */
    hold(url, ms) { try { const h = new URL(url).host; if (ms > 0) next.set(h, Math.max(next.get(h) || 0, now() + ms)); } catch (e) { failOpen(e); } },
    /** The run's time budget: a wait that would end after it is left to the next run. */
    setBudget(ms) { if (ms > 0) deadline = now() + ms; },
    /** A collector that has always skipped refused hosts keeps doing so, whatever the dial says (ics.mjs). */
    enforceRefused() { refusedMode = "enforce"; },
    save,
    stats,
    onFile: () => cache.size,
  };
}

/** Pure: data/status.json's `robots` block after a run of `job`; null when nothing about it changed. Two lists:
 *  `excluded` (not asked) and `refused_not_enforced` (robots.txt answered 401 or 403; asked all the same). */
export function statusBlock(prev, job, stats, onFile, today) {
  const merge = (old, now) => {
    const was = old || {}, kept = {};
    for (const [host, v] of Object.entries(was)) {
      if (v.job === job && stats.hosts.has(host) && !now.has(host)) continue;                    // no longer so
      if (Date.parse(today) - Date.parse(v.seen) <= 8 * 864e5) kept[host] = v;
    }
    for (const [host, why] of now) kept[host] = { why: why.slice(0, 100), job, since: (was[host] && was[host].since) || today, seen: today };
    const hosts = Object.keys(kept).sort();
    return { n: hosts.length, list: Object.fromEntries(hosts.slice(0, 1000).map((h) => [h, kept[h]])) };
  };
  const out = merge(prev && prev.excluded, stats.excluded), soft = merge(prev && prev.refused_not_enforced, stats.unenforced || new Map());
  const waiting = [...new Set([...((prev && prev.waiting) || []).filter((w) => !w.startsWith(`${job}: `)), ...[...stats.waiting].map(([h, w]) => `${job}: ${h} (${w.n})`)])].sort().slice(0, 40);
  const block = { excluded_hosts: out.n, refused_not_enforced_hosts: soft.n, hosts_on_file: Math.max(onFile, (prev && prev.hosts_on_file) || 0), excluded: out.list, refused_not_enforced: soft.list, waiting };
  return JSON.stringify(block) === JSON.stringify(prev || null) ? null : block;
}

function report(gate) {
  gate.save();
  const { stats } = gate;
  if (!stats.hosts.size) return;
  const job = basename(process.argv[1], ".mjs");
  if (stats.excluded.size) console.error(`robots: ${stats.excluded.size} of ${stats.hosts.size} host(s) kept out this run: ${[...stats.excluded.values()].slice(0, 25).join("; ")}${stats.excluded.size > 25 ? "; ..." : ""}`);
  if (stats.unenforced.size) console.error(`robots: ${stats.unenforced.size} host(s) robots.txt refused, not enforced: ${[...stats.unenforced.keys()].slice(0, 25).join(", ")}${stats.unenforced.size > 25 ? ", ..." : ""}`);
  if (stats.waiting.size) console.error(`robots: requests left for the next run (Crawl-delay or Retry-After): ${[...stats.waiting].map(([h, w]) => `${h} ${w.n}`).join(", ")}`);
  if (!existsSync(join(DATA, "status.json"))) return;
  const st = readStatus(), block = statusBlock(st.robots, job, stats, gate.onFile(), new Date().toISOString().slice(0, 10));
  if (block) { st.robots = block; writeJson(join(DATA, "status.json"), st); }
}

let shared = null;
/** This process's gate. A real run (node scripts/x.mjs) keeps the cache on disk and reports into data/status.json. */
export function defaultGate() {
  if (shared) return shared;
  const run = isRun();
  shared = createGate({ onRefused: onRefusedDial(), file: process.env.ROBOTS_CACHE || (run ? join(ROOT, "cache", "robots.json") : "") });
  if (run) process.on("exit", () => { try { report(shared); } catch (e) { console.warn(`robots: the run's report could not be written: ${String((e && e.message) || e).slice(0, 160)}`); } });
  return shared;
}
/** For tests: put a gate in place of this process's own (null forgets it). */
export const useGate = (gate) => { shared = gate; };

const headerOf = (h, name) => !h ? "" : typeof h.get === "function" ? h.get(name) || "" : h[name] || "";

/** botFetch() behind the gate, redirects included: each hop is checked. o.timeoutMs starts the clock after any wait, so a
 *  Crawl-delay never eats a request's own time limit. */
export async function politeFetch(url, init = {}, o = {}) {
  const gate = o.gate || defaultGate(), ua = headerOf(init.headers, "user-agent");
  let last = String(url);
  const r = await botFetch(url, init, { ...o, beforeHop: (at) => { last = at; return gate.before(at, ua); } });
  if (r && (r.status === 429 || r.status === 503)) gate.hold(last, retryAfterMs(r.headers && r.headers.get && r.headers.get("retry-after")));
  return r;
}
