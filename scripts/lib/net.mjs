// Fetch with a time limit, retries with backoff, and a per-source circuit breaker.
// A 429 or 503 with Retry-After is retried after the wait the source asked for (up to MAX_RETRY_AFTER_MS; a longer one ends the
// run and keeps the circuit open until then); e.retryAfterMs carries it to the caller.
// Every request passes the robots gate (lib/robots.mjs): its errors (code robots, robots_wait) are thrown as they are.
// Errors carry a short code: timeout, http_<status>, network (DNS, refused), circuit_open, bad_json; an HTTP error also
// carries the first 4,000 characters of the reply as e.body (so a caller can tell "no key saved" from another refusal).
import { politeFetch, retryAfterMs, RobotsError } from "./robots.mjs";   // robots.txt and Crawl-delay; signed when a key is set
export { retryAfterMs };
const circuits = new Map();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

export class FetchError extends Error {
  constructor(code, message) { super(message || code); this.code = code; }
}

// a 429 or 503 that asks for a longer wait than this is not retried in this run: the circuit stays open until then
export const MAX_RETRY_AFTER_MS = 60e3;

const retriable = (code) => code === "timeout" || code === "network" || /^http_(408|425|429|5\d\d)$/.test(code);

export function circuitOpen(key, threshold = 3, coolMs = 10 * 60e3) {
  const c = circuits.get(key);
  if (c && c.until && Date.now() < c.until) return true;               // the source asked us to wait (Retry-After)
  return !!(c && c.fails >= threshold && Date.now() - c.at < coolMs);
}

// get(url, { as: "json" | "text" | "buffer", range: "bytes=-65536", accept: "application/json", timeoutMs, retries, delayMs, factor, key })
export async function get(url, o = {}) {
  const { as = "json", timeoutMs = 20000, retries = 2, delayMs = 2000, factor = 3, key = new URL(url).host, range = "" } = o;
  if (circuitOpen(key)) throw new FetchError("circuit_open", `${key}: skipped after repeated failures`);
  let wait = delayMs, last, noAccept = false;
  for (let i = 0; i <= retries; i++) {
    try {
      const headers = { "user-agent": "cyberview-feeds/1.0 (+https://cyberview.tools)" };
      if (/^bytes=-?\d+(-\d*)?$/.test(range)) headers.range = range;                   // part of a large file (e.g. the tail of a CSV)
      if (!noAccept && /^[\w.+\/-]+$/.test(o.accept || "")) headers.accept = o.accept;               // a format the server picks by Accept (the MSRC API answers XML otherwise)
      const r = await politeFetch(url, { headers }, { timeoutMs });
      if (!r.ok) { const e = new FetchError(`http_${r.status}`); e.retryAfterMs = r.status === 429 || r.status === 503 ? retryAfterMs(r.headers.get("retry-after")) : 0; try { e.body = (await r.text()).slice(0, 4000); } catch { e.body = null; } throw e; }
      if (as === "buffer") { const b = Buffer.from(await r.arrayBuffer()); circuits.delete(key); return b; }
      const body = await r.text();
      if (as === "text") { circuits.delete(key); return body; }
      try { const j = JSON.parse(body.replace(/^﻿/, "")); circuits.delete(key); return j; }
      catch { throw new FetchError("bad_json"); }
    } catch (e) {
      if (e instanceof RobotsError) throw e;                          // never retried, and no mark against the host's circuit
      last = e instanceof FetchError ? e
        : new FetchError(e && (e.name === "TimeoutError" || e.name === "AbortError") ? "timeout" : "network", (e.cause && e.cause.code) || e.message);
      // 415 is the server's content negotiation: it dislikes the media type we asked for. Ask once more without our accept
      // header (same identifying user-agent, nothing else changed); not a retry, no wait, no escalation, never for another status.
      if (last.code === "http_415" && o.accept && !noAccept) { noAccept = true; i--; continue; }
      if (i === retries || !retriable(last.code)) break;
      // 429/503 with Retry-After: wait what the source asked (never less than our own backoff); a longer wait ends this run
      if (last.retryAfterMs > MAX_RETRY_AFTER_MS) break;
      await sleep(Math.max(wait, last.retryAfterMs || 0)); wait *= factor;
    }
  }
  const c = circuits.get(key) || { fails: 0, at: 0 };
  circuits.set(key, { fails: c.fails + 1, at: Date.now(), ...(last && last.retryAfterMs ? { until: Date.now() + last.retryAfterMs } : {}) });
  throw last;
}

/** The hourly feeds' reader (scripts/feeds.mjs): JSON, null when there is none, a slow retry (60 then 120 seconds, or the
 *  Retry-After) for 429 and 5xx, one quick retry for a connection error. A refusal (401, 403, any other 4xx, robots.txt)
 *  is asked once. fail(message) records why. */
export async function getSlow(url, { label = url, tries = 3, sleep: pause = sleep, fail = () => {} } = {}) {
  for (let i = 0; i < tries; i++) {
    let r;
    try {
      r = await politeFetch(url, { headers: { "user-agent": "cyberview-feeds/1.0 (+https://cyberview.tools)" } }, { timeoutMs: 120000 });
      if (r.ok) return await r.json();
    } catch (e) {
      const code = (e.cause && e.cause.code) || e.message;
      // a connection error (DNS, refused) will not fix itself in two minutes: one quick retry, then give up
      if (e instanceof RobotsError || i >= 1) { fail(`${label}: ${code}`); return null; }
      await pause(5000); continue;
    }
    if (r.status === 404) return null;
    if (r.status !== 429 && r.status < 500) { fail(`${label}: HTTP ${r.status} (not retried)`); return null; }
    const ra = r.status === 429 || r.status === 503 ? retryAfterMs(r.headers.get("retry-after")) : 0;
    if (ra > 120e3) { fail(`${label}: HTTP ${r.status}, asks to wait ${Math.round(ra / 1000)} s`); return null; }
    if (i < tries - 1) await pause(ra || [60000, 120000][i] || 120000);
  }
  fail(`${label}: no answer after ${tries} tries`);
  return null;
}
