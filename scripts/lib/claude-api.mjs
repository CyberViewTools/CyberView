// The direct Claude API client of the matching desks (scripts/match-desk.mjs; owner 2026-11-29: "we can do this for way cheaper").
// Before this, every desk call went through `claude -p` (scripts/lib/oneshot.mjs) and billed about 4,700 input tokens per call
// as cache writes, most of them the CLI's own prompt. Here a call is one Messages API request from Node's fetch: one turn, no
// tools (none are sent, so a page that says "run this" has nothing to run), the role's fixed rules as a cached system block,
// and the call's data (between per-call nonce markers, scripts/lib/match-prompts.mjs) as the user turn.
//   - The key is CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY, read here and sent only to api.anthropic.com as x-api-key; it is never
//     logged or printed. ANTHROPIC_WORKSPACE_ID, when set, is sent as the anthropic-workspace-id header (as library.yml and
//     ai-job.yml do through ANTHROPIC_CUSTOM_HEADERS: a key that belongs to no workspace is refused without it).
//   - Replies are never logged: a usage-ledger line holds the role, model, real token counts (input, output, cache read, cache
//     write), the estimated cost, `served: "api"` and a short error code; `last` is always "".
//   - The Message Batches API (half price) is used through createBatch / getBatch / batchResults; the desks keep the state.
// What this relies on (read 2026-11-29):
//   https://platform.claude.com/docs/en/build-with-claude/prompt-caching: cache_control {type: "ephemeral"} on a system block;
//     the cache order is tools, system, messages; the minimum cacheable length is 512 tokens for Opus 5.5, Sonnet 5.5 and
//     Haiku 5.5 and a shorter prompt is processed without caching and without an error; usage.cache_creation_input_tokens,
//     usage.cache_read_input_tokens, and input_tokens = the uncached tokens after the last breakpoint; the cache multipliers
//     stack with the Batch API discount.
//   https://platform.claude.com/docs/en/build-with-claude/batch-processing: POST /v1/messages/batches with
//     {requests: [{custom_id, params}]}, custom_id ^[a-zA-Z0-9_-]{1,64}$, at most 100,000 requests or 256 MB; processing_status
//     in_progress | canceling | ended; results at results_url as JSONL, one {custom_id, result: {type: succeeded | errored |
//     canceled | expired, message | error}} per line, in any order (match by custom_id); errored, canceled and expired
//     requests are not billed; results are kept 29 days; most batches end within an hour, all within 24 hours.
//   https://platform.claude.com/docs/en/api/errors: 400 invalid_request_error (also an organisation or workspace spend limit),
//     402 billing_error, 429 rate_limit_error (details.error_code enforced_spend_limit_reached for the monthly spend cap),
//     500 api_error (retry unless x-should-retry is false), 529 overloaded_error; errors are {type: "error", error: {type,
//     message}, request_id}.
//   https://platform.claude.com/docs/en/build-with-claude/thinking: on the 5.5 models thinking is adaptive when no `thinking`
//     field is sent, and its tokens are billed as output; nothing is sent here, so the model behaves as it did through the CLI.
//   https://platform.claude.com/docs/en/about-claude/models.md: the API ids claude-sonnet-5-5, claude-haiku-5-5, claude-opus-5-5.
import { estimateCost, CREDIT_RE, LIMIT_RE } from "./usage.mjs";

export const API = "https://api.anthropic.com", API_VERSION = "2023-06-01";
export const KEY_ENV = "CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY", WORKSPACE_ENV = "ANTHROPIC_WORKSPACE_ID";
// a reply is a JSON object of at most a few thousand tokens; the cap leaves room for adaptive thinking, which counts toward it
export const MAX_TOKENS = 16000;
// the same strings the CLI path records (scripts/lib/oneshot.mjs): limitHits and the desks read them
export const LIMIT_CODE = "usage limit reached", CREDIT_CODE = "no-credit";

/** The first balanced {...} in the text that parses as an object (string-aware), else null. */
export function firstJsonObject(s) {
  s = String(s == null ? "" : s);
  for (let i = s.indexOf("{"); i >= 0; i = s.indexOf("{", i + 1)) {
    let depth = 0, inStr = false, esc = false;
    for (let j = i; j < s.length; j++) {
      const c = s[j];
      if (inStr) { if (esc) esc = false; else if (c === "\\") esc = true; else if (c === '"') inStr = false; continue; }
      if (c === '"') inStr = true; else if (c === "{") depth++;
      else if (c === "}" && --depth === 0) { try { const o = JSON.parse(s.slice(i, j + 1)); if (o && typeof o === "object" && !Array.isArray(o)) return o; } catch {} break; }
    }
  }
  return null;
}

/** Pure: the Claude API model id of a role's model. config/models.json `api_models` maps the aliases the roles use (sonnet,
 *  haiku, opus) to ids; an id ("claude-...") passes through. Throws for an alias with no id (a desk never guesses a model). */
export function apiModel(model, models = {}) {
  const m = String(model || "");
  if (/^claude-[a-z0-9-]+$/.test(m)) return m;
  const id = ((models && models.api_models) || {})[m];
  if (!id) throw new Error(`claude-api: no API model id for "${m}" (config/models.json api_models)`);
  return id;
}
/** Pure: the request headers, or null when the key is not set. The key value is only ever put here. */
export function headersFor(env = process.env) {
  const key = env && env[KEY_ENV];
  if (!key) return null;
  const h = { "x-api-key": String(key), "anthropic-version": API_VERSION, "content-type": "application/json" }, ws = String((env && env[WORKSPACE_ENV]) || "").trim();
  if (ws && /^[A-Za-z0-9_-]{1,128}$/.test(ws)) h["anthropic-workspace-id"] = ws;
  return h;
}
/** Pure: the Messages API params for one call. prompt: { system, user } (scripts/lib/match-prompts.mjs splitPrompt), or a
 *  plain string (all of it the user turn). The system block carries the cache breakpoint: the role's fixed rules are the
 *  same on every call of that role, the data after them is not. No tools, no tool_choice: one turn, nothing to call. */
export function messageParams(model, prompt, { maxTokens = MAX_TOKENS } = {}) {
  const system = prompt && typeof prompt === "object" && typeof prompt.system === "string" ? prompt.system : "";
  const user = prompt && typeof prompt === "object" && typeof prompt.user === "string" ? prompt.user : String(prompt == null ? "" : prompt);
  return { model, max_tokens: maxTokens, ...(system ? { system: [{ type: "text", text: system, cache_control: { type: "ephemeral" } }] } : {}), messages: [{ role: "user", content: user }] };
}
/** Pure: the JSON object in a Messages API reply (its text blocks; thinking blocks are skipped), else null. */
export function replyJson(message) {
  if (!message || typeof message !== "object" || !Array.isArray(message.content)) return null;
  return firstJsonObject(message.content.filter((b) => b && b.type === "text").map((b) => String(b.text || "")).join(""));
}
/** Pure: what an error response means. -> { code, credit, limit, retry }. Never returns the message text. */
export function errorCode(status, body) {
  const e = (body && body.error && typeof body.error === "object" && body.error) || {}, t = String(e.type || ""), msg = String(e.message || ""), ec = String(((e.details || {}).error_code) || "");
  const credit = status === 402 || t === "billing_error" || CREDIT_RE.test(msg);
  const limit = !credit && (status === 429 || t === "rate_limit_error" || ec === "enforced_spend_limit_reached" || (status === 400 && /spend limit|usage limit/i.test(msg)) || (t === "invalid_request_error" && LIMIT_RE.test(msg) && /limit/i.test(msg) && /usage|spend|rate/i.test(msg)));
  const retry = !credit && !limit && ([500, 502, 503, 504, 529].includes(status) || ["api_error", "overloaded_error", "timeout_error"].includes(t));
  const code = credit ? CREDIT_CODE : limit ? LIMIT_CODE : t === "overloaded_error" || status === 529 ? "overloaded" : retry ? "api-error"
    : status === 401 ? "auth" : status === 403 ? "permission" : status === 413 ? "too-large" : status === 400 ? "bad-request" : status ? `http-${status}` : "api-error";
  return { code, credit, limit, retry };
}
const iso = (t) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z");
/** Pure: the usage-ledger line of one call or one batch result: the same fields as every worker line (scripts/run-job.mjs
 *  ledgerLine), the real token counts, the cost estimated from PRICES (the API reports none; a batch result at half price),
 *  served "api", `via` "messages" or "batch", and a short error code. Never the prompt, never the reply. */
export function usageLine({ at = Date.now(), job, role, batch = "", model, ms = null, ok = false, usage = {}, error = null, limitUntil = null, via = "messages" }) {
  const u = usage || {}, n = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
  const l = { at: iso(at), job, role, batch: batch == null ? null : String(batch).slice(0, 80), model, ms, ok: !!ok, turns: 1, cost: 0, in: n(u.input_tokens), out: n(u.output_tokens),
    cache_read: n(u.cache_read_input_tokens), cache_write: n(u.cache_creation_input_tokens), error: error || null, served: "api", via, last: "" };
  if (error === LIMIT_CODE) { l.limit = true; if (limitUntil) l.limit_until = limitUntil; }
  l.cost = estimateCost(l);
  return l;
}
/** Pure: the reset time a 429's retry-after header gives (seconds or an HTTP date), as ISO, else null. */
export function retryAfterIso(h, now = Date.now()) {
  const v = String(h == null ? "" : h).trim(); if (!v) return null;
  const s = /^\d+$/.test(v) ? now + Number(v) * 1000 : Date.parse(v);
  return isFinite(s) && s > now && s - now <= 8 * 864e5 ? iso(s) : null;
}
const hdr = (res, k) => { try { return res && res.headers && typeof res.headers.get === "function" ? res.headers.get(k) : null; } catch { return null; } };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));

/** One Messages API call. -> { ok, json, limit, credit, error, park, note, usage }, the shape oneShot returns: ok = a JSON object came
 *  back; error = the call itself failed (not "the reply was unusable"); limit / credit = the key's own limit or no credit (the
 *  desks stop on them); park = nothing was sent (no key). Writes one usage-ledger line through `record` (never when parked).
 *  o: { job, batch (a label for the ledger), model (alias or id), models (config/models.json), timeoutMs, fetch, env, record,
 *  retries (5xx, 529 and network errors, with x-should-retry honoured), sleep, now }. */
export async function callMessages(role, prompt, o = {}) {
  const { job = "", batch = "", models = {}, timeoutMs = 240000, fetch: f = globalThis.fetch, env = process.env, record = () => {}, retries = 2, sleep = wait, now = Date.now } = o;
  const h = headersFor(env);
  if (!h) return { ok: false, json: null, limit: false, credit: false, error: false, park: true, note: `not started: the matching desks bill only the API and the key (${KEY_ENV}) is not set here` };
  const model = apiModel(o.model, models), body = JSON.stringify(messageParams(model, prompt)), t0 = now();
  let res = null, data = null, status = 0, attempt = 0, ec = null;
  for (;;) {
    res = null; data = null; status = 0;
    try { res = await f(`${API}/v1/messages`, { method: "POST", headers: h, body, signal: AbortSignal.timeout(Math.max(1000, timeoutMs)) }); status = Number(res.status) || 0; try { data = await res.json(); } catch { data = null; } }
    catch (e) { ec = { code: e && e.name === "TimeoutError" ? "timeout" : "network", credit: false, limit: false, retry: !(e && e.name === "TimeoutError") }; }
    if (status === 200 && data && data.type === "message") { ec = null; break; }
    if (status) ec = errorCode(status, data);
    if (ec.retry && attempt < retries && String(hdr(res, "x-should-retry")) !== "false") { attempt++; await sleep(1000 * 2 ** attempt); continue; }
    break;
  }
  const json = ec ? null : replyJson(data), code = ec ? ec.code : json ? null : "no-json";
  record(usageLine({ at: now(), job, role, batch, model, ms: now() - t0, ok: !!json, usage: data && data.usage, error: code, limitUntil: ec && ec.limit ? retryAfterIso(hdr(res, "retry-after"), now()) : null }));
  return { ok: !!json, json, limit: !!(ec && ec.limit), credit: !!(ec && ec.credit), error: !!(ec && !ec.limit && !ec.credit), park: false, usage: (data && data.usage) || {} };
}

/* ---------------- the Message Batches API ---------------- */
export const CUSTOM_ID = /^[a-zA-Z0-9_-]{1,64}$/, BATCH_MAX_REQUESTS = 100000, BATCH_MAX_BYTES = 256 * 1024 * 1024;
const apiUrl = (u) => { try { const x = new URL(u); return x.protocol === "https:" && x.hostname === "api.anthropic.com"; } catch { return false; } };
async function apiJson(path, { method = "GET", body = null, fetch: f = globalThis.fetch, env = process.env, timeoutMs = 120000 } = {}) {
  const h = headersFor(env); if (!h) return { ok: false, park: true, code: "no-key" };
  const url = /^https:/.test(path) ? path : `${API}${path}`;
  if (!apiUrl(url)) return { ok: false, code: "not-api-host" };   // the key goes to api.anthropic.com only, whatever a response says
  try {
    const res = await f(url, { method, headers: h, ...(body != null ? { body } : {}), signal: AbortSignal.timeout(timeoutMs) });
    const status = Number(res.status) || 0, text = await res.text();
    if (status === 200) return { ok: true, status, text };
    let data = null; try { data = JSON.parse(text); } catch {}
    return { ok: false, status, ...errorCode(status, data) };
  } catch (e) { return { ok: false, code: e && e.name === "TimeoutError" ? "timeout" : "network" }; }
}
/** Submit a batch. requests: [{ custom_id, params }]. -> { ok, id, created_at, expires_at } or { ok: false, code, credit, limit }. */
export async function createBatch(requests, o = {}) {
  const list = Array.isArray(requests) ? requests : [];
  if (!list.length || list.length > BATCH_MAX_REQUESTS || list.some((r) => !r || !CUSTOM_ID.test(String(r.custom_id || "")))) return { ok: false, code: "bad-batch" };
  const body = JSON.stringify({ requests: list });
  if (Buffer.byteLength(body) > BATCH_MAX_BYTES) return { ok: false, code: "batch-too-large" };
  const r = await apiJson("/v1/messages/batches", { ...o, method: "POST", body });
  if (!r.ok) return r;
  let b = null; try { b = JSON.parse(r.text); } catch {}
  return b && typeof b.id === "string" ? { ok: true, id: b.id, created_at: b.created_at || null, expires_at: b.expires_at || null, processing_status: b.processing_status || "in_progress" } : { ok: false, code: "bad-reply" };
}
/** The batch object. -> { ok, batch: { id, processing_status, request_counts, results_url, ended_at, expires_at } } or { ok: false, code }. */
export async function getBatch(id, o = {}) {
  if (!/^[A-Za-z0-9_-]{1,128}$/.test(String(id || ""))) return { ok: false, code: "bad-id" };
  const r = await apiJson(`/v1/messages/batches/${id}`, o);
  if (!r.ok) return r;
  let b = null; try { b = JSON.parse(r.text); } catch {}
  return b && b.id === id ? { ok: true, batch: b } : { ok: false, code: "bad-reply" };
}
/** Pure: one line of a batch's results as the desks use it: { custom_id, ok, json, usage, model, code, credit, limit, error }. */
export function batchResultOf(line) {
  const id = String((line && line.custom_id) || ""), r = (line && line.result) || {}, t = String(r.type || "");
  if (t === "succeeded") { const m = r.message || {}, json = replyJson(m); return { custom_id: id, ok: !!json, json, usage: m.usage || {}, model: m.model || null, code: json ? null : "no-json", credit: false, limit: false, error: false }; }
  if (t === "errored") { const e = errorCode(0, (r.error && r.error.error ? r.error : { error: r.error })); return { custom_id: id, ok: false, json: null, usage: {}, model: null, code: e.code, credit: e.credit, limit: e.limit, error: !e.credit && !e.limit }; }
  return { custom_id: id, ok: false, json: null, usage: {}, model: null, code: t === "expired" ? "batch-expired" : t === "canceled" ? "batch-canceled" : "batch-unknown", credit: false, limit: false, error: true };
}
/** The results of an ended batch (its results_url, on api.anthropic.com only), parsed. -> { ok, results: [batchResultOf] }. */
export async function batchResults(batch, o = {}) {
  const url = batch && batch.results_url;
  if (!url) return { ok: false, code: "no-results-url" };
  const r = await apiJson(url, o);
  if (!r.ok) return r;
  const results = [];
  for (const l of String(r.text).split("\n")) { if (!l.trim()) continue; let j = null; try { j = JSON.parse(l); } catch { continue; } if (j && j.custom_id) results.push(batchResultOf(j)); }
  return { ok: true, results };
}
