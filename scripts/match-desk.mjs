// The matching desks (match schema 3.4 step 8, 3.6, 4.6, 13; owner 2026-11-27/28): the back-end AI work of My software
// matching, on public CVE data and public vendor advisories only, never on a visitor's list.
//   match-alias  names the dictionary's rules could not join (data/products/unresolved/) -> a proposed product (one of the
//                candidates the script offers), "new" or "unsure" from match-alias-proposer; approved or rejected by a
//                separate call of match-alias-checker. Stored in data/match/alias/; approved joins reach the dictionary at its
//                next build (scripts/products.mjs) as aliases of strength "AI" (basis ai-reviewed).
//   match-range  CVEs with a product and no usable version from any structured source -> the vendor advisory the CVE record
//                links to is fetched and read in passing (never stored), match-range-reader proposes ranges with quotes, this
//                script checks every quote word for word against the page, and a separate match-range-checker call checks
//                every range against the same page. Stored in data/match/range/; approved ranges are src "ai" range records
//                that can flag "affected" and never clear (aiRangeRecords in scripts/lib/match-desk.mjs).
// Billing: the API key only (CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY on the GitHub runner), never the subscription, called directly
// (scripts/lib/claude-api.mjs; owner 2026-11-29: "we can do this for way cheaper"), by default through the half-price Message
// Batches API (see "the Message Batches path" below), each desk within its own monthly cap (config/pipeline.json match.api); a
// call refused for no credit or the key's own limit, or the desk's cap, ends the run and records match_stop in
// data/status.json, which `alert` turns into one pipeline-alert issue. Every call is a usage-ledger line under its job name, so
// `node scripts/budget.mjs status` shows the spend. Model replies and page text are never logged or printed.
// Run (normally by .github/workflows/match-desk.yml; behind a proxy add NODE_USE_ENV_PROXY=1):
//   match-gold   the gold set (schema 12.4): the cases scripts/match-gold.mjs sampled are labelled from their vendor advisory by
//                match-gold-labeller-1 (Sonnet) and match-gold-labeller-2 (Opus), separately, neither shown CyberView's verdict;
//                every quote checked word for word; agreement is the label, the rest goes to the owner (scripts/match-review.mjs).
//                Stored in data/match/gold/<year>.json (scripts/lib/match-gold.mjs).
//   node scripts/match-desk.mjs run <match-alias|match-range|match-gold> [--max N] [--minutes M] [--sync]
//   node scripts/match-desk.mjs queue [match-alias|match-range|match-gold] [--json]   the measured queues, no model, no network
//   node scripts/match-desk.mjs status                                       stored answers by state, spend this month
//   node scripts/match-desk.mjs alert                                        open, update or close the pipeline-alert
import { randomBytes } from "node:crypto";
import { appendFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, readJson, writeJson, readStatus, nowIso, writeRunLog } from "./lib/store.mjs";
import { rangeRecords } from "./lib/cve.mjs";
import * as M from "./lib/match-desk.mjs";
import * as PR from "./lib/match-prompts.mjs";
import * as G from "./lib/match-gold.mjs";
import * as API from "./lib/claude-api.mjs";
import { estimateCost, matchApiConfig, readUsage, jobSpend } from "./lib/usage.mjs";

export const STORE = { "match-alias": join(DATA, "match", "alias"), "match-range": join(DATA, "match", "range"), "match-gold": join(DATA, "match", "gold") };
const SHARD = { "match-alias": M.aliasItemShard, "match-range": M.rangeShardOf };
/** The store a desk keeps its answers in: the gold set is the match build's case files (scripts/lib/match-gold.mjs
 *  openCaseStore), the others the desks' shard files. */
export const openDeskStore = (job, dir = STORE[job], cfg = deskConfig()) => (job === "match-gold" ? G.openCaseStore(dir, "gold", { minChecked: cfg.gold.min_checked, precision: cfg.gold.precision }) : M.openStore(dir, SHARD[job]));
export const DESK_FILE = join(DATA, "match", "desk.json");
const CORPUS = process.env.CVE_CORPUS || join(ROOT, "cache", "cve"), DICT = process.env.MATCH_DICT || join(DATA, "products");   // MATCH_DICT: another dictionary folder (a local measurement)
const MODELS = readJson(join(ROOT, "config", "models.json"), { roles: {} });
const ADV = { assigners: (readJson(join(ROOT, "config", "match", "advisory-hosts.json"), {}) || {}).assigners || {} };   // assigners' own advisory pages
export const DEFAULTS = { api_enabled: true, ai_source_proven: false, run_minutes: 40, reserve_minutes: 5,
  alias: { max_items: 400, batch_max_items: 2500, concurrency: 3, batch: M.ALIAS_BATCH }, range: { max_items: 150, batch_max_items: 500, concurrency: 4, links: 2, structured_vendors: ["Red Hat"], structured_assigners: ["redhat"] },
  gold: { max_groups: 60, batch_max_groups: 60, concurrency: 3, per_call: 6, links: 2, sample_pct: 5, min_checked: 20, precision: 0.99 } };
/** config/pipeline.json `match` over the defaults. */
export function deskConfig(file = join(ROOT, "config", "pipeline.json")) {
  const m = (readJson(file, {}) || {}).match || {}, out = { ...DEFAULTS, ...m, alias: { ...DEFAULTS.alias, ...(m.alias || {}) }, range: { ...DEFAULTS.range, ...(m.range || {}) }, gold: { ...DEFAULTS.gold, ...(m.gold || {}) } };
  return out;
}
/** Pure: the model a desk role runs on. During its desk's backfill a role with `backfill_model` (the proposers: Sonnet) runs on
 *  it; after the backfill queue first empties (desk.json backfill_done_at) every role runs on its `model` (the proposers: Haiku,
 *  hourly). The checkers have no backfill_model: Sonnet always (owner, 2026-11-28). */
export function modelFor(role, backfill, models = MODELS) {
  const r = (models.roles || {})[role] || {};
  return String((backfill && r.backfill_model) || r.model || "");
}
const modelOf = (ctx, role) => (ctx && typeof ctx.model === "function" ? ctx.model(role) : modelFor(role, false));
const roleMs = (role) => (Number(((MODELS.roles || {})[role] || {}).timeout_min) || 4) * 60000;
const callId = () => randomBytes(4).toString("hex");
const short = (s) => String(s || "").slice(0, 40);

/** A call's answer that ends the run: no credit, the key's limit, the desk's monthly cap, or no key (nothing was sent). Records
 *  the reason through ctx.halt and says so. */
export function stopped(r, ctx) {
  const why = !r ? null : r.credit ? "no credit" : r.limit ? "usage limit reached" : r.cap ? "monthly cap reached" : r.park ? "no API key" : null;
  if (why) ctx.halt(why);
  return !!why;
}
/** Run `fn` over `list` with `n` in flight, stopping new starts when `stop()` says so. */
export async function pool(list, n, fn, stop) {
  let i = 0;
  await Promise.all(Array.from({ length: Math.max(1, n) }, async () => { while (i < list.length && !stop()) { const x = list[i++]; await fn(x); } }));
}

/* ---------------- the range desk ---------------- */
/** One CVE through the range desk. -> the new stored item, or null when the run was stopped (no credit, a limit) and the
 *  item is left as it was. ctx: { deps, cfg, timeoutMs(), halt(reason), now() }. */
export async function rangeItem(q, ctx) {
  const { deps, cfg } = ctx, now = ctx.now(), at = nowIso(), row = q.row, cve = q.cve, prev = ctx.prev || {};
  const products = M.recordProducts(row), base = { cve, upd: row.upd || null, products, tries: q.reason === "changed" ? 0 : Number(prev.tries) || 0, queued_as: q.reason };
  const rec = await deps.fetchRecord(cve);
  if (!rec) return M.failed(base, "unreachable", "record-unreachable", now);
  const links = M.advisoryLinks(rec, cfg.range.links, ADV);
  if (!links.length) return { ...base, status: "no-advisory", decided_at: at, tries: 0, next_at: null };
  let use = null, unreachable = 0; const tried = [];
  for (const l of links) {
    const pg = await deps.fetchPage(l.fetch);
    if (!pg || !pg.ok) { unreachable++; tried.push({ url: l.url, code: short((pg && pg.code) || "unreachable") }); continue; }
    // the whole page text: relevance and every quote are checked against it; the models get pageForModel of it
    const text = M.pageText(pg.text, pg.type);
    if (!M.pageRelevant(text, cve, products)) { tried.push({ url: l.url, code: "not-relevant" }); continue; }
    use = { link: l, text }; break;
  }
  if (!use) return unreachable === links.length ? { ...M.failed(base, "unreachable", tried[0].code, now), tried } : { ...base, status: "not-relevant", tried, decided_at: at, tries: 0, next_at: null };
  const page = { url: use.link.url, read: use.link.fetch, sha256: M.sha256(use.text), chars: use.text.length, sent: PR.pageForModel(use.text, { cve, products }).length, fetched_at: at };
  // a record that changed (CISA adds scores, a reference is added) with the same advisory page and the same products keeps its
  // answer: nothing the models read has changed, so no call is made again
  if (q.reason === "changed" && M.TERMINAL.has(prev.status) && prev.page && prev.page.sha256 === page.sha256 && prev.advisory === page.url && JSON.stringify(prev.products || []) === JSON.stringify(products))
    return { ...prev, upd: base.upd, rechecked_at: at };
  const input = { cve, desc: row.desc, products, url: use.link.url, text: use.text }, roles = M.ROLES["match-range"];
  const c1 = callId(), r1 = await deps.call(roles.propose, PR.rangeReaderPrompt(input), { job: "match-range", batch: cve, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.propose) });
  if (stopped(r1, ctx)) return null;
  // the Message Batches path (run, batch mode): the request is waiting in a batch; the item waits with it
  if (r1.deferred) return { ...base, status: "pending", advisory: page.url, page };
  if (!r1.ok) return { ...M.failed(base, "failed", r1.error ? "reader-call-failed" : "reader-no-json", now), advisory: page.url, page };
  const chk = M.checkRangeProposal(r1.json, { text: use.text, products });
  const proposal = { role: roles.propose, model: modelOf(ctx, roles.propose), call: c1, at, ranges: chk.ranges, dropped: chk.dropped };
  if (chk.bad) return { ...M.failed(base, "failed", `reader-${chk.bad}`, now), advisory: page.url, page };
  if (!chk.found) return { ...base, advisory: page.url, page, proposal, status: "no-versions", decided_at: at, tries: 0, next_at: null };
  if (!chk.ranges.length) return { ...base, advisory: page.url, page, proposal, status: "no-usable-ranges", decided_at: at, tries: 0, next_at: null };
  const c2 = callId(), r2 = await deps.call(roles.check, PR.rangeCheckerPrompt(input, chk.ranges), { job: "match-range", batch: cve, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.check) });
  if (stopped(r2, ctx)) return null;
  if (r2.deferred) return { ...base, status: "pending", advisory: page.url, page, proposal };
  if (!r2.ok) return { ...M.failed(base, "failed", r2.error ? "checker-call-failed" : "checker-no-json", now), advisory: page.url, page };
  const v = M.checkRangeVerdict(r2.json, chk.ranges.length);
  if (v.bad) return { ...M.failed(base, "failed", `checker-${v.bad}`, now), advisory: page.url, page };
  return { ...base, advisory: page.url, page, proposal, check: { role: roles.check, model: modelOf(ctx, roles.check), call: c2, at: nowIso(), ok: v.ok, verdicts: v.verdicts },
    status: v.ok ? "approved" : "rejected", decided_at: nowIso(), tries: 0, next_at: null, code: null };
}

/* ---------------- the alias desk ---------------- */
/** One batch of names through the alias desk. -> [[key, item]] (empty when the run was stopped). batch: [{u, candidates}]. */
export async function aliasBatch(batch, ctx) {
  const { deps } = ctx, now = ctx.now(), at = nowIso(), roles = M.ROLES["match-alias"];
  const base = (b) => ({ vendor: b.u.vendor || "", product: b.u.product || "", vendor_key: b.u.vendor_key || "", key: b.u.key, rule_id: b.u.id || null, rule_reason: b.u.reason || "", cves: b.u.cves || 0,
    candidates: b.candidates.map((c) => c.id), tries: Number(((ctx.prev || new Map()).get(M.aliasKeyOf(b.u)) || {}).tries) || 0 });
  const out = (fn) => batch.map((b, n) => [M.aliasKeyOf(b.u), fn(b, n)]);
  const allFailed = (code) => out((b) => M.failed(base(b), "failed", code, now));
  const c1 = callId(), r1 = await deps.call(roles.propose, PR.aliasProposerPrompt(batch), { job: "match-alias", batch: batch[0].u.vendor_key || batch[0].u.key, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.propose) });
  if (stopped(r1, ctx)) return [];
  if (r1.deferred) return out((b) => ({ ...base(b), status: "pending" }));
  if (!r1.ok) return allFailed(r1.error ? "proposer-call-failed" : "proposer-no-json");
  const p = M.checkAliasProposal(r1.json, batch);
  if (p.bad) return allFailed(`proposer-${p.bad}`);
  const prop = { role: roles.propose, model: modelOf(ctx, roles.propose), call: c1, at };
  const ans = new Map(p.answers.map((a) => [a.n, a])), drop = new Map(p.dropped.map((d) => [d.n, d.code]));
  const ask = p.answers.filter((a) => a.to !== "unsure");
  let ver = { bad: null, by: new Map() }, c2 = "";
  if (ask.length) {
    c2 = callId(); const r2 = await deps.call(roles.check, PR.aliasCheckerPrompt(batch, ask), { job: "match-alias", batch: batch[0].u.vendor_key || batch[0].u.key, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.check) });
    if (stopped(r2, ctx)) return [];
    // the whole batch waits for its check, so it is asked again exactly as it was (the same names, the same order)
    if (r2.deferred) return out((b) => ({ ...base(b), status: "pending" }));
    ver = !r2.ok ? { bad: r2.error ? "call-failed" : "no-json", by: new Map() } : M.checkAliasVerdict(r2.json, ask.map((a) => a.n));
  }
  return out((b, n) => {
    if (drop.has(n)) return M.failed(base(b), "failed", `proposer-${drop.get(n)}`, now);
    const a = ans.get(n), it = { ...base(b), to: a.to, why: a.why, proposal: prop };
    if (a.to === "unsure") return { ...it, status: "unsure", decided_at: at, tries: 0, next_at: null };
    if (ver.bad) return M.failed(it, "failed", `checker-${ver.bad}`, now);
    const v = ver.by.get(n), check = { role: roles.check, model: modelOf(ctx, roles.check), call: c2, at: nowIso(), verdict: v.verdict, code: v.code };
    const status = v.verdict === "approve" ? (a.to === "new" ? "new-product" : "approved") : "rejected";
    return { ...it, check, status, decided_at: nowIso(), tries: 0, next_at: null, code: null };
  });
}

/* ---------------- the gold desk ---------------- */
/** One CVE-and-product group of gold cases through both labellers. g: goldQueue's group; cases: Map(case_id -> case).
 *  -> [[case_id, case]] (empty when the run was stopped for no credit or a limit: the cases stay as they were). The two
 *  calls are separate and run side by side; neither sees the other's answer or CyberView's verdict. */
export async function goldGroup(g, ctx) {
  const { deps, cfg } = ctx, now = ctx.now(), at = nowIso(), roles = M.ROLES["match-gold"], cs = g.ids.map((id) => ctx.cases.get(id)).filter(Boolean);
  const all = (fn) => cs.map((c) => [c.case_id, fn(c)]);
  const rec = await deps.fetchRecord(g.cve);
  if (!rec) return all((c) => M.failed(c, "unreachable", "record-unreachable", now));
  const links = M.advisoryLinks(rec, cfg.gold.links, ADV);
  if (!links.length) return all((c) => ({ ...c, status: "set-aside", set_aside: "no-advisory", tries: 0, next_at: null, code: "no-advisory", decided_at: at }));
  let use = null, unreachable = 0; const tried = [], name = [{ vendor: g.vendor, product: g.product }];
  for (const l of links) {
    const pg = await deps.fetchPage(l.fetch);
    if (!pg || !pg.ok) { unreachable++; tried.push({ url: l.url, code: short((pg && pg.code) || "unreachable") }); continue; }
    const text = M.pageText(pg.text, pg.type);
    if (!M.pageRelevant(text, g.cve, name)) { tried.push({ url: l.url, code: "not-relevant" }); continue; }
    use = { link: l, text }; break;
  }
  if (!use) return unreachable === links.length ? all((c) => ({ ...M.failed(c, "unreachable", tried[0].code, now), tried })) : all((c) => ({ ...c, status: "set-aside", set_aside: "not-relevant", tried, tries: 0, next_at: null, code: "not-relevant", decided_at: at }));
  const versions = cs.map((c) => c.version), page = { url: use.link.url, read: use.link.fetch, sha256: M.sha256(use.text), chars: use.text.length, sent: PR.pageForModel(use.text, { cve: g.cve, products: [g.product], versions }).length, fetched_at: at };
  const input = { cve: g.cve, vendor: g.vendor, product: g.product, versions, url: use.link.url, text: use.text };
  const ask = (role) => deps.call(role, PR.goldLabellerPrompt(role, input), { job: "match-gold", batch: g.cve, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, role) });
  const c1 = callId(), c2 = callId(), [r1, r2] = await Promise.all([ask(roles.label1), ask(roles.label2)]);
  if (stopped(r1, ctx) || stopped(r2, ctx)) return [];
  if (r1.deferred || r2.deferred) return all((c) => ({ ...c, status: "pending", advisory: use.link.url }));
  for (const [r, k] of [[r1, 1], [r2, 2]]) if (!r.ok) return all((c) => ({ ...M.failed(c, "failed", `labeller-${k}-${r.error ? "call-failed" : "no-json"}`, now), advisory: use.link.url }));
  const a = G.checkLabels(r1.json, { versions, page: use.text }), b = G.checkLabels(r2.json, { versions, page: use.text });
  for (const [x, k] of [[a, 1], [b, 2]]) if (x.bad) return all((c) => ({ ...M.failed(c, "failed", `labeller-${k}-${x.bad}`, now), advisory: use.link.url }));
  const meta = (role, call) => ({ role, model: modelOf(ctx, role), call, at });
  return cs.map((c, n) => {
    const l1 = a.labels[n], l2 = b.labels[n];
    return [c.case_id, G.settleCase(c, { answer: l1.answer, quote: l1.quote, code: l1.code, ...meta(roles.label1, c1) }, { answer: l2.answer, quote: l2.quote, code: l2.code, ...meta(roles.label2, c2) }, { advisory: use.link.url, page, at: nowIso() })];
  });
}

/* ---------------- the Message Batches path (owner, 2026-11-29: half price) ---------------- */
// In batch mode a desk run does not wait for a model. Each item goes through the same desk function as in a direct run
// (rangeItem, aliasBatch, goldGroup), with a `call` that answers from the results of earlier batches when the same request
// (role, model and prompt, its random markers aside) was asked, and otherwise adds the request to this run's batch and
// tells the item to wait ("pending"). The next run collects the results and runs the waiting items again: every answer goes
// through exactly the checks of a direct run, against the page fetched again (a changed page is a different request, asked
// anew). The run's own state: data/match/batches/<job>.json (batch ids, and per request its key, role, model and the items
// waiting on it; never a prompt, a page or a reply). Results are read in passing and kept only in memory.
export const BATCH_DIR = join(DATA, "match", "batches");
export const PENDING_HOURS = 26;   // a batch ends within 24 hours; an item whose batch never comes back is asked again after this
export const BATCH_KEEP_DAYS = 28; // results are kept 29 days after a batch is created
/** Pure: the identity of one request: its role, the API model and the prompt with its per-call nonces taken out. */
export function requestKey(role, model, prompt) {
  const { system, user } = PR.splitPrompt(prompt);
  return M.sha256(JSON.stringify([role, model, system, user.replace(/(<<<|>>>)[0-9a-f]{12}/g, "$1")])).slice(0, 40);
}
/** Pure: what one request may bill at most as a batch request (the cap reserves it until its result is ledgered): every
 *  character an input token at the full input price (prompts run 2.3 to 3.5 characters a token) and 1,500 output tokens. */
export const requestEstimate = (params) => estimateCost({ model: params.model, in: JSON.stringify(params).length, out: 1500, via: "batch" });
export function loadBatches(job, dir = BATCH_DIR) { const j = readJson(join(dir, `${job}.json`), null); return { v: 1, job, batches: j && Array.isArray(j.batches) ? j.batches : [] }; }
export const saveBatches = (job, bs, dir = BATCH_DIR) => writeJson(join(dir, `${job}.json`), { v: 1, job, batches: bs.batches });
/** Pure: the desk's budget this month: { cap, spent, reserved, left(), add, reserve, release }. reserved: what submitted
 *  batches not yet collected may still bill. */
export function deskBudget(cap, spent, batches = []) {
  const b = { cap: Number(cap) || 0, spent: Number(spent) || 0, reserved: batches.filter((x) => !x.ledgered).reduce((s, x) => s + (Number(x.est_usd) || 0), 0) };
  return { ...b, left() { return this.cap - this.spent - this.reserved; }, add(c) { this.spent += Number(c) || 0; }, reserve(c) { this.reserved += Number(c) || 0; }, release(c) { this.reserved = Math.max(0, this.reserved - (Number(c) || 0)); } };
}
/** Collect what earlier batches returned. -> { memo: Map(key -> result + batch_id), collected } and the ledger lines written
 *  (once per result, at half price, `via: "batch"`). A batch that cannot be read now is tried again next run. */
export async function collectBatches(job, bs, { batchApi, record, budget, now = Date.now(), log = () => {} }) {
  const memo = new Map(); let collected = 0, credit = false;
  for (const b of bs.batches) {
    if (b.status !== "ended") {
      const g = await batchApi.get(b.id);
      if (!g || !g.ok) { log(`${job}: batch ${b.id} not read now (${(g && g.code) || "error"}); next run`); continue; }
      b.status = String(g.batch.processing_status || b.status); b.results_url = g.batch.results_url || null; b.ended_at = g.batch.ended_at || null;
      if (b.status !== "ended") continue;
    }
    const r = await batchApi.results(b);
    if (!r || !r.ok) { log(`${job}: results of batch ${b.id} not read now (${(r && r.code) || "error"}); next run`); continue; }
    for (const res of r.results) {
      const q = (b.requests || {})[res.custom_id]; if (!q) continue;
      memo.set(q.key, { ...res, batch_id: b.id });
      if (!b.ledgered) { const l = API.usageLine({ at: now(), job, role: q.role, batch: q.label, model: res.model || q.model, ok: res.ok, usage: res.usage, error: res.code, via: "batch" }); record(l); budget.add(l.cost); if (res.credit) credit = true; }
    }
    if (!b.ledgered) { b.ledgered = true; b.collected_at = nowIso(); budget.release(b.est_usd); collected++; }
  }
  return { memo, collected, credit };
}
/** Pure: is a waiting item's every request answered? (its result is in the memo) */
export const readyItem = (it, memo) => !!(it && it.status === "pending" && it.pending && Array.isArray(it.pending.keys) && it.pending.keys.length && it.pending.keys.every((k) => memo.has(k)));
/** Pure: the batches still needed: not yet collected, or holding a result a waiting item relies on; none older than BATCH_KEEP_DAYS. */
export function keepBatches(bs, items, now = Date.now()) {
  const need = new Set();
  for (const it of items) if (it && it.status === "pending" && it.pending) for (const id of [it.pending.batch, ...(it.pending.used || [])]) if (id) need.add(id);
  bs.batches = bs.batches.filter((b) => (!b.ledgered || need.has(b.id)) && now - Date.parse(b.created_at || 0) < BATCH_KEEP_DAYS * 864e5);
  return bs;
}

/* ---------------- one run ---------------- */
const tally = (items) => { const t = {}; for (const it of items) if (it) t[it.status] = (t[it.status] || 0) + 1; return t; };
/** Pure: the desk's run log for data/runs/ (counts, codes and advisory addresses only; never a page's or a model's text). */
export function runLog({ job, startedAt, finishedAt, results, queue, note, pages = [] }) {
  return { started_at: startedAt, finished_at: finishedAt, model: `none (script; its workers are ${Object.values(M.ROLES[job]).join(" and ")})`, counts: { ...tally(results), queue_left: queue.queued, ...queue },
    searches: [], pages_read: pages.slice(0, 200), added: [], updated: [], skipped: [], failed_sites: [], open_leads: [], notes: String(note).slice(0, 300) };
}
/** The range desk's input from the corpus: only rows without usable versions are kept (the rest are counted). */
export function rangeRows(dir = CORPUS) {
  const rows = []; let usable = 0, all = 0;
  for (const r of M.corpusRows(dir)) { all++; if (r && r.state !== "R" && M.hasUsableVersions(rangeRecords(r))) { usable++; continue; } rows.push(r); }
  return { rows, usable, all };
}
/** One desk run. deps: { call, fetchPage, fetchRecord, batch: { create, get, results }, record, spend } (tests inject them;
 *  default: the Claude API client, scripts/lib/claude-api.mjs, and the network). mode: "batch" (the Message Batches API: submit
 *  now, collect next run) or "sync" (one Messages call at a time); by default batch when match.api.batches is on (injected deps:
 *  batch only when they bring a batch API). Before any call the desk's monthly cap (match.api) is checked against its spend this
 *  month (the ledger) plus what its batches in flight may bill; at the cap it starts nothing and stops with "monthly cap reached".
 *  Returns { note, stop, more, results, queue, batch }. Stamps last_<job>_at and <job>_note in status.json, match_stop when it
 *  stopped for no credit, a limit or the cap (cleared after a run that answered), the desk file and a run log. */
export async function run(job, { deps = null, cfg = deskConfig(), max = null, minutes = null, now = Date.now, storeDir = STORE[job], dictDir = DICT, corpus = CORPUS, mode = null,
  covered = new Set(), statusFile = join(DATA, "status.json"), deskFile = DESK_FILE, batchDir = BATCH_DIR, models: models_ = null, writeLog = (l) => writeRunLog(job, l), log = console.log } = {}) {
  if (!M.ROLES[job]) throw new Error(`match-desk: unknown job ${job}`);
  const startedAt = nowIso(), t0 = now(), deadline = t0 + Math.max(1, Number(minutes ?? cfg.run_minutes) || 40) * 60000, reserve = Math.max(1, Number(cfg.reserve_minutes) || 5) * 60000;
  const D = deps || (await realDeps()), apiCfg = matchApiConfig(cfg, job, now());
  const batchMode = (mode || (deps ? (deps.batch ? "batch" : "sync") : apiCfg.batches ? "batch" : "sync")) === "batch" && !!D.batch;
  const store = openDeskStore(job, storeDir, cfg), models = models_ || MODELS;
  let halted = null, detail = ""; const results = [], pages = [];
  // the desk's own latch: until its backfill queue first empties the proposers run on their backfill_model (Sonnet)
  const backfill = !((readJson(deskFile, {}) || {})[job] || {}).backfill_done_at;
  const record = D.record || (() => {});
  const bs = batchMode ? loadBatches(job, batchDir) : { batches: [] };
  const budget = deskBudget(apiCfg.enabled ? apiCfg.cap : 0, typeof D.spend === "function" ? D.spend(job, now()) : 0, bs.batches);
  const halt = (r) => { if (!halted) { halted = r; if (r === "monthly cap reached") detail = `$${Math.round((budget.spent + budget.reserved) * 100) / 100} of $${budget.cap} this month`; } };
  // in a direct run every call checks the cap first and adds its cost after
  const direct = async (role, prompt, o) => { if (budget.left() <= 0) return { ok: false, json: null, cap: true }; const r = await D.call(role, prompt, o); if (r && Number(r.cost)) budget.add(Number(r.cost)); return r; };
  // batch mode: answers from earlier batches; anything else waits in this run's batch
  let memo = new Map(), collected = 0; const units = [];
  if (batchMode) {
    const c = await collectBatches(job, bs, { batchApi: D.batch, record, budget, now, log });
    memo = c.memo; collected = c.collected; if (c.credit) halt("no credit");
    for (const [k, it] of store.items) if (readyItem(it, memo)) store.items.set(k, { ...it, next_at: nowIso() });   // due now, first in line
  }
  const isReady = (it) => readyItem(it, memo);
  const capped = budget.left() <= 0;
  if (capped && !batchMode) halt("monthly cap reached");
  /** a ctx for one unit of work (an item, a batch of names, a group of cases) */
  const unitCtx = (extra = {}) => {
    if (!batchMode) return { ...ctx, ...extra, deps: { ...D, call: direct } };
    const u = { deferred: [], used: new Set() };
    const call = async (role, prompt, o) => {
      const model = API.apiModel(o.model, models), key = requestKey(role, model, prompt), hit = memo.get(key);
      if (hit) { u.used.add(hit.batch_id); return { ok: hit.ok, json: hit.json, credit: hit.credit, limit: false, error: hit.error || hit.limit }; }   // a limit inside a batch result is retried, never a stop
      u.deferred.push({ key, role, model, label: String(o.batch || "").slice(0, 80), params: API.messageParams(model, PR.splitPrompt(prompt)) });
      return { ok: false, json: null, deferred: true };
    };
    return { ...ctx, ...extra, deps: { ...D, call }, unit: u };
  };
  const ctx = { deps: D, cfg, now, backfill, model: (role) => modelFor(role, backfill, models), halt, timeoutMs: () => Math.max(1000, Math.min(Math.max(...Object.values(M.ROLES[job]).map(roleMs)), deadline - now() - 20000)) };
  // a batch-mode run makes no model call, so its time goes to fetching pages; new work stops at the cap (answers that came
  // back are still applied: they are paid for)
  const stop = () => !!halted || deadline - now() < reserve;
  const startNew = () => !(batchMode && capped);
  let saved = 0; const done = () => { if (++saved % 10 === 0) store.save(); };
  /** after one unit: stored now, or held until its batch is accepted */
  const settle = (cx, pairs) => {
    if (batchMode && cx.unit && cx.unit.deferred.length) { units.push({ pairs, deferred: cx.unit.deferred, used: [...cx.unit.used] }); return; }
    for (const [k, it] of pairs) { store.put(k, it); results.push(it); }
  };
  const take = (n, def) => Math.max(0, Number(max ?? (batchMode ? n : def)) || 0);
  let queue, again;
  if (job === "match-gold") {
    const gq = () => G.goldQueue(store.items, { now: now(), perCall: cfg.gold.per_call });
    const q = gq(); queue = { ...q.counts };
    const ready = q.queue.filter((g) => g.ids.some((id) => isReady(store.items.get(id)))), rest = startNew() ? q.queue.filter((g) => !ready.includes(g)) : [];
    const list = [...ready, ...rest].slice(0, Math.max(ready.length, take(cfg.gold.batch_max_groups, cfg.gold.max_groups)));
    log(`match-gold: ${batchMode ? "batch" : "direct"}, labeller 1 on ${ctx.model(M.ROLES[job].label1)}, labeller 2 on ${ctx.model(M.ROLES[job].label2)}`);
    log(`match-gold: ${q.counts.queued + q.counts.retry} case(s) to label in ${q.counts.groups} group(s) (${q.counts.labelled} labelled, ${q.counts.owner} waiting for the owner, ${q.counts.set_aside} set aside); this run takes ${list.length} group(s)${batchMode ? `, ${ready.length} with answers back` : ""}`);
    await pool(list, cfg.gold.concurrency, async (g) => {
      const cx = unitCtx({ cases: store.items }), out = await goldGroup(g, cx);
      settle(cx, out);
      for (const [, it] of out) if (it.advisory && it.page && !pages.includes(it.advisory)) pages.push(it.advisory);
      if (out.length) done();
    }, stop);
    again = () => { const c = gq().counts; return { ...c, queued: c.queued + c.retry }; };
  } else if (job === "match-range") {
    const src = rangeRows(corpus), records = (r) => rangeRecords(r), rc = { ...cfg.range };
    const q = M.rangeQueue(src.rows, { records, items: store.items, covered, cfg: rc, now: now() });
    queue = { ...q.counts, usable: q.counts.usable + src.usable, rows: src.all };
    const ready = q.queue.filter((x) => isReady(store.items.get(x.cve))), rest = startNew() ? q.queue.filter((x) => !isReady(store.items.get(x.cve))) : [];
    const list = [...ready, ...rest].slice(0, Math.max(ready.length, take(cfg.range.batch_max_items, cfg.range.max_items)));
    log(`match-range: ${backfill ? "backfill" : "hourly"} (${batchMode ? "batch" : "direct"}), reader on ${ctx.model(M.ROLES[job].propose)}, check on ${ctx.model(M.ROLES[job].check)}`);
    log(`match-range: ${q.counts.queued} CVE(s) queued of ${src.all} corpus rows (${q.counts.candidates} without usable versions; ${q.counts.structured} left to a vendor's CSAF; ${q.counts.decided} answered); this run takes ${list.length}${batchMode ? `, ${ready.length} with answers back` : ""}`);
    await pool(list, cfg.range.concurrency, async (x) => {
      const cx = unitCtx({ prev: store.items.get(x.cve) }), it = await rangeItem(x, cx);
      if (it) { settle(cx, [[x.cve, it]]); if (it.page) pages.push(it.page.url); done(); }
    }, stop);
    again = () => M.rangeQueue(src.rows, { records, items: store.items, covered, cfg: rc, now: now() }).counts;
  } else {
    const un = M.loadUnresolved(dictDir), dict = M.loadDictionary(dictDir), ix = M.candidateIndex(dict.products, dict.aliases);
    const q = M.aliasQueue(un, { items: store.items, now: now() });
    queue = { ...q.counts };
    // names whose answers came back are asked again in the batches they were asked in (the same names, the same order), so
    // the same request finds its answer; the rest of the queue follows
    const byKey = new Map(q.queue.map((x) => [M.aliasKeyOf(x.u), x])), groups = [], grouped = new Set();
    for (const [k, it] of store.items) {
      if (grouped.has(k) || !isReady(it)) continue;
      const b = bs.batches.find((x) => x.id === it.pending.batch), r = b && (b.requests || {})[it.pending.cids && it.pending.cids[0]];
      const keys = (r && Array.isArray(r.items) ? r.items : [k]).filter((x) => byKey.has(x) && !grouped.has(x));
      for (const x of keys) grouped.add(x);
      if (keys.length) groups.push(keys.map((x) => byKey.get(x)));
    }
    const rest = startNew() ? q.queue.filter((x) => !grouped.has(M.aliasKeyOf(x.u))) : [];
    const takeN = Math.max(0, take(cfg.alias.batch_max_items, cfg.alias.max_items) - grouped.size), withC = [];
    const withCands = (list, sink) => {
      for (const x of list) {
        const ids = ((dict.aliases.get(x.u.key) || []).map((t) => t.id)), c = M.candidates(x.u, ix, x.u.reason === "ambiguous" ? ids : []);
        // nothing in the dictionary could be this product: the rule-made id stands, decided by the script with no model call
        if (!c.length) { const it = { vendor: x.u.vendor || "", product: x.u.product || "", vendor_key: x.u.vendor_key || "", key: x.u.key, rule_id: x.u.id || null, rule_reason: x.u.reason || "", cves: x.u.cves || 0, candidates: [], to: "new", status: "new-product", code: "no-candidates", by: "script", decided_at: nowIso(), tries: 0, next_at: null }; store.put(M.aliasKeyOf(x.u), it); results.push(it); continue; }
        sink.push({ u: x.u, candidates: c });
      }
      return sink;
    };
    const again_ = groups.map((g) => withCands(g, [])).filter((g) => g.length);
    const takeList = rest.slice(0, takeN);
    const batches = [...again_, ...M.aliasBatches(withCands(takeList, withC), cfg.alias.batch).map((b) => b.map((x) => ({ u: x.u, candidates: x.candidates })))];
    log(`match-alias: ${backfill ? "backfill" : "hourly"} (${batchMode ? "batch" : "direct"}), proposer on ${ctx.model(M.ROLES[job].propose)}, check on ${ctx.model(M.ROLES[job].check)}`);
    log(`match-alias: ${q.counts.queued} name(s) queued of ${q.counts.names} unresolved; this run takes ${takeList.length + grouped.size} (${takeList.length - withC.length} with no candidate, decided by script; ${batches.length} batch(es) of up to ${cfg.alias.batch} names for the model${batchMode ? `, ${again_.length} with answers back` : ""})`);
    await pool(batches, cfg.alias.concurrency, async (b) => {
      const cx = unitCtx({ prev: store.items }), out = await aliasBatch(b, cx);
      settle(cx, out); done();
    }, stop);
    again = () => M.aliasQueue(un, { items: store.items, now: now() }).counts;
  }
  // batch mode: submit what waits, within the cap; an item whose requests are not accepted keeps its earlier state
  let submitted = null;
  if (batchMode && units.length && !halted) {
    const reqs = new Map(), inBatch = [];
    for (const u of units) {
      const fresh = u.deferred.filter((d) => !reqs.has(d.key)), est = fresh.reduce((s, d) => s + requestEstimate(d.params), 0);
      if (budget.left() - est < 0) { halt("monthly cap reached"); continue; }
      budget.reserve(est); for (const d of fresh) reqs.set(d.key, { ...d, est, items: [] }); inBatch.push(u);
    }
    const list = [...reqs.values()].map((d, i) => ({ ...d, custom_id: `r${i}_${d.key.slice(0, 32)}` })), cidOf = new Map(list.map((d) => [d.key, d.custom_id]));
    for (const u of inBatch) for (const d of u.deferred) reqs.get(d.key).items.push(...u.pairs.map(([k]) => k));
    if (list.length) {
      const r = await D.batch.create(list.map((d) => ({ custom_id: d.custom_id, params: d.params })));
      if (r && r.ok) {
        const est = list.reduce((s, d) => s + requestEstimate(d.params), 0);
        bs.batches.push({ id: r.id, created_at: r.created_at || nowIso(), expires_at: r.expires_at || null, status: r.processing_status || "in_progress", ledgered: false, est_usd: Math.round(est * 1e4) / 1e4,
          requests: Object.fromEntries(list.map((d) => [d.custom_id, { key: d.key, role: d.role, model: d.model, label: d.label, items: [...new Set(reqs.get(d.key).items)] }])) });
        const next = new Date(now() + PENDING_HOURS * 36e5).toISOString().replace(/\.\d+Z$/, "Z");
        for (const u of inBatch) for (const [k, it] of u.pairs) store.put(k, { ...it, status: "pending", next_at: next, pending: { batch: r.id, cids: u.deferred.map((d) => cidOf.get(d.key)), keys: u.deferred.map((d) => d.key), used: u.used, at: nowIso() } });
        submitted = { id: r.id, requests: list.length, est_usd: Math.round(est * 100) / 100 };
        log(`${job}: batch ${r.id} submitted, ${list.length} request(s) for ${inBatch.reduce((s, u) => s + u.pairs.length, 0)} item(s), at most $${submitted.est_usd}`);
      } else {
        budget.release(list.reduce((s, d) => s + d.est, 0));
        if (r && r.credit) halt("no credit"); else if (r && r.limit) halt("usage limit reached"); else if (r && r.park) halt("no API key");
        log(`${job}: batch not submitted (${(r && r.code) || "error"}); the items stay as they were and are asked again next run`);
      }
    }
  }
  if (batchMode && capped) halt("monthly cap reached");
  store.save();
  if (batchMode) { keepBatches(bs, store.items.values(), now()); saveBatches(job, bs, batchDir); }
  const left = again(), late = !halted && deadline - now() < reserve, inFlight = bs.batches.some((b) => !b.ledgered) || [...store.items.values()].some((it) => it && it.status === "pending");
  // the backfill: until a run ends with an empty queue (and, in batch mode, nothing waiting) the desk asks for another run
  // straight away (match-desk.yml dispatches one) in direct mode; a batch-mode run leaves the next one to the hourly schedule,
  // since its batches take up to an hour or more. After that it runs hourly on new and changed input only.
  const desk = readJson(deskFile, {}) || {}, d = desk[job] || {};
  if (!d.backfill_done_at && left.queued === 0 && !inFlight && !halted) d.backfill_done_at = nowIso();
  Object.assign(d, { last_run_at: nowIso(), queue: left.queued, counts: tally([...store.items.values()]), ...(batchMode ? { batches_in_flight: bs.batches.filter((b) => !b.ledgered).length } : {}) });
  writeJson(deskFile, { ...desk, v: M.V, [job]: d });
  const more = !batchMode && !halted && !d.backfill_done_at && left.queued > 0;
  const t = tally(results), note = `${Object.entries(t).map(([k, v]) => `${k} ${v}`).join(", ") || "nothing to do"}; ${left.queued} left in the queue${d.backfill_done_at ? "" : " (backfill)"}${batchMode ? `; ${collected} batch(es) collected${submitted ? `, batch of ${submitted.requests} submitted` : ""}` : ""}${halted ? `; stopped: ${halted}${detail ? ` (${detail})` : ""}` : late ? "; stopped at the time limit" : ""}`;
  try {
    const st = readStatus(), k = job.replace(/-/g, "_");
    st[`last_${k}_at`] = nowIso(); st[`${k}_note`] = note.slice(0, 300);
    const ms = { ...(st.match_stop || {}) };
    if (halted) ms[job] = { reason: halted, ...(detail ? { detail } : {}), at: nowIso() }; else if (submitted || collected || results.some((r) => r.proposal || (Array.isArray(r.labels) && r.labels.length))) delete ms[job];
    if (Object.keys(ms).length) st.match_stop = ms; else delete st.match_stop;
    writeJson(statusFile, st);
  } catch (e) { log(`match-desk: status not written (${String((e && e.name) || "Error")})`); }
  try { writeLog(runLog({ job, startedAt, finishedAt: nowIso(), results, queue: left, note, pages })); } catch (e) { log(`match-desk: run log not written (${String((e && e.name) || "Error")})`); }
  if (process.env.GITHUB_OUTPUT && deps == null) appendFileSync(process.env.GITHUB_OUTPUT, `more=${more}\nstop=${halted ? halted.replace(/\s+/g, "-") : ""}\n`);
  log(`CyberView ${job}: ${note}`);
  return { note, stop: halted, more, results, queue: left, backfill, batch: submitted, collected, budget: { cap: budget.cap, spent: Math.round(budget.spent * 1e4) / 1e4, reserved: Math.round(budget.reserved * 1e4) / 1e4 } };
}

/* ---------------- the network and the model (not used by the tests) ---------------- */
const UA = { "user-agent": "cyberview-match-desk/1.0 (+https://cyberview.tools)" };
/** Fetch one page in passing: https only, at most PAGE_BYTES, text types only. -> { ok, status, text, type, code } (text is
 *  handed to the caller and never written anywhere). */
export async function fetchPage(url, { timeoutMs = 30000 } = {}) {
  let u; try { u = new URL(url); } catch { return { ok: false, code: "bad-url" }; }
  if (u.protocol !== "https:") return { ok: false, code: "not-https" };
  try {
    const r = await fetch(u, { headers: { ...UA, accept: "text/html,text/plain,text/markdown,*/*;q=0.5" }, redirect: "follow", signal: AbortSignal.timeout(timeoutMs) });
    if (!r.ok) return { ok: false, status: r.status, code: `http-${r.status}` };
    const type = String(r.headers.get("content-type") || "");
    if (/pdf|octet-stream|image\/|zip|audio|video/i.test(type)) return { ok: false, status: r.status, code: "not-text" };
    const buf = Buffer.from(await r.arrayBuffer());
    return { ok: true, status: r.status, type, text: buf.subarray(0, M.PAGE_BYTES).toString("utf8") };
  } catch (e) { return { ok: false, code: short(e && (e.name === "TimeoutError" ? "timeout" : e.code || e.name)) }; }
}
/** The CVE record (CVE JSON 5) from the CVE List on GitHub, for its references (the corpus does not keep them). */
export async function fetchRecord(cve) {
  const [, y, n] = String(cve).split("-"), url = `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${y}/${Math.floor(Number(n) / 1000)}xxx/${cve}.json`;
  try { const r = await fetch(url, { headers: UA, signal: AbortSignal.timeout(30000) }); return r.ok ? await r.json() : null; } catch { return null; }
}
/** The month's API spend of one desk from the usage ledger (jobSpend: each line's cost, else estimateCost). */
export function ledgerSpend(job, now = Date.now()) {
  try { return jobSpend(readUsage(Date.UTC(new Date(now).getUTCFullYear(), new Date(now).getUTCMonth(), 1), now), job, now).usd; } catch { return 0; }
}
async function realDeps() {
  const { record } = await import("./run-job.mjs");   // the one writer of data/usage/<month>.jsonl
  const call = async (role, prompt, o) => { let cost = 0; const r = await API.callMessages(role, PR.splitPrompt(prompt), { ...o, models: MODELS, record: (l) => { cost = l.cost; record(l); } }); return { ...r, cost }; };
  return { call, fetchPage, fetchRecord, record, spend: ledgerSpend, batch: { create: (reqs) => API.createBatch(reqs), get: (id) => API.getBatch(id), results: (b) => API.batchResults(b) } };
}

/* ---------------- alerts ---------------- */
export const ALERT_MARK = "<!-- match-desk:stop -->";
/** Pure: what to do with the pipeline-alert for the desks. stop: status.match_stop; issue: the open issue carrying ALERT_MARK
 *  or null. -> { action: "open" | "comment" | "close" | "none", title, body } */
export function alertPlan(stop, issue) {
  const jobs = Object.entries(stop || {});
  if (!jobs.length) return issue ? { action: "close", body: "Recovered: the matching desks answered again on the API key." } : { action: "none" };
  const kind = (r) => (/credit/.test(r) ? "credit" : /cap/.test(r) ? "cap" : /key/.test(r) && !/limit/.test(r) ? "key" : "limit");
  // one alert: a run that stops for a reason the open issue already names adds nothing to it
  if (issue && jobs.every(([j, s]) => String(issue.body || "").includes(`- ${j}: ${s.reason}`))) return { action: "none" };
  const lines = jobs.map(([j, s]) => `- ${j}: ${s.reason}${s.detail ? ` (${s.detail})` : ""} (at ${s.at})`).join("\n");
  const kinds = new Set(jobs.map(([, s]) => kind(s.reason)));
  const head = kinds.has("credit") ? "the API key has no credit left" : kinds.has("limit") ? "the API key hit its own limit" : kinds.has("cap") ? "a desk reached its monthly cap" : "the API key is not set";
  const what = [kinds.has("credit") && "Add credit to the API account.", kinds.has("limit") && "The key's limit resets on its own.",
    kinds.has("cap") && "A desk at its cap (config/pipeline.json match.api.monthly_usd_cap, or month_caps for one month) starts nothing until the next month or until the owner raises it.",
    kinds.has("key") && "Set the repository secret CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY."].filter(Boolean).join(" ");
  const body = `${ALERT_MARK}\n**The matching desks stopped early: ${head}.**\n\n${lines}\n\nThey bill only the API key (CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY), each within its own monthly cap. ${what} The next run (hourly, or Run workflow on match-desk.yml) carries on where they stopped, and this issue closes itself after a run that answers.`;
  const short = kinds.has("credit") ? "no API credit" : kinds.has("limit") ? "API key limit" : kinds.has("cap") ? "monthly cap reached" : "no API key";
  return issue ? { action: "comment", body } : { action: "open", title: `Pipeline: matching desks stopped (${short})`, body };
}
function alertCmd() {
  const st = readStatus(), gh = (args, input) => spawnSync("gh", args, { encoding: "utf8", input, timeout: 60000 });
  const r = gh(["issue", "list", "--label", "pipeline-alert", "--state", "open", "--json", "number,body", "--limit", "100"]);
  let issues = []; try { issues = JSON.parse(r.stdout || "[]"); } catch {}
  const issue = issues.find((i) => String(i.body || "").includes(ALERT_MARK)) || null, p = alertPlan(st.match_stop, issue);
  if (p.action === "open") { gh(["label", "create", "pipeline-alert", "--color", "B60205", "--force"]); gh(["issue", "create", "--title", p.title, "--label", "pipeline-alert", "--body-file", "-"], p.body); }
  else if (p.action === "comment") gh(["issue", "comment", String(issue.number), "--body-file", "-"], p.body);
  else if (p.action === "close") { gh(["issue", "comment", String(issue.number), "--body", p.body]); gh(["issue", "close", String(issue.number)]); }
  console.log(`match-desk alert: ${p.action}`);
}

/* ---------------- queue and status ---------------- */
function queueCmd(which, json) {
  const out = {};
  if (!which || which === "match-alias") { const s = M.openStore(STORE["match-alias"], M.aliasItemShard), un = M.loadUnresolved(DICT); out["match-alias"] = { ...M.aliasQueue(un, { items: s.items }).counts, dictionary: un.length ? DICT : `${DICT} (no dictionary here)` }; }
  if (!which || which === "match-range") { const s = M.openStore(STORE["match-range"], M.rangeShardOf), src = rangeRows(); const c = M.rangeQueue(src.rows, { records: rangeRecords, items: s.items, cfg: deskConfig().range }).counts; out["match-range"] = { ...c, usable: c.usable + src.usable, rows: src.all, corpus: src.all ? CORPUS : `${CORPUS} (no corpus here: set CVE_CORPUS)` }; }
  if (!which || which === "match-gold") { const s = openDeskStore("match-gold"); out["match-gold"] = G.goldQueue(s.items, { perCall: deskConfig().gold.per_call }).counts; }
  if (json) { console.log(JSON.stringify(out, null, 2)); return; }
  for (const [j, c] of Object.entries(out)) console.log(`${j}: ${c.queued} queued; ${JSON.stringify(c)}`);
}
async function statusCmd() {
  const desk = readJson(DESK_FILE, {}) || {}, cfg = deskConfig();
  for (const job of ["match-alias", "match-range", "match-gold"]) {
    const s = openDeskStore(job), d = desk[job] || {};
    console.log(`${job}: ${s.items.size} answer(s) on file ${JSON.stringify(tally([...s.items.values()]))}; backfill ${d.backfill_done_at ? "done " + d.backfill_done_at : "not done"}; last run ${d.last_run_at || "never"}`);
  }
  console.log(`ai ranges ${cfg.ai_source_proven ? "PROVEN (may clear)" : "unproven: they may flag affected, never clear"}; API billing ${cfg.api_enabled === false ? "off" : "on"}`);
  const t = Date.now();
  let lines = []; try { lines = readUsage(Date.UTC(new Date(t).getUTCFullYear(), new Date(t).getUTCMonth(), 1), t); } catch {}
  for (const j of ["match-alias", "match-range", "match-gold"]) { const s = jobSpend(lines, j, t), c = matchApiConfig(cfg, j, t), b = loadBatches(j); console.log(`API ${j}: $${s.usd} of its $${c.cap} cap this month (${s.calls} call(s)); ${b.batches.filter((x) => !x.ledgered).length} batch(es) in flight`); }
}

async function main() {
  const [cmd, job] = process.argv.slice(2), arg = (k) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : null; };
  if (cmd === "run") {
    if (!M.ROLES[job]) { console.error("usage: match-desk.mjs run <match-alias|match-range|match-gold> [--max N] [--minutes M] [--sync]"); process.exit(1); }
    await run(job, { max: arg("max") != null ? Number(arg("max")) : null, minutes: arg("minutes") != null ? Number(arg("minutes")) : null, mode: process.argv.includes("--sync") ? "sync" : null }); return;
  }
  if (cmd === "queue") return queueCmd(M.ROLES[job] ? job : null, process.argv.includes("--json"));
  if (cmd === "status") return statusCmd();
  if (cmd === "alert") return alertCmd();
  console.error("usage: match-desk.mjs run <match-alias|match-range|match-gold> [--max N] [--minutes M] [--sync] | queue [job] [--json] | status | alert"); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
