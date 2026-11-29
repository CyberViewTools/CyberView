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
// Billing: the API key only (CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY on the GitHub runner), never the subscription, with no
// monthly cap of its own; a call refused for no credit or the key's own limit ends the run and records match_stop in
// data/status.json, which `alert` turns into a pipeline-alert issue. Every call is a usage-ledger line under its job name, so
// `node scripts/budget.mjs status` shows the spend. Model replies and page text are never logged or printed.
// Run (normally by .github/workflows/match-desk.yml; behind a proxy add NODE_USE_ENV_PROXY=1):
//   match-gold   the gold set (schema 12.4): the cases scripts/match-gold.mjs sampled are labelled from their vendor advisory by
//                match-gold-labeller-1 (Sonnet) and match-gold-labeller-2 (Opus), separately, neither shown CyberView's verdict;
//                every quote checked word for word; agreement is the label, the rest goes to the owner (scripts/match-review.mjs).
//                Stored in data/match/gold/<year>.json (scripts/lib/match-gold.mjs).
//   node scripts/match-desk.mjs run <match-alias|match-range|match-gold> [--max N] [--minutes M]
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
  alias: { max_items: 400, concurrency: 3, batch: M.ALIAS_BATCH }, range: { max_items: 150, concurrency: 4, links: 2, structured_vendors: ["Red Hat"], structured_assigners: ["redhat"] },
  gold: { max_groups: 60, concurrency: 3, per_call: 6, links: 2, sample_pct: 5, min_checked: 20, precision: 0.99 } };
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
    const text = PR.pageForModel(M.pageText(pg.text, pg.type));
    if (!M.pageRelevant(text, cve, products)) { tried.push({ url: l.url, code: "not-relevant" }); continue; }
    use = { link: l, text }; break;
  }
  if (!use) return unreachable === links.length ? { ...M.failed(base, "unreachable", tried[0].code, now), tried } : { ...base, status: "not-relevant", tried, decided_at: at, tries: 0, next_at: null };
  const page = { url: use.link.url, read: use.link.fetch, sha256: M.sha256(use.text), chars: use.text.length, fetched_at: at };
  // a record that changed (CISA adds scores, a reference is added) with the same advisory page and the same products keeps its
  // answer: nothing the models read has changed, so no call is made again
  if (q.reason === "changed" && M.TERMINAL.has(prev.status) && prev.page && prev.page.sha256 === page.sha256 && prev.advisory === page.url && JSON.stringify(prev.products || []) === JSON.stringify(products))
    return { ...prev, upd: base.upd, rechecked_at: at };
  const input = { cve, desc: row.desc, products, url: use.link.url, text: use.text }, roles = M.ROLES["match-range"];
  const c1 = callId(), r1 = await deps.call(roles.propose, PR.rangeReaderPrompt(input), { job: "match-range", batch: cve, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.propose) });
  if (r1.credit) { ctx.halt("no credit"); return null; }
  if (r1.limit) { ctx.halt("usage limit reached"); return null; }
  if (!r1.ok) return { ...M.failed(base, "failed", r1.error ? "reader-call-failed" : "reader-no-json", now), advisory: page.url, page };
  const chk = M.checkRangeProposal(r1.json, { text: use.text, products });
  const proposal = { role: roles.propose, model: modelOf(ctx, roles.propose), call: c1, at, ranges: chk.ranges, dropped: chk.dropped };
  if (chk.bad) return { ...M.failed(base, "failed", `reader-${chk.bad}`, now), advisory: page.url, page };
  if (!chk.found) return { ...base, advisory: page.url, page, proposal, status: "no-versions", decided_at: at, tries: 0, next_at: null };
  if (!chk.ranges.length) return { ...base, advisory: page.url, page, proposal, status: "no-usable-ranges", decided_at: at, tries: 0, next_at: null };
  const c2 = callId(), r2 = await deps.call(roles.check, PR.rangeCheckerPrompt(input, chk.ranges), { job: "match-range", batch: cve, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.check) });
  if (r2.credit) { ctx.halt("no credit"); return null; }
  if (r2.limit) { ctx.halt("usage limit reached"); return null; }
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
  if (r1.credit) { ctx.halt("no credit"); return []; }
  if (r1.limit) { ctx.halt("usage limit reached"); return []; }
  if (!r1.ok) return allFailed(r1.error ? "proposer-call-failed" : "proposer-no-json");
  const p = M.checkAliasProposal(r1.json, batch);
  if (p.bad) return allFailed(`proposer-${p.bad}`);
  const prop = { role: roles.propose, model: modelOf(ctx, roles.propose), call: c1, at };
  const ans = new Map(p.answers.map((a) => [a.n, a])), drop = new Map(p.dropped.map((d) => [d.n, d.code]));
  const ask = p.answers.filter((a) => a.to !== "unsure");
  let ver = { bad: null, by: new Map() }, c2 = "";
  if (ask.length) {
    c2 = callId(); const r2 = await deps.call(roles.check, PR.aliasCheckerPrompt(batch, ask), { job: "match-alias", batch: batch[0].u.vendor_key || batch[0].u.key, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, roles.check) });
    if (r2.credit) { ctx.halt("no credit"); return []; }
    if (r2.limit) { ctx.halt("usage limit reached"); return []; }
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
    const text = PR.pageForModel(M.pageText(pg.text, pg.type));
    if (!M.pageRelevant(text, g.cve, name)) { tried.push({ url: l.url, code: "not-relevant" }); continue; }
    use = { link: l, text }; break;
  }
  if (!use) return unreachable === links.length ? all((c) => ({ ...M.failed(c, "unreachable", tried[0].code, now), tried })) : all((c) => ({ ...c, status: "set-aside", set_aside: "not-relevant", tried, tries: 0, next_at: null, code: "not-relevant", decided_at: at }));
  const page = { url: use.link.url, read: use.link.fetch, sha256: M.sha256(use.text), chars: use.text.length, fetched_at: at }, versions = cs.map((c) => c.version);
  const input = { cve: g.cve, vendor: g.vendor, product: g.product, versions, url: use.link.url, text: use.text };
  const ask = (role) => deps.call(role, PR.goldLabellerPrompt(role, input), { job: "match-gold", batch: g.cve, timeoutMs: ctx.timeoutMs(), model: modelOf(ctx, role) });
  const c1 = callId(), c2 = callId(), [r1, r2] = await Promise.all([ask(roles.label1), ask(roles.label2)]);
  if (r1.credit || r2.credit) { ctx.halt("no credit"); return []; }
  if (r1.limit || r2.limit) { ctx.halt("usage limit reached"); return []; }
  for (const [r, k] of [[r1, 1], [r2, 2]]) if (!r.ok) return all((c) => ({ ...M.failed(c, "failed", `labeller-${k}-${r.error ? "call-failed" : "no-json"}`, now), advisory: use.link.url }));
  const a = G.checkLabels(r1.json, { versions, page: use.text }), b = G.checkLabels(r2.json, { versions, page: use.text });
  for (const [x, k] of [[a, 1], [b, 2]]) if (x.bad) return all((c) => ({ ...M.failed(c, "failed", `labeller-${k}-${x.bad}`, now), advisory: use.link.url }));
  const meta = (role, call) => ({ role, model: modelOf(ctx, role), call, at });
  return cs.map((c, n) => {
    const l1 = a.labels[n], l2 = b.labels[n];
    return [c.case_id, G.settleCase(c, { answer: l1.answer, quote: l1.quote, code: l1.code, ...meta(roles.label1, c1) }, { answer: l2.answer, quote: l2.quote, code: l2.code, ...meta(roles.label2, c2) }, { advisory: use.link.url, page, at: nowIso() })];
  });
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
/** One desk run. deps: { call, fetchPage, fetchRecord } (tests inject them; default: oneShot and the network). Returns
 *  { note, stop, more, results, queue }. Stamps last_<job>_at and <job>_note in status.json, match_stop when it stopped for
 *  no credit or a limit (cleared after a run that answered), the desk file and a run log. */
export async function run(job, { deps = null, cfg = deskConfig(), max = null, minutes = null, now = Date.now, storeDir = STORE[job], dictDir = DICT, corpus = CORPUS,
  covered = new Set(), statusFile = join(DATA, "status.json"), deskFile = DESK_FILE, models: models_ = null, writeLog = (l) => writeRunLog(job, l), log = console.log } = {}) {
  if (!M.ROLES[job]) throw new Error(`match-desk: unknown job ${job}`);
  const startedAt = nowIso(), t0 = now(), deadline = t0 + Math.max(1, Number(minutes ?? cfg.run_minutes) || 40) * 60000, reserve = Math.max(1, Number(cfg.reserve_minutes) || 5) * 60000;
  const D = deps || (await realDeps());
  const store = openDeskStore(job, storeDir, cfg);
  let halted = null; const results = [], pages = [];
  // the desk's own latch: until its backfill queue first empties the proposers run on their backfill_model (Sonnet)
  const backfill = !((readJson(deskFile, {}) || {})[job] || {}).backfill_done_at, models = models_ || MODELS;
  const ctx = { deps: D, cfg, now, backfill, model: (role) => modelFor(role, backfill, models), halt: (r) => { if (!halted) halted = r; }, timeoutMs: () => Math.max(1000, Math.min(Math.max(...Object.values(M.ROLES[job]).map(roleMs)), deadline - now() - 20000)) };
  const stop = () => !!halted || deadline - now() < reserve;
  let saved = 0; const done = () => { if (++saved % 10 === 0) store.save(); };
  let queue, again;
  if (job === "match-gold") {
    const gq = () => G.goldQueue(store.items, { now: now(), perCall: cfg.gold.per_call });
    const q = gq(); queue = { ...q.counts };
    const list = q.queue.slice(0, Math.max(0, Number(max ?? cfg.gold.max_groups) || 0));
    log(`match-gold: labeller 1 on ${ctx.model(M.ROLES[job].label1)}, labeller 2 on ${ctx.model(M.ROLES[job].label2)}`);
    log(`match-gold: ${q.counts.queued + q.counts.retry} case(s) to label in ${q.counts.groups} group(s) (${q.counts.labelled} labelled, ${q.counts.owner} waiting for the owner, ${q.counts.set_aside} set aside); this run takes ${list.length} group(s)`);
    await pool(list, cfg.gold.concurrency, async (g) => {
      const out = await goldGroup(g, { ...ctx, cases: store.items });
      for (const [k, it] of out) { store.put(k, it); results.push(it); if (it.advisory && it.page && !pages.includes(it.advisory)) pages.push(it.advisory); }
      if (out.length) done();
    }, stop);
    again = () => { const c = gq().counts; return { ...c, queued: c.queued + c.retry }; };
  } else if (job === "match-range") {
    const src = rangeRows(corpus), records = (r) => rangeRecords(r), rc = { ...cfg.range };
    const q = M.rangeQueue(src.rows, { records, items: store.items, covered, cfg: rc, now: now() });
    queue = { ...q.counts, usable: q.counts.usable + src.usable, rows: src.all };
    const list = q.queue.slice(0, Math.max(0, Number(max ?? cfg.range.max_items) || 0));
    log(`match-range: ${backfill ? "backfill" : "hourly"}, reader on ${ctx.model(M.ROLES[job].propose)}, check on ${ctx.model(M.ROLES[job].check)}`);
    log(`match-range: ${q.counts.queued} CVE(s) queued of ${src.all} corpus rows (${q.counts.candidates} without usable versions; ${q.counts.structured} left to a vendor's CSAF; ${q.counts.decided} answered); this run takes ${list.length}`);
    await pool(list, cfg.range.concurrency, async (x) => {
      const it = await rangeItem(x, { ...ctx, prev: store.items.get(x.cve) });
      if (it) { store.put(x.cve, it); results.push(it); if (it.page) pages.push(it.page.url); done(); }
    }, stop);
    again = () => M.rangeQueue(src.rows, { records, items: store.items, covered, cfg: rc, now: now() }).counts;
  } else {
    const un = M.loadUnresolved(dictDir), dict = M.loadDictionary(dictDir), ix = M.candidateIndex(dict.products);
    const q = M.aliasQueue(un, { items: store.items, now: now() });
    queue = { ...q.counts };
    const take = q.queue.slice(0, Math.max(0, Number(max ?? cfg.alias.max_items) || 0)), withC = [];
    for (const x of take) {
      const ids = ((dict.aliases.get(x.u.key) || []).map((t) => t.id)), c = M.candidates(x.u, ix, x.u.reason === "ambiguous" ? ids : []);
      // nothing in the dictionary could be this product: the rule-made id stands, decided by the script with no model call
      if (!c.length) { const it = { vendor: x.u.vendor || "", product: x.u.product || "", vendor_key: x.u.vendor_key || "", key: x.u.key, rule_id: x.u.id || null, rule_reason: x.u.reason || "", cves: x.u.cves || 0, candidates: [], to: "new", status: "new-product", code: "no-candidates", by: "script", decided_at: nowIso(), tries: 0, next_at: null }; store.put(M.aliasKeyOf(x.u), it); results.push(it); continue; }
      withC.push({ ...x, candidates: c });
    }
    const batches = M.aliasBatches(withC, cfg.alias.batch).map((b) => b.map((x) => ({ u: x.u, candidates: x.candidates })));
    log(`match-alias: ${backfill ? "backfill" : "hourly"}, proposer on ${ctx.model(M.ROLES[job].propose)}, check on ${ctx.model(M.ROLES[job].check)}`);
    log(`match-alias: ${q.counts.queued} name(s) queued of ${q.counts.names} unresolved; this run takes ${take.length} (${take.length - withC.length} with no candidate, decided by script; ${batches.length} batch(es) for the model)`);
    await pool(batches, cfg.alias.concurrency, async (b) => {
      for (const [k, it] of await aliasBatch(b, { ...ctx, prev: store.items })) { store.put(k, it); results.push(it); }
      done();
    }, stop);
    again = () => M.aliasQueue(un, { items: store.items, now: now() }).counts;
  }
  store.save();
  const left = again(), late = !halted && deadline - now() < reserve;
  // the backfill: until a run ends with an empty queue the desk asks for another run straight away (match-desk.yml dispatches
  // one); after that it runs hourly on new and changed input only
  const desk = readJson(deskFile, {}) || {}, d = desk[job] || {};
  if (!d.backfill_done_at && left.queued === 0 && !halted) d.backfill_done_at = nowIso();
  Object.assign(d, { last_run_at: nowIso(), queue: left.queued, counts: tally([...store.items.values()]) });
  writeJson(deskFile, { ...desk, v: M.V, [job]: d });
  const more = !halted && !d.backfill_done_at && left.queued > 0;
  const t = tally(results), note = `${Object.entries(t).map(([k, v]) => `${k} ${v}`).join(", ") || "nothing to do"}; ${left.queued} left in the queue${d.backfill_done_at ? "" : " (backfill)"}${halted ? `; stopped: ${halted}` : late ? "; stopped at the time limit" : ""}`;
  try {
    const st = readStatus(), k = job.replace(/-/g, "_");
    st[`last_${k}_at`] = nowIso(); st[`${k}_note`] = note.slice(0, 300);
    const ms = { ...(st.match_stop || {}) };
    if (halted) ms[job] = { reason: halted, at: nowIso() }; else if (results.some((r) => r.proposal || (Array.isArray(r.labels) && r.labels.length))) delete ms[job];
    if (Object.keys(ms).length) st.match_stop = ms; else delete st.match_stop;
    writeJson(statusFile, st);
  } catch (e) { log(`match-desk: status not written (${String((e && e.name) || "Error")})`); }
  try { writeLog(runLog({ job, startedAt, finishedAt: nowIso(), results, queue: left, note, pages })); } catch (e) { log(`match-desk: run log not written (${String((e && e.name) || "Error")})`); }
  if (process.env.GITHUB_OUTPUT && deps == null) appendFileSync(process.env.GITHUB_OUTPUT, `more=${more}\nstop=${halted ? halted.replace(/\s+/g, "-") : ""}\n`);
  log(`CyberView ${job}: ${note}`);
  return { note, stop: halted, more, results, queue: left, backfill };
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
async function realDeps() {
  const { oneShot } = await import("./lib/oneshot.mjs");
  return { call: (role, prompt, o) => oneShot(role, prompt, o), fetchPage, fetchRecord };
}

/* ---------------- alerts ---------------- */
export const ALERT_MARK = "<!-- match-desk:stop -->";
/** Pure: what to do with the pipeline-alert for the desks. stop: status.match_stop; issue: the open issue carrying ALERT_MARK
 *  or null. -> { action: "open" | "comment" | "close" | "none", title, body } */
export function alertPlan(stop, issue) {
  const jobs = Object.entries(stop || {});
  if (!jobs.length) return issue ? { action: "close", body: "Recovered: the matching desks answered again on the API key." } : { action: "none" };
  const lines = jobs.map(([j, s]) => `- ${j}: ${s.reason} (at ${s.at})`).join("\n");
  const credit = jobs.some(([, s]) => /credit/.test(s.reason));
  const body = `${ALERT_MARK}\n**The matching desks stopped early: ${credit ? "the API key has no credit left" : "the API key hit its own limit"}.**\n\n${lines}\n\nThey bill only the API key (CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY) and have no monthly cap of their own (match schema 13), so they stop only for this. ${credit ? "Add credit to the API account;" : "The limit resets on its own;"} the next run (hourly, or Run workflow on match-desk.yml) carries on where they stopped, and this issue closes itself after a run that answers.`;
  return issue ? { action: "comment", body } : { action: "open", title: `Pipeline: matching desks stopped (${credit ? "no API credit" : "API key limit"})`, body };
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
  const { readUsage, jobSpend } = await import("./lib/usage.mjs"), t = Date.now();
  let lines = []; try { lines = readUsage(Date.UTC(new Date(t).getUTCFullYear(), new Date(t).getUTCMonth(), 1), t); } catch {}
  for (const j of ["match-alias", "match-range", "match-gold"]) { const s = jobSpend(lines, j, t); console.log(`API ${j}: $${s.usd} this month (${s.calls} call(s))`); }
}

async function main() {
  const [cmd, job] = process.argv.slice(2), arg = (k) => { const i = process.argv.indexOf("--" + k); return i > 0 ? process.argv[i + 1] : null; };
  if (cmd === "run") {
    if (!M.ROLES[job]) { console.error("usage: match-desk.mjs run <match-alias|match-range|match-gold> [--max N] [--minutes M]"); process.exit(1); }
    await run(job, { max: arg("max") != null ? Number(arg("max")) : null, minutes: arg("minutes") != null ? Number(arg("minutes")) : null }); return;
  }
  if (cmd === "queue") return queueCmd(M.ROLES[job] ? job : null, process.argv.includes("--json"));
  if (cmd === "status") return statusCmd();
  if (cmd === "alert") return alertCmd();
  console.error("usage: match-desk.mjs run <match-alias|match-range|match-gold> [--max N] [--minutes M] | queue [job] [--json] | status | alert"); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
