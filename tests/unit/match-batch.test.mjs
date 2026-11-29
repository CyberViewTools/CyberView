// The matching desks on the Message Batches API (scripts/match-desk.mjs run, batch mode) and their monthly caps. No network and
// no model: a fake batch API holds the submitted requests and answers each with the desk reply the direct-mode tests use (the
// quotes copied from GL.iNet's real advisory, tests/fixtures/match-desk/), wrapped in the documentation's batch result shape
// (https://platform.claude.com/docs/en/build-with-claude/batch-processing) and read by the client's own batchResultOf.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync, mkdtempSync, writeFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compact } from "../../scripts/lib/cve.mjs";
import * as M from "../../scripts/lib/match-desk.mjs";
import * as PR from "../../scripts/lib/match-prompts.mjs";
import * as API from "../../scripts/lib/claude-api.mjs";
import { run, deskConfig, alertPlan, requestKey, deskBudget, loadBatches } from "../../scripts/match-desk.mjs";

const FX = new URL("../fixtures/match-desk/", import.meta.url).pathname;
const rec = (id) => JSON.parse(readFileSync(join(FX, "records", `${id}.json`), "utf8"));
const GL = readFileSync(join(FX, "gl-inet-libcmcollect-set_traffic_config.md"), "utf8");
const GL_RAW = "https://raw.githubusercontent.com/gl-inet/CVE-issues/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md";
const IDS = ["CVE-2026-136869", "CVE-2026-136873", "CVE-2026-1467", "CVE-2026-109480", "CVE-2026-1200", "CVE-2025-6031"];
const ROWS = IDS.map((id) => compact(rec(id)));
const PRODS = M.recordProducts(ROWS[0]);
const GOOD = { p: PRODS.findIndex((p) => p.product === "GL-SFT1200"), status: "affected", all_versions: false, intro: "", intro_incl: true, fixed: "4.8.3", last: "", exact: [], quote: "GL-SFT1200 fixed in 4.8.3" };
const NOW = Date.parse("2026-11-29T12:00:00Z");
const tmp = () => mkdtempSync(join(tmpdir(), "match-batch-"));
const ROLES = [...PR.PROMPT_ROLES, ...PR.GOLD_ROLES];
const roleOf = (system) => ROLES.find((r) => system.startsWith(PR.rulesFor(r)));

/** The desk's replies, as the direct-mode tests give them. page: the advisory text served (a test may change it). */
function world({ page = GL, checker = "confirmed" } = {}) {
  return {
    page,
    fetchRecord: async (cve) => (IDS.includes(cve) ? rec(cve) : null),
    fetchPage: async function (url) { return url === GL_RAW ? { ok: true, status: 200, type: "text/plain; charset=utf-8", text: this.page } : { ok: false, code: "http-403" }; },
    reply(role, prompt) {
      if (role === "match-range-reader") return { found: true, ranges: [GOOD] };
      const n = JSON.parse(/THE RANGES TO CHECK \(JSON\) \(between the markers\):\n<<<[0-9a-f]+\n(.*)\n>>>/.exec(prompt)[1]).length;
      return { ranges: Array.from({ length: n }, (_, i) => ({ i, verdict: checker })) };
    },
  };
}
/** A fake Message Batches API: holds what is submitted; a batch ends when the test says so. */
function fakeBatches(w, { fail = null, errored = null } = {}) {
  const all = new Map(), log = { created: [], requests: [] };
  let n = 0;
  return {
    log, all,
    endAll() { for (const b of all.values()) b.processing_status = "ended"; },
    create: async (requests) => {
      if (fail) return fail;
      const id = `msgbatch_test${++n}`; all.set(id, { id, requests, processing_status: "in_progress" }); log.created.push(id); log.requests.push(...requests);
      return { ok: true, id, created_at: new Date(NOW).toISOString(), expires_at: null, processing_status: "in_progress" };
    },
    get: async (id) => { const b = all.get(id); return b ? { ok: true, batch: { id, processing_status: b.processing_status, results_url: `https://api.anthropic.com/v1/messages/batches/${id}/results` } } : { ok: false, code: "http-404" }; },
    results: async (b) => {
      const x = all.get(b.id);
      return { ok: true, results: x.requests.map((q) => {
        const p = `${q.params.system[0].text}\n${q.params.messages[0].content}`, role = roleOf(q.params.system[0].text);
        if (errored && errored[role]) return API.batchResultOf({ custom_id: q.custom_id, result: errored[role] });
        const text = JSON.stringify(w.reply(role, p));
        return API.batchResultOf({ custom_id: q.custom_id, result: { type: "succeeded", message: { id: "msg_x", type: "message", role: "assistant", model: q.params.model, content: [{ type: "text", text }], stop_reason: "end_turn", stop_sequence: null, usage: { input_tokens: 3000, output_tokens: 200, cache_read_input_tokens: 700, cache_creation_input_tokens: 0 } } } });
      }) };
    },
  };
}
function setup(o = {}) {
  const d = tmp(), corpus = tmp(), status = join(d, "status.json"); writeFileSync(status, "{}");
  writeFileSync(join(corpus, "2026.jsonl"), ROWS.filter((r) => r.id.startsWith("CVE-2026")).map((r) => JSON.stringify(r)).join("\n") + "\n");
  writeFileSync(join(corpus, "2025.jsonl"), ROWS.filter((r) => r.id.startsWith("CVE-2025")).map((r) => JSON.stringify(r)).join("\n") + "\n");
  const w = world(o), api = fakeBatches(w, o), lines = [], calls = [];
  const deps = { fetchRecord: w.fetchRecord, fetchPage: (u) => w.fetchPage(u), call: async (...a) => { calls.push(a); return { ok: false, error: true }; }, batch: api, record: (l) => lines.push(l), spend: () => o.spent || 0 };
  const opts = { deps, corpus, storeDir: join(d, "range"), statusFile: status, deskFile: join(d, "desk.json"), batchDir: join(d, "batches"), writeLog: () => {}, log: () => {}, now: () => NOW, ...(o.cfg ? { cfg: o.cfg } : {}) };
  const items = () => M.openStore(join(d, "range"), M.rangeShardOf).items;
  return { d, w, api, lines, calls, opts, items, status };
}

test("batch mode: a run submits and returns; the next collects and asks the check; the third applies it through the same checks", async () => {
  const s = setup(), cve = "CVE-2026-136869";
  const r1 = await run("match-range", s.opts);
  assert.equal(s.calls.length, 0, "no direct call: everything goes through the batch");
  assert.equal(s.api.log.created.length, 1); assert.equal(s.api.log.requests.length, 1);
  assert.deepEqual(r1.batch.requests, 1); assert.equal(r1.more, false, "a batch run never re-dispatches: the next run is the hourly one");
  const it1 = s.items().get(cve);
  assert.equal(it1.status, "pending"); assert.equal(it1.pending.batch, "msgbatch_test1"); assert.equal(it1.page.sha256, M.sha256(PR.pageForModel(M.pageText(GL, "text/plain"))));
  assert.equal(Date.parse(it1.next_at) - NOW, 26 * 36e5, "an item whose batch never comes back is asked again after 26 hours");
  const req = s.api.log.requests[0];
  assert.match(req.custom_id, API.CUSTOM_ID); assert.equal(req.params.model, "claude-sonnet-5-5", "the backfill reader: Sonnet");
  assert.deepEqual(req.params.system[0].cache_control, { type: "ephemeral" });
  const file = JSON.parse(readFileSync(join(s.d, "batches", "match-range.json"), "utf8"));
  assert.ok(!JSON.stringify(file).includes("GL-SFT1200 fixed"), "the batch file holds no prompt, page or reply");
  assert.ok(file.batches[0].est_usd > 0 && file.batches[0].ledgered === false);
  assert.equal(r1.budget.reserved, file.batches[0].est_usd, "a batch in flight counts toward the cap");
  // nothing ended yet: the run reads the batch and waits
  const r2 = await run("match-range", s.opts);
  assert.equal(s.api.log.created.length, 1); assert.equal(s.items().get(cve).status, "pending"); assert.equal(r2.collected, 0);
  s.api.endAll();
  const r3 = await run("match-range", s.opts);
  assert.equal(r3.collected, 1); assert.equal(s.lines.length, 1);
  const l = s.lines[0]; assert.deepEqual([l.role, l.via, l.served, l.in, l.out, l.cache_read, l.last], ["match-range-reader", "batch", "api", 3000, 200, 700, ""]);
  assert.equal(l.cost, Math.round(((3000 * 2 + 200 * 10 + 700 * 0.1) / 1e6) * 0.5 * 1e4) / 1e4, "half price, Sonnet 5.5 cache hits at $0.10");
  const it3 = s.items().get(cve);
  assert.equal(it3.status, "pending", "the reader's answer passed the script check; the check waits in the second batch");
  assert.equal(s.api.log.created.length, 2); assert.equal(roleOf(s.api.log.requests[1].params.system[0].text), "match-range-checker");
  assert.deepEqual(it3.pending.used, ["msgbatch_test1"]);
  s.api.endAll();
  const r4 = await run("match-range", s.opts);
  const it4 = s.items().get(cve);
  assert.equal(it4.status, "approved"); assert.equal(it4.check.ok, true); assert.deepEqual(it4.proposal.ranges.map((x) => [x.fixed, x.quote]), [["4.8.3", "GL-SFT1200 fixed in 4.8.3"]]);
  assert.equal(it4.pending, undefined, "a decided item carries no batch marker");
  assert.equal(s.lines.length, 2, "each result is ledgered once, though batch 1 was read again for the replay");
  assert.equal(loadBatches("match-range", join(s.d, "batches")).batches.length, 0, "batches no item needs are dropped");
  assert.equal(r4.stop, null); assert.ok(JSON.parse(readFileSync(join(s.d, "desk.json"), "utf8"))["match-range"].backfill_done_at, "the latch waits until nothing is in flight");
  assert.equal(JSON.parse(readFileSync(s.status, "utf8")).match_stop, undefined);
});

test("batch mode: the answer is applied to the page fetched again; a changed page is a new request, never the old answer", async () => {
  const s = setup(), cve = "CVE-2026-136869";
  await run("match-range", s.opts); s.api.endAll();
  s.w.page = GL.replace("GL-SFT1200 fixed in 4.8.3", "GL-SFT1200 fixed in 4.8.4");
  await run("match-range", s.opts);
  assert.equal(s.api.log.created.length, 2); assert.equal(roleOf(s.api.log.requests[1].params.system[0].text), "match-range-reader", "read again");
  assert.notEqual(s.items().get(cve).page.sha256, M.sha256(PR.pageForModel(M.pageText(GL, "text/plain"))));
  assert.notEqual(requestKey("match-range-reader", "claude-sonnet-5-5", PR.rangeReaderPrompt({ cve, desc: "", products: PRODS, url: GL_RAW, text: "a" })),
    requestKey("match-range-reader", "claude-sonnet-5-5", PR.rangeReaderPrompt({ cve, desc: "", products: PRODS, url: GL_RAW, text: "b" })));
  assert.equal(requestKey("r", "m", PR.wrap("X", "same")), requestKey("r", "m", PR.wrap("X", "same")), "the nonce is not part of a request's identity");
});

test("batch mode: an errored or expired result is a failed item retried by the backoff; a no-credit result stops the desk", async () => {
  const s = setup({ errored: { "match-range-reader": { type: "errored", error: { type: "error", error: { type: "overloaded_error", message: "Overloaded" } } } } });
  await run("match-range", s.opts); s.api.endAll(); await run("match-range", s.opts);
  const it = s.items().get("CVE-2026-136869");
  assert.equal(it.status, "failed"); assert.equal(it.code, "reader-call-failed"); assert.equal(it.tries, 1); assert.ok(Date.parse(it.next_at) > NOW);
  const c = setup({ errored: { "match-range-reader": { type: "errored", error: { type: "error", error: { type: "billing_error", message: "..." } } } } });
  await run("match-range", c.opts); c.api.endAll(); const r = await run("match-range", c.opts);
  assert.equal(r.stop, "no credit"); assert.equal(JSON.parse(readFileSync(c.status, "utf8")).match_stop["match-range"].reason, "no credit");
});

test("batch mode: a refused submission leaves every item as it was, and stops for no credit", async () => {
  const s = setup({ fail: { ok: false, code: "no-credit", credit: true } });
  const r = await run("match-range", s.opts);
  assert.equal(r.stop, "no credit"); assert.equal(s.items().get("CVE-2026-136869"), undefined, "not marked pending: asked again next run");
  assert.equal(loadBatches("match-range", join(s.d, "batches")).batches.length, 0);
});

test("the monthly cap: at the cap a desk starts nothing and raises one alert; under it, a batch that would pass it is not sent", async () => {
  const s = setup({ spent: 8 });   // match-range's November cap is $8
  const r = await run("match-range", s.opts);
  assert.equal(r.stop, "monthly cap reached"); assert.equal(s.api.log.created.length, 0); assert.equal(s.calls.length, 0);
  const st = JSON.parse(readFileSync(s.status, "utf8")).match_stop;
  assert.deepEqual([st["match-range"].reason, st["match-range"].detail], ["monthly cap reached", "$8 of $8 this month"]);
  const p = alertPlan(st, null);
  assert.equal(p.action, "open"); assert.match(p.title, /monthly cap reached/); assert.match(p.body, /match\.api\.monthly_usd_cap/);
  assert.equal(alertPlan(st, { number: 9, body: p.body }).action, "none", "one alert: the open issue already says it");
  assert.equal(alertPlan({ ...st, "match-alias": { reason: "no credit", at: "t" } }, { number: 9, body: p.body }).action, "comment", "a new reason is added");
  // just under the cap: the request's estimate does not fit, so nothing is sent and nothing is marked
  const u = setup({ spent: 7.9999 });
  const r2 = await run("match-range", u.opts);
  assert.equal(r2.stop, "monthly cap reached"); assert.equal(u.api.log.created.length, 0); assert.equal(u.items().get("CVE-2026-136869"), undefined);
  // in direct mode the cap is checked before every call
  const v = setup({ spent: 8 }); delete v.opts.deps.batch;
  const r3 = await run("match-range", v.opts);
  assert.equal(r3.stop, "monthly cap reached"); assert.equal(v.calls.length, 0);
  const b = deskBudget(5, 1, [{ est_usd: 2, ledgered: false }, { est_usd: 9, ledgered: true }]);
  assert.equal(b.left(), 2); b.add(1); b.release(2); assert.equal(b.left(), 3);
});

test("the alias desk in batch mode: up to 25 names across vendors in one request; the check comes back to the same batch of names", async () => {
  const DICT = join(FX, "dictionary"), UN = M.loadUnresolved(DICT), d = tmp(), status = join(d, "status.json"); writeFileSync(status, "{}");
  const answer = { linux: "linux:linux_kernel", windows_11_26h2: "unsure", office_ltsc_2021: "new", "365_apps_for_enterprise": "microsoft:365_apps", thunderbird: "rpm:redhat/thunderbird" };
  const w = { reply(role, prompt) {
    const data = JSON.parse(/\(between the markers\):\n<<<[0-9a-f]+\n(.*)\n>>>/.exec(prompt)[1]);
    if (role === "match-alias-proposer") return { answers: data.map((x) => ({ n: x.n, to: answer[UN.find((u) => u.product === x.name).key], why: "names agree" })) };
    return { verdicts: data.map((x) => ({ n: x.n, verdict: x.proposed === "rpm:redhat/thunderbird" ? "reject" : "approve", code: "same-product" })) };
  } };
  const api = fakeBatches(w), lines = [];
  const o = { deps: { fetchRecord: async () => null, fetchPage: async () => ({ ok: false }), call: async () => ({ ok: false, error: true }), batch: api, record: (l) => lines.push(l), spend: () => 0 },
    dictDir: DICT, storeDir: join(d, "alias"), statusFile: status, deskFile: join(d, "desk.json"), batchDir: join(d, "batches"), writeLog: () => {}, log: () => {}, now: () => NOW };
  await run("match-alias", o);
  assert.equal(api.log.requests.length, 1, "five names of three vendors, one request");
  const names = JSON.parse(/\(between the markers\):\n<<<[0-9a-f]+\n(.*)\n>>>/.exec(api.log.requests[0].params.messages[0].content)[1]);
  assert.equal(names.length, 5); assert.ok(new Set(names.map((x) => x.vendor)).size >= 3);
  api.endAll(); await run("match-alias", o);
  assert.equal(api.log.requests.length, 2); assert.equal(roleOf(api.log.requests[1].params.system[0].text), "match-alias-checker");
  api.endAll(); await run("match-alias", o);
  const items = M.openStore(join(d, "alias"), M.aliasItemShard).items, st = (k) => items.get(k).status;
  assert.deepEqual([st("linux|linux"), st("microsoft|windows_11_26h2"), st("microsoft|office_ltsc_2021"), st("microsoft|365_apps_for_enterprise"), st("mozilla|thunderbird"), st("apple|visionos")],
    ["approved", "unsure", "new-product", "approved", "rejected", "new-product"], "the same answers as a direct run");
  assert.equal(lines.length, 2); assert.ok(lines.every((l) => l.via === "batch" && l.job === "match-alias"));
  assert.equal(api.log.requests.length, 2, "no request was sent twice");
  assert.equal(deskConfig().alias.batch, 25);
});

test("the gold desk in batch mode: both labellers in one batch, never shown the verdict; their agreement is the label once both answers are in", async () => {
  const G = await import("../../scripts/lib/match-gold.mjs");
  const glCase = (version, verdict) => G.newGoldCase({ case_id: G.caseId("CVE-2026-136869", "gl.inet:gl-sft1200", version), cve: "CVE-2026-136869", vendor: "GL.iNet", product: "GL-SFT1200", product_id: "gl.inet:gl-sft1200", strength: "A", version, verdict, stratum: `${verdict}|generic|A|cna+ai` }, "2026-11-29T00:00:00Z");
  const d = tmp(), store = G.openCaseStore(join(d, "gold"), "gold"), a = glCase("4.8.2", "affected"), b = glCase("4.8.3", "not_affected");
  store.put(a.case_id, a); store.put(b.case_id, b); store.save();
  const w = world(); w.reply = () => ({ answers: [{ n: 0, answer: "affected", quote: "GL-SFT1200 fixed in 4.8.3" }, { n: 1, answer: "not_affected", quote: "GL-SFT1200 fixed in 4.8.3" }] });
  const api = fakeBatches(w), lines = [], status = join(d, "status.json"); writeFileSync(status, "{}");
  const o = { deps: { fetchRecord: w.fetchRecord, fetchPage: (u) => w.fetchPage(u), call: async () => ({ ok: false, error: true }), batch: api, record: (l) => lines.push(l), spend: () => 0 },
    storeDir: join(d, "gold"), statusFile: status, deskFile: join(d, "desk.json"), batchDir: join(d, "batches"), writeLog: () => {}, log: () => {}, now: () => NOW };
  await run("match-gold", o);
  assert.deepEqual(api.log.requests.map((q) => [roleOf(q.params.system[0].text), q.params.model]), [["match-gold-labeller-1", "claude-sonnet-5-5"], ["match-gold-labeller-2", "claude-opus-5-5"]]);
  for (const q of api.log.requests) assert.ok(!q.params.messages[0].content.includes("cna+ai") && !q.params.messages[0].content.includes("verdict"), "never the verdict or its stratum");
  const pend = G.openCaseStore(join(d, "gold"), "gold").items;
  assert.ok([...pend.values()].every((c) => c.status === "pending"));
  assert.equal(GOLD_QUEUE(G, pend).counts.waiting, 2, "waiting cases are not queued again");
  api.endAll(); const r = await run("match-gold", o);
  const done = G.openCaseStore(join(d, "gold"), "gold").items;
  assert.deepEqual([...done.values()].map((c) => [c.version, c.status, c.label]).sort(), [["4.8.2", "agreed", "affected"], ["4.8.3", "agreed", "not_affected"]]);
  assert.equal(lines.length, 2); assert.deepEqual(lines.map((l) => l.model).sort(), ["claude-opus-5-5", "claude-sonnet-5-5"]);
  assert.equal(r.stop, null); assert.equal(loadBatches("match-gold", join(d, "batches")).batches.length, 0);
});
const GOLD_QUEUE = (G, items) => G.goldQueue(items, { now: NOW, perCall: 6 });
