// The direct Claude API client of the matching desks (scripts/lib/claude-api.mjs). No network and no model: fetch is injected.
// The response shapes are the official documentation's own examples (read 2026-11-29):
//   a message: https://platform.claude.com/docs/en/build-with-claude/working-with-messages ("Basic request and response"),
//     with the usage fields of https://platform.claude.com/docs/en/build-with-claude/prompt-caching (cache_creation_input_tokens,
//     cache_read_input_tokens);
//   an error: https://platform.claude.com/docs/en/api/errors ("Error shapes", "Error codes");
//   a batch and its results: https://platform.claude.com/docs/en/build-with-claude/batch-processing (the create response and
//     the succeeded results line, verbatim).
// Only the text of a reply is replaced by a desk's JSON answer, with a quote copied from GL.iNet's real advisory
// (tests/fixtures/match-desk/).
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import * as API from "../../scripts/lib/claude-api.mjs";
import * as PR from "../../scripts/lib/match-prompts.mjs";
import * as M from "../../scripts/lib/match-desk.mjs";
import { compact } from "../../scripts/lib/cve.mjs";
import { estimateCost, PRICES, BATCH_DISCOUNT, limitHits } from "../../scripts/lib/usage.mjs";

const ROOT = new URL("../../", import.meta.url).pathname, FX = new URL("../fixtures/match-desk/", import.meta.url).pathname;
const MODELS = JSON.parse(readFileSync(join(ROOT, "config", "models.json"), "utf8"));
const GL = readFileSync(join(FX, "gl-inet-libcmcollect-set_traffic_config.md"), "utf8");
const ROW = compact(JSON.parse(readFileSync(join(FX, "records", "CVE-2026-136869.json"), "utf8")));
const PRODUCTS = M.recordProducts(ROW);
const GL_RAW = "https://raw.githubusercontent.com/gl-inet/CVE-issues/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md";
const ENV = { [API.KEY_ENV]: "sk-test-not-a-key", [API.WORKSPACE_ENV]: "wrkspc_01Test" };
const ANSWER = { found: true, ranges: [{ p: PRODUCTS.findIndex((p) => p.product === "GL-SFT1200"), status: "affected", all_versions: false, intro: "", intro_incl: true, fixed: "4.8.3", last: "", exact: [], quote: "GL-SFT1200 fixed in 4.8.3" }] };
// the documentation's message, its text replaced by the desk's answer and its usage given the cache fields
const message = (text, usage = { input_tokens: 12, output_tokens: 6 }) => ({ id: "msg_01XFDUDYJgAACzvnptvVoYEL", type: "message", role: "assistant",
  content: [{ type: "text", text }], model: "claude-sonnet-5-5", stop_reason: "end_turn", stop_sequence: null, usage });
const res = (status, body, headers = {}) => ({ status, headers: { get: (k) => headers[k.toLowerCase()] ?? null }, json: async () => body, text: async () => (typeof body === "string" ? body : JSON.stringify(body)) });
const fakeFetch = (replies, seen = []) => async (url, init) => { seen.push({ url, init }); const r = replies.shift(); if (r instanceof Error) throw r; return r; };
const prompt = () => PR.rangeReaderPrompt({ cve: "CVE-2026-136869", desc: ROW.desc, products: PRODUCTS, url: GL_RAW, text: GL });

test("splitPrompt: the role's fixed rules are the system block, the data the user turn; the two joined are the prompt as built", () => {
  const p = prompt(), s = PR.splitPrompt(p), again = PR.splitPrompt(prompt());
  assert.equal(`${s.system}\n${s.user}`, p);
  assert.ok(s.system.startsWith(PR.rulesFor("match-range-reader")) && s.system.endsWith("no code fence."));
  assert.ok(!s.system.includes("GL-SFT1200 fixed in 4.8.3") && s.user.includes("GL-SFT1200 fixed in 4.8.3"), "the page is data, after the breakpoint");
  assert.equal(again.system, s.system, "the same prefix on every call: cacheable"); assert.notEqual(again.user, s.user, "fresh nonces per call");
  assert.deepEqual(PR.splitPrompt("plain"), { system: "", user: "plain" });
});

test("messageParams: one user turn, the rules as a cached system block, no tools", () => {
  const p = API.messageParams("claude-sonnet-5-5", PR.splitPrompt(prompt()));
  assert.deepEqual(Object.keys(p).sort(), ["max_tokens", "messages", "model", "system"]);
  assert.equal(p.system.length, 1); assert.deepEqual(p.system[0].cache_control, { type: "ephemeral" });
  assert.equal(p.messages.length, 1); assert.equal(p.messages[0].role, "user");
  assert.ok(!("tools" in p) && !("tool_choice" in p));
  assert.equal(API.messageParams("m", "x").system, undefined);
});

test("apiModel: config/models.json maps the roles' aliases to API ids; an unknown alias is refused, never guessed", () => {
  assert.deepEqual(["sonnet", "haiku", "opus"].map((a) => API.apiModel(a, MODELS)), ["claude-sonnet-5-5", "claude-haiku-5-5", "claude-opus-5-5"]);
  assert.equal(API.apiModel("claude-haiku-5-5", MODELS), "claude-haiku-5-5");
  assert.throws(() => API.apiModel("gpt", MODELS), /no API model id/);
  for (const role of Object.keys(MODELS.roles).filter((r) => r.startsWith("match-"))) for (const m of [MODELS.roles[role].model, MODELS.roles[role].backfill_model].filter(Boolean)) assert.ok(PRICES[API.apiModel(m, MODELS)], `${role}: ${m} has a price`);
});

test("headersFor: the key and version, the workspace header when set; no key, no headers", () => {
  assert.equal(API.headersFor({}), null);
  assert.deepEqual(API.headersFor(ENV), { "x-api-key": "sk-test-not-a-key", "anthropic-version": "2023-06-01", "content-type": "application/json", "anthropic-workspace-id": "wrkspc_01Test" });
  assert.equal(API.headersFor({ [API.KEY_ENV]: "k", [API.WORKSPACE_ENV]: "bad header\nx: y" })["anthropic-workspace-id"], undefined);
});

test("callMessages: one POST to /v1/messages, the answer parsed, one ledger line with real tokens and no reply text", async () => {
  const seen = [], lines = [], usage = { input_tokens: 2210, output_tokens: 140, cache_creation_input_tokens: 0, cache_read_input_tokens: 812 };
  const r = await API.callMessages("match-range-reader", PR.splitPrompt(prompt()), { job: "match-range", batch: "CVE-2026-136869", model: "sonnet", models: MODELS, env: ENV, record: (l) => lines.push(l), fetch: fakeFetch([res(200, message(JSON.stringify(ANSWER), usage))], seen) });
  assert.equal(r.ok, true); assert.deepEqual(r.json, ANSWER); assert.equal(r.error, false);
  assert.equal(seen.length, 1); assert.equal(seen[0].url, "https://api.anthropic.com/v1/messages"); assert.equal(seen[0].init.method, "POST");
  assert.equal(seen[0].init.headers["anthropic-workspace-id"], "wrkspc_01Test");
  const body = JSON.parse(seen[0].init.body); assert.equal(body.model, "claude-sonnet-5-5"); assert.equal(body.system[0].text, PR.splitPrompt(prompt()).system);
  assert.equal(lines.length, 1);
  const l = lines[0];
  assert.deepEqual([l.job, l.role, l.batch, l.model, l.ok, l.in, l.out, l.cache_read, l.cache_write, l.served, l.via, l.last, l.error], ["match-range", "match-range-reader", "CVE-2026-136869", "claude-sonnet-5-5", true, 2210, 140, 812, 0, "api", "messages", "", null]);
  assert.equal(l.cost, estimateCost(l)); assert.equal(l.cost, Math.round(((2210 * 2 + 140 * 10 + 812 * 0.1) / 1e6) * 1e4) / 1e4, "Sonnet 5.5: cache hits at $0.10 a million");
  const s = JSON.stringify(lines); assert.ok(!s.includes("GL-SFT1200") && !s.includes("sk-test"), "never the reply, the prompt or the key");
});

test("callMessages: no credit and the key's limit stop the desk; overloaded is retried; a reply with no JSON is not a failed call", async () => {
  const lines = [], o = (replies, seen = []) => ({ job: "match-alias", model: "haiku", models: MODELS, env: ENV, record: (l) => lines.push(l), sleep: async () => {}, now: () => Date.parse("2026-11-29T10:00:00Z"), fetch: fakeFetch(replies, seen) });
  const credit = await API.callMessages("match-alias-proposer", "x", o([res(400, { type: "error", error: { type: "invalid_request_error", message: "Your credit balance is too low to access the Anthropic API. Please go to Plans & Billing to upgrade or purchase credits." }, request_id: "req_011CSHoEeqs5C35K2UUqR7Fy" })]));
  assert.deepEqual([credit.ok, credit.credit, credit.limit, credit.error], [false, true, false, false]); assert.equal(lines.at(-1).error, "no-credit");
  assert.ok(!JSON.stringify(lines).includes("Plans & Billing"));
  assert.equal((await API.callMessages("match-alias-proposer", "x", o([res(402, { type: "error", error: { type: "billing_error", message: "..." } })]))).credit, true);
  const cap = await API.callMessages("match-alias-proposer", "x", o([res(429, { type: "error", error: { type: "rate_limit_error", message: "You have reached your API usage limits: ...", details: { error_code: "enforced_spend_limit_reached" } }, request_id: "req_018EeWyXxfu5pfWkrYcMdjWG" }, { "retry-after": "120" })]));
  assert.deepEqual([cap.limit, cap.credit], [true, false]);
  assert.equal(lines.at(-1).error, "usage limit reached"); assert.equal(lines.at(-1).limit_until, "2026-11-29T10:02:00Z");
  assert.equal(limitHits([lines.at(-1)]).length, 0, "the key's limit never parks the pipeline's subscription");
  const seen = [], retried = await API.callMessages("match-alias-proposer", "x", o([res(529, { type: "error", error: { type: "overloaded_error", message: "Overloaded" } }), res(200, message('{"answers":[]}'))], seen));
  assert.equal(seen.length, 2); assert.equal(retried.ok, true);
  const noRetry = [], gaveUp = await API.callMessages("match-alias-proposer", "x", o([res(500, { type: "error", error: { type: "api_error", message: "x" } }, { "x-should-retry": "false" })], noRetry));
  assert.equal(noRetry.length, 1); assert.equal(gaveUp.error, true); assert.equal(lines.at(-1).error, "api-error");
  const prose = await API.callMessages("match-alias-proposer", "x", o([res(200, message("I cannot tell."))]));
  assert.deepEqual([prose.ok, prose.error], [false, false]); assert.equal(lines.at(-1).error, "no-json");
  const net = await API.callMessages("match-alias-proposer", "x", { ...o([new TypeError("fetch failed"), new TypeError("fetch failed"), new TypeError("fetch failed")]) });
  assert.equal(net.error, true); assert.equal(lines.at(-1).error, "network");
});

test("callMessages without the key sends nothing and writes no ledger line", async () => {
  const lines = [], seen = [], r = await API.callMessages("match-alias-proposer", "x", { model: "sonnet", models: MODELS, env: {}, record: (l) => lines.push(l), fetch: fakeFetch([], seen) });
  assert.equal(r.park, true); assert.equal(r.ok, false); assert.equal(seen.length, 0); assert.equal(lines.length, 0); assert.match(r.note, /CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY/);
});

test("replyJson: thinking blocks are skipped and the JSON object in the text is taken", () => {
  const m = { content: [{ type: "thinking", thinking: "", signature: "EosnCkYICxIMMb3LzNrMu..." }, { type: "text", text: 'Here:\n{"answers":[{"n":0,"to":"new","why":"x"}]}' }] };
  assert.deepEqual(API.replyJson(m), { answers: [{ n: 0, to: "new", why: "x" }] });
  assert.equal(API.replyJson({ content: [{ type: "text", text: "no" }] }), null);
});

test("estimateCost: the API ids' own prices and cache prices, and the Batch API at half", () => {
  assert.equal(BATCH_DISCOUNT, 0.5);
  assert.equal(estimateCost({ model: "claude-sonnet-5-5", in: 1e6, out: 1e6 }), 12);
  assert.equal(estimateCost({ model: "claude-sonnet-5-5", cache_read: 1e6, cache_write: 1e6 }), 2.6);
  assert.equal(estimateCost({ model: "claude-haiku-5-5", in: 1e6, out: 1e6, cache_read: 1e6, cache_write: 1e6 }), 0.735);
  assert.equal(estimateCost({ model: "claude-opus-5-5", in: 1e6, out: 1e6, via: "batch" }), 12);
  assert.equal(estimateCost({ model: "claude-sonnet-5-5", in: 1e6, via: "batch" }), 1);
  assert.equal(estimateCost({ model: "sonnet", in: 1e6 }), 2, "the CLI aliases keep their prices");
});

test("Message Batches: create, read and collect; custom ids checked; the key goes to api.anthropic.com only", async () => {
  const seen = [], created = { id: "msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d", type: "message_batch", processing_status: "in_progress", request_counts: { processing: 2, succeeded: 0, errored: 0, canceled: 0, expired: 0 }, ended_at: null, created_at: "2024-09-24T18:37:24.100435Z", expires_at: "2024-09-25T18:37:24.100435Z", cancel_initiated_at: null, results_url: null };
  const reqs = [{ custom_id: "r0_abc", params: API.messageParams("claude-haiku-5-5", "x") }];
  assert.equal((await API.createBatch([{ custom_id: "bad id!", params: {} }], { env: ENV, fetch: fakeFetch([], seen) })).code, "bad-batch");
  const c = await API.createBatch(reqs, { env: ENV, fetch: fakeFetch([res(200, created)], seen) });
  assert.deepEqual([c.ok, c.id, c.processing_status], [true, "msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d", "in_progress"]);
  assert.equal(seen[0].url, "https://api.anthropic.com/v1/messages/batches"); assert.deepEqual(JSON.parse(seen[0].init.body), { requests: reqs });
  const ended = { ...created, processing_status: "ended", results_url: "https://api.anthropic.com/v1/messages/batches/msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d/results", ended_at: "2024-09-24T19:00:00Z" };
  const g = await API.getBatch(created.id, { env: ENV, fetch: fakeFetch([res(200, ended)], seen) });
  assert.equal(g.batch.processing_status, "ended"); assert.equal(seen.at(-1).url, "https://api.anthropic.com/v1/messages/batches/msgbatch_01HkcTjaV5uDC8jWR4ZsDV8d");
  // the documentation's succeeded line verbatim, then the other result types
  const jsonl = ['{"custom_id":"my-second-request","result":{"type":"succeeded","message":{"id":"msg_014VwiXbi91y3JMjcpyGBHX5","type":"message","role":"assistant","model":"claude-opus-5-5","content":[{"type":"text","text":"Hello again! It\'s nice to see you. How can I assist you today? Is there anything specific you\'d like to chat about or any questions you have?"}],"stop_reason":"end_turn","stop_sequence":null,"usage":{"input_tokens":11,"output_tokens":36}}}}',
    JSON.stringify({ custom_id: "r0_abc", result: { type: "succeeded", message: message(JSON.stringify(ANSWER), { input_tokens: 900, output_tokens: 120, cache_read_input_tokens: 700, cache_creation_input_tokens: 0 }) } }),
    JSON.stringify({ custom_id: "r1", result: { type: "errored", error: { type: "error", error: { type: "overloaded_error", message: "Overloaded" } } } }),
    JSON.stringify({ custom_id: "r2", result: { type: "errored", error: { type: "error", error: { type: "billing_error", message: "..." } } } }),
    JSON.stringify({ custom_id: "r3", result: { type: "expired" } }), ""].join("\n");
  const r = await API.batchResults(g.batch, { env: ENV, fetch: fakeFetch([res(200, jsonl)], seen) });
  assert.equal(r.ok, true); assert.equal(r.results.length, 5);
  const by = Object.fromEntries(r.results.map((x) => [x.custom_id, x]));
  assert.deepEqual([by["my-second-request"].ok, by["my-second-request"].code, by["my-second-request"].usage.output_tokens], [false, "no-json", 36], "prose is no answer");
  assert.deepEqual(by.r0_abc.json, ANSWER); assert.equal(by.r0_abc.usage.cache_read_input_tokens, 700);
  assert.deepEqual([by.r1.code, by.r1.error], ["overloaded", true]); assert.equal(by.r2.credit, true); assert.deepEqual([by.r3.code, by.r3.error], ["batch-expired", true]);
  const before = seen.length, evil = await API.batchResults({ results_url: "https://example.com/results" }, { env: ENV, fetch: fakeFetch([res(200, "")], seen) });
  assert.equal(evil.ok, false); assert.equal(evil.code, "not-api-host"); assert.equal(seen.length, before, "nothing sent, so the key never leaves for another host");
  assert.equal((await API.createBatch(reqs, { env: ENV, fetch: fakeFetch([res(400, { type: "error", error: { type: "invalid_request_error", message: "Your credit balance is too low to access the Anthropic API." } })]) })).credit, true);
});
