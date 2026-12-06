// Unit tests for the clock (workers/clock): it starts collect.yml on main with the token, reports each result in one short
// line, and does nothing without a token. node --test; fetch stubbed.
import { test } from "node:test";
import assert from "node:assert/strict";
import clock, { tick, dispatchRequest, REPO, WORKFLOWS } from "../../workers/clock/src/index.mjs";
import router from "../../workers/router.mjs";

test("dispatchRequest targets the workflow on main with the token", () => {
  const { url, init } = dispatchRequest("collect.yml", "t0k");
  assert.equal(url, `https://api.github.com/repos/${REPO}/actions/workflows/collect.yml/dispatches`);
  assert.equal(init.method, "POST");
  assert.equal(init.headers.authorization, "Bearer t0k");
  assert.deepEqual(JSON.parse(init.body), { ref: "main" });
});

test("tick does nothing without a token", async () => {
  let called = 0;
  assert.deepEqual(await tick({}, async () => { called++; }), ["clock: GH_DISPATCH_TOKEN not set"]);
  assert.equal(called, 0);
});

test("tick starts every workflow and reports status", async () => {
  const seen = [];
  const out = await tick({ GH_DISPATCH_TOKEN: "x" }, async (url) => { seen.push(url); return { status: 204 }; });
  assert.equal(seen.length, WORKFLOWS.length);
  assert.deepEqual(out, WORKFLOWS.map((w) => `${w} ok`));
  assert.deepEqual(await tick({ GH_DISPATCH_TOKEN: "x" }, async () => ({ status: 401 })), WORKFLOWS.map((w) => `${w} 401`));
  assert.deepEqual(await tick({ GH_DISPATCH_TOKEN: "x" }, async () => { throw new Error("down"); }), WORKFLOWS.map((w) => `${w} network`));
});

test("the router hands the cron trigger to the clock", async () => {
  assert.equal(typeof router.scheduled, "function");
  let waited;
  router.scheduled({}, {}, { waitUntil: (p) => { waited = p; } });
  assert.deepEqual(await waited, ["clock: GH_DISPATCH_TOKEN not set"]);
  assert.equal(typeof clock.scheduled, "function");
});
