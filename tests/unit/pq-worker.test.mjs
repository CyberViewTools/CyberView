// Unit tests for the post-quantum check Worker (workers/pq) and the router (workers/router.mjs): only plain public
// hostnames are checked, only the hostname goes to Radar, and every failure is a short error code. node --test; fetch stubbed.
import { test } from "node:test";
import assert from "node:assert/strict";
import pq, { cleanHost, shape, RADAR } from "../../workers/pq/src/index.mjs";
import router from "../../workers/router.mjs";

test("cleanHost keeps plain public hostnames and refuses everything else", () => {
  assert.equal(cleanHost("Example.com"), "example.com");
  assert.equal(cleanHost("https://www.Example.co.uk/path?q=1"), "www.example.co.uk");
  assert.equal(cleanHost(" cyberview.tools. "), "cyberview.tools");
  assert.equal(cleanHost("xn--80ak6aa92e.com"), "xn--80ak6aa92e.com");
  for (const bad of ["", null, "localhost", "printer.local", "db.internal", "a.test", "example", "10.0.0.1", "[::1]", "1.2.3.4",
    "https://user:pw@example.com", "https://example.com:8443", "exa mple.com", "-bad.com", "a..com", "x".repeat(260) + ".com", "example.onion", "1.0.0.127.in-addr.arpa"])
    assert.equal(cleanHost(bad), null, String(bad));
});

test("shape keeps only what the page shows", () => {
  const ok = shape("example.com", { success: true, result: { host: "example.com", kex: 4588, kexName: "X25519MLKEM768", pq: true, bugs: { hrrFailure: false, splitClientHello: true, unknownKeyshare: false, extra: true } } }, new Date("2026-12-05T21:00:00.123Z"));
  assert.deepEqual(ok, { host: "example.com", pq: true, kex: "X25519MLKEM768", issues: ["splitClientHello"], checked_at: "2026-12-05T21:00:00Z" });
  assert.equal(shape("example.com", { success: false, errors: [{ message: "x" }] }), null);
  assert.equal(shape("example.com", null), null);
  assert.equal(shape("example.com", { success: true, result: { pq: "yes", kexName: "X25519" } }).pq, false);
});

async function call(path, { env = { RADAR_API_TOKEN: "t0ken" }, upstream, method = "GET", headers = {} } = {}) {
  const calls = [];
  globalThis.fetch = async (u, init) => { calls.push({ u: String(u), init }); return upstream ? upstream(u, init) : new Response("{}"); };
  const r = await router.fetch(new Request("https://cyberview.tools" + path, { method, headers }), env, { waitUntil() {} });
  return { r, body: await r.json().catch(() => null), calls };
}
const radar = (result) => () => new Response(JSON.stringify({ success: true, result }), { headers: { "content-type": "application/json" } });

test("a good host goes to Radar with the token and nothing of the visitor", async () => {
  const { r, body, calls } = await call("/api/pq/check?host=https://Example.com/", {
    headers: { cookie: "a=1", "cf-connecting-ip": "203.0.113.9", referer: "https://cyberview.tools/tools.html" },
    upstream: radar({ kexName: "X25519MLKEM768", pq: true, bugs: {} }) });
  assert.equal(r.status, 200);
  assert.deepEqual({ ...body, checked_at: "" }, { host: "example.com", pq: true, kex: "X25519MLKEM768", issues: [], checked_at: "" });
  assert.equal(calls.length, 1);
  assert.equal(calls[0].u, RADAR + "?host=example.com");
  const h = calls[0].init.headers;
  assert.deepEqual(Object.keys(h).sort(), ["accept", "authorization"]);
  assert.equal(h.authorization, "Bearer t0ken");
  assert.match(r.headers.get("cache-control"), /max-age=3600/);
});

test("bad input, no token, Radar failures and other paths are short error codes", async () => {
  assert.equal((await call("/api/pq/check?host=localhost")).r.status, 400);
  const nt = await call("/api/pq/check?host=example.com", { env: {} });
  assert.equal(nt.r.status, 503); assert.equal(nt.body.error, "not-configured"); assert.equal(nt.calls.length, 0);
  assert.equal((await call("/api/pq/check?host=example.com", { upstream: () => new Response(JSON.stringify({ success: false }), { status: 400 }) })).body.error, "unreachable");
  assert.equal((await call("/api/pq/check?host=example.com", { upstream: () => { throw new Error("down"); } })).r.status, 502);
  assert.equal((await call("/api/pq/check?host=example.com", { upstream: () => new Response("{}", { status: 429 }) })).body.error, "busy");
  assert.equal((await call("/api/pq/other?host=example.com")).r.status, 404);
  assert.equal((await call("/api/pq/check?host=example.com", { method: "POST" })).r.status, 405);
});

test("the router sends /api/cams/* to the cams relay, not to Radar", async () => {
  const { r, calls } = await call("/api/cams/img/tfl/..");
  assert.equal(r.status, 404);
  assert.ok(calls.every((c) => !c.u.startsWith(RADAR)));
  assert.equal(typeof pq.fetch, "function");
});
