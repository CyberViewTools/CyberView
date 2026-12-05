// Unit tests for the post-quantum check Worker (workers/pq) and the router (workers/router.mjs): only plain public
// hostnames and listed ports are checked, a name with no address never reaches Radar, only the hostname (and port) goes
// out, and every failure is a short error code. node --test; fetch stubbed.
import { test } from "node:test";
import assert from "node:assert/strict";
import pq, { cleanHost, cleanPort, shape, hasAddress, RADAR, DOH, PORTS } from "../../workers/pq/src/index.mjs";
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

test("cleanPort takes only the listed ports, 443 by default", () => {
  assert.equal(cleanPort(null), 443); assert.equal(cleanPort(""), 443);
  for (const p of PORTS) assert.equal(cleanPort(String(p)), p);
  for (const bad of ["22", "80", "0", "443x", "-1", "65536", "3389"]) assert.equal(cleanPort(bad), null, bad);
});

test("shape keeps only what the page shows", () => {
  const ok = shape("example.com", { success: true, result: { host: "example.com", kex: 4588, kexName: "X25519MLKEM768", pq: true, bugs: { hrrFailure: false, splitClientHello: true, unknownKeyshare: false, extra: true } } }, new Date("2026-12-05T21:00:00.123Z"), 8443);
  assert.deepEqual(ok, { host: "example.com", port: 8443, pq: true, kex: "X25519MLKEM768", issues: ["splitClientHello"], checked_at: "2026-12-05T21:00:00Z" });
  assert.equal(shape("example.com", { success: false, errors: [{ message: "x" }] }), null);
  assert.equal(shape("example.com", null), null);
  assert.equal(shape("example.com", { success: true, result: { pq: "yes", kexName: "X25519" } }).pq, false);
});

test("hasAddress reads DNS-over-HTTPS answers", () => {
  assert.equal(hasAddress({ Status: 0, Answer: [{ type: 5 }, { type: 1, data: "192.0.2.1" }] }), true);
  assert.equal(hasAddress({ Status: 0, Answer: [{ type: 28 }] }), true);
  assert.equal(hasAddress({ Status: 0 }), false);
  assert.equal(hasAddress({ Status: 3 }), false);
  assert.equal(hasAddress({ Status: 2 }), null);
  assert.equal(hasAddress(null), null);
});

const radar = (result) => () => new Response(JSON.stringify({ success: true, result }), { headers: { "content-type": "application/json" } });
const dns = (status, types) => () => new Response(JSON.stringify({ Status: status, Answer: types.map((t) => ({ type: t })) }), { headers: { "content-type": "application/dns-json" } });

async function call(path, { env = { RADAR_API_TOKEN: "t0ken" }, upstream, doh = dns(0, [1]), method = "GET", headers = {} } = {}) {
  const calls = [];
  globalThis.fetch = async (u, init) => {
    calls.push({ u: String(u), init });
    if (String(u).startsWith(DOH)) return doh(u, init);
    return upstream ? upstream(u, init) : new Response("{}");
  };
  const r = await router.fetch(new Request("https://cyberview.tools" + path, { method, headers }), env, { waitUntil() {} });
  return { r, body: await r.json().catch(() => null), calls, radar: calls.filter((c) => c.u.startsWith(RADAR)) };
}

test("a good host goes to Radar with the token and nothing of the visitor", async () => {
  const { r, body, radar: rc, calls } = await call("/api/pq/check?host=https://Example.com/", {
    headers: { cookie: "a=1", "cf-connecting-ip": "203.0.113.9", referer: "https://cyberview.tools/tool-pq.html" },
    upstream: radar({ kexName: "X25519MLKEM768", pq: true, bugs: {} }) });
  assert.equal(r.status, 200);
  assert.deepEqual({ ...body, checked_at: "" }, { host: "example.com", port: 443, pq: true, kex: "X25519MLKEM768", issues: [], checked_at: "" });
  assert.equal(rc.length, 1);
  assert.equal(rc[0].u, RADAR + "?host=example.com");
  assert.deepEqual(Object.keys(rc[0].init.headers).sort(), ["accept", "authorization"]);
  assert.equal(rc[0].init.headers.authorization, "Bearer t0ken");
  for (const c of calls.filter((c) => c.u.startsWith(DOH))) { assert.match(c.u, /name=example\.com/); assert.ok(!JSON.stringify(c.init).includes("203.0.113.9")); }
  assert.match(r.headers.get("cache-control"), /max-age=3600/);
});

test("another port is sent to Radar as host:port", async () => {
  const { body, radar: rc } = await call("/api/pq/check?host=mail.example.com&port=993", { upstream: radar({ kexName: "X25519", pq: false, bugs: {} }) });
  assert.equal(rc[0].u, RADAR + "?host=" + encodeURIComponent("mail.example.com:993"));
  assert.equal(body.port, 993); assert.equal(body.pq, false);
});

test("a name with no address answers exists:false and never reaches Radar", async () => {
  const { r, body, radar: rc } = await call("/api/pq/check?host=nope.example.com", { doh: dns(3, []), upstream: radar({ pq: true }) });
  assert.equal(r.status, 200); assert.equal(body.exists, false); assert.equal(rc.length, 0);
  const aaaaOnly = await call("/api/pq/check?host=v6.example.com", { doh: (u) => (String(u).includes("type=AAAA") ? dns(0, [28])() : dns(0, [])()), upstream: radar({ kexName: "X25519MLKEM768", pq: true }) });
  assert.equal(aaaaOnly.body.pq, true);
  const dnsDown = await call("/api/pq/check?host=example.com", { doh: () => new Response("x", { status: 500 }), upstream: radar({ kexName: "X25519MLKEM768", pq: true }) });
  assert.equal(dnsDown.body.pq, true, "an unknown DNS answer does not stop the test");
});

test("bad input, no token, Radar failures and other paths are short error codes", async () => {
  assert.equal((await call("/api/pq/check?host=localhost")).r.status, 400);
  assert.equal((await call("/api/pq/check?host=example.com&port=22")).body.error, "bad-port");
  const nt = await call("/api/pq/check?host=example.com", { env: {} });
  assert.equal(nt.r.status, 503); assert.equal(nt.body.error, "not-configured"); assert.equal(nt.calls.length, 0);
  assert.equal((await call("/api/pq/check?host=example.com", { upstream: () => new Response(JSON.stringify({ success: false }), { status: 400 }) })).body.error, "unreachable");
  assert.equal((await call("/api/pq/check?host=example.com", { upstream: () => { throw new Error("down"); } })).r.status, 502);
  assert.equal((await call("/api/pq/check?host=example.com", { upstream: () => new Response("{}", { status: 429 }) })).body.error, "busy");
  assert.equal((await call("/api/pq/other?host=example.com")).r.status, 404);
  assert.equal((await call("/api/pq/check?host=example.com", { method: "POST" })).r.status, 405);
});

test("fresh=1 skips a cached answer older than five minutes, not a newer one", async () => {
  const store = new Map();
  globalThis.caches = { default: { match: async (k) => { const v = store.get(k.url); return v ? v.clone() : undefined; }, put: async (k, v) => { store.set(k.url, v); } } };
  try {
    const old = new Response(JSON.stringify({ host: "example.com", port: 443, pq: false, checked_at: new Date(Date.now() - 10 * 60e3).toISOString() }), { headers: { "content-type": "application/json" } });
    store.set("https://cyberview.tools/api/pq/check?host=example.com&port=443", old);
    const cached = await call("/api/pq/check?host=example.com", { upstream: radar({ kexName: "X25519MLKEM768", pq: true }) });
    assert.equal(cached.body.pq, false); assert.equal(cached.radar.length, 0);
    const fresh = await call("/api/pq/check?host=example.com&fresh=1", { upstream: radar({ kexName: "X25519MLKEM768", pq: true }) });
    assert.equal(fresh.body.pq, true); assert.equal(fresh.radar.length, 1);
    const recent = new Response(JSON.stringify({ host: "example.com", port: 443, pq: true, checked_at: new Date().toISOString() }), { headers: { "content-type": "application/json" } });
    store.set("https://cyberview.tools/api/pq/check?host=example.com&port=443", recent);
    const again = await call("/api/pq/check?host=example.com&fresh=1", { upstream: radar({ kexName: "X25519", pq: false }) });
    assert.equal(again.radar.length, 0); assert.equal(again.body.pq, true);
  } finally { delete globalThis.caches; }
});

test("the router sends /api/cams/* to the cams relay, not to Radar", async () => {
  const { r, calls } = await call("/api/cams/img/tfl/..");
  assert.equal(r.status, 404);
  assert.ok(calls.every((c) => !c.u.startsWith(RADAR)));
  assert.equal(typeof pq.fetch, "function");
});
