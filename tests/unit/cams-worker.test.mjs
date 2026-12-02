// Unit tests for the World cams image Worker (workers/cams): it fetches only images on its own list and never passes the
// visitor on to the camera host. node --test; fetch is stubbed.
import { test } from "node:test";
import assert from "node:assert/strict";
import worker, { parsePath, lookup } from "../../workers/cams/src/index.mjs";

const IMG = "https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00001.07450.jpg";
const TABLE = { img: { tfl: { "00001.07450": IMG, "bad.1": "https://evil.example/x.jpg" } } };

test("parsePath takes only /api/cams/img/<src>/<id>", () => {
  assert.deepEqual(parsePath("/api/cams/img/tfl/00001.07450"), { src: "tfl", id: "00001.07450" });
  assert.deepEqual(parsePath("/api/cams/img/caltrans/d4-tv102i580westofsr24"), { src: "caltrans", id: "d4-tv102i580westofsr24" });
  for (const p of ["/api/cams/img/tfl/..", "/api/cams/img/tfl/a%2Fb", "/api/cams/img/tfl/", "/api/cams/img/tfl/a/b",
    "/api/cams/img/TFL/1", "/api/cams/img/tfl/.hidden", "/api/cams/other/tfl/1", "/api/cams/img/tfl/https:x"]) assert.equal(parsePath(p), null, p);
});

test("lookup refuses unknown ids, unknown sources and off-host URLs", () => {
  assert.equal(lookup(TABLE, "tfl", "00001.07450"), IMG);
  assert.equal(lookup(TABLE, "tfl", "nope"), null);
  assert.equal(lookup(TABLE, "caltrans", "00001.07450"), null);
  assert.equal(lookup(TABLE, "tfl", "bad.1"), null);
  assert.equal(lookup(TABLE, "tfl", "__proto__"), null);
});

function run(path, upstream, { method = "GET", headers = {} } = {}) {
  const calls = [];
  globalThis.fetch = async (req) => {
    const u = typeof req === "string" ? req : req.url;
    calls.push(req);
    if (u.endsWith("/data/cams-img.json")) return new Response(JSON.stringify(TABLE), { headers: { "content-type": "application/json" } });
    return upstream(req);
  };
  const req = new Request("https://cyberview.tools" + path, { method, headers });
  return worker.fetch(req, { SITE: "https://cyberview.tools" }, { waitUntil() {} }).then((r) => ({ r, calls }));
}
const jpeg = (n = 100, h = {}) => () => new Response(new Uint8Array(n), { headers: { "content-type": "image/jpeg", ...h } });

test("serves a listed image with short public caching, no cookies, and nothing of the visitor sent upstream", async () => {
  const { r, calls } = await run("/api/cams/img/tfl/00001.07450", jpeg(), {
    headers: { cookie: "a=1", referer: "https://cyberview.tools/", "cf-connecting-ip": "203.0.113.9", "x-forwarded-for": "203.0.113.9" } });
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("content-type"), "image/jpeg");
  assert.equal(r.headers.get("cache-control"), "public, max-age=60");
  assert.equal(r.headers.get("set-cookie"), null);
  const up = calls.find((c) => (c.url || c) === IMG);
  assert.ok(up, "fetched the listed image");
  for (const h of ["cookie", "referer", "cf-connecting-ip", "x-forwarded-for", "x-real-ip"]) assert.equal(up.headers.get(h), null, h);
  assert.equal(up.redirect, "manual");
});

test("unknown ids get 404 and nothing is fetched upstream", async () => {
  const { r, calls } = await run("/api/cams/img/tfl/00009.99999", jpeg());
  assert.equal(r.status, 404);
  assert.ok(!calls.some((c) => (c.url || c) !== "https://cyberview.tools/data/cams-img.json"));
  assert.equal((await run("/api/cams/img/tfl/..%2F..%2Fx", jpeg())).r.status, 404);
});

test("refuses HTML, oversized bodies and redirects from upstream with 502", async () => {
  assert.equal((await run("/api/cams/img/tfl/00001.07450", () => new Response("<html>", { headers: { "content-type": "text/html" } }))).r.status, 502);
  assert.equal((await run("/api/cams/img/tfl/00001.07450", jpeg(2 * 1024 * 1024 + 1))).r.status, 502);
  assert.equal((await run("/api/cams/img/tfl/00001.07450", jpeg(10, { "content-length": String(5e6) }))).r.status, 502);
  assert.equal((await run("/api/cams/img/tfl/00001.07450", () => new Response(null, { status: 302, headers: { location: "https://evil.example/" } }))).r.status, 502);
});

test("only GET and HEAD", async () => {
  assert.equal((await run("/api/cams/img/tfl/00001.07450", jpeg(), { method: "POST" })).r.status, 405);
});
