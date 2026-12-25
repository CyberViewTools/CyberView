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

/* ---------- the sources added on 2026-12-25: the Worker reads the same config, and gives the collector's answer ---------- */
import cfg from "../../config/cams-sources.json" with { type: "json" };
import { imgAllowed } from "../../scripts/cams.mjs";
import { imgAllowedByWorker, imageType } from "../../workers/cams/src/index.mjs";

test("the Worker's allowlist is the collector's: one answer for every source and every kind of address", () => {
  const urls = ["https://www.vegagerdin.is/vgdata/vefmyndavelar/hellisheidi_1.jpg", "https://www.vegagerdin.is/vgdata/other/hellisheidi_1.jpg", "https://www.vegagerdin.is/vgdata/vefmyndavelar/hellisheidi_1.jpg?x=1",
    "https://www.drivebc.ca/images/999.jpg", "https://images.wsdot.wa.gov/sw/005vc00320.jpg", "https://images.wsdot.wa.gov/Ferries/seattle.jpg", "https://www.tripcheck.com/RoadCams/cams/i5brnbn_pid552.jpg", "https://cctv.austinmobility.io/image/229.jpg",
    "https://opendata.toronto.ca/transportation/tmc/rescucameraimages/CameraImages/loc8001.jpg", "http://opendata.toronto.ca/transportation/tmc/rescucameraimages/ComparisonImages/loc8001n.jpg",
    "https://usgs-nims-images.s3.amazonaws.com/720/IL_Lick_Creek_near_Woodside/IL_Lick_Creek_near_Woodside_newest.jpg", "https://usgs-nims-images.s3.amazonaws.com/timelapse/IL_Lick_Creek_near_Woodside/x.mp4",
    "https://other-bucket.s3.amazonaws.com/720/a/a_newest.jpg", "https://etraffic.dgt.es/camarasEtraffic/176130.jpg", "https://www.trafikoa.eus/static/files/tr/camaras/819.jpg",
    "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06_ROI_4", "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06_ROI_4&next=https://evil.example/", "https://www.vitoria-gasteiz.org/c11-01w/cameras",
    "https://informo.madrid.es/cameras/Camara06303.jpg?v=73562", "https://informo.madrid.es/cameras/Camara06303.jpg", "https://informo.madrid.es/cameras/Camara06303.jpg?v=1&u=2",
    "https://www.autobrennero.it/WebCamImg/km68.jpg", "https://kamera.atlas.vegvesen.no/api/images/3000063_1", "https://hotline.gov.sk.ca/map/Cctv/14", "https://hotline.gov.sk.ca/map/Cctv/14/../../admin",
    "https://www.quebec511.info/Carte/Fenetres/FenetreVideo.html?id=3887", "https://user:pw@www.drivebc.ca/images/999.jpg", "https://www.drivebc.ca:8443/images/999.jpg", "https://www.drivebc.ca/images/999.jpg#x", "not a url"];
  let yes = 0;
  for (const [k, def] of Object.entries(cfg.sources)) for (const u of urls) {
    const on = { ...def, enabled: true }, a = imgAllowed(u, on), b = imgAllowedByWorker(u, on);
    assert.equal(b, a, `${k}: ${u}`); if (a) yes++;
    assert.equal(imgAllowedByWorker(u, { ...def, enabled: false }), false, `${k}: a source that is off is never served`);
  }
  assert.equal(yes, 14, "each listed image belongs to exactly one source (Madrid's with and without its version number)");
});

test("a new source is served exactly like the first ones once enabled, and refused while it is off", async () => {
  const ice = "https://www.vegagerdin.is/vgdata/vefmyndavelar/hellisheidi_1.jpg", bc = "https://www.drivebc.ca/images/999.jpg";
  const t = { img: { iceland: { hellisheidi_1: ice, other: "https://www.vegagerdin.is/vgdata/vefmyndavelar/x.jpg?next=1" }, drivebc: { 999: bc } } };
  assert.equal(cfg.sources.iceland.enabled, true);
  assert.equal(lookup(t, "iceland", "hellisheidi_1"), ice);
  assert.equal(lookup(t, "iceland", "other"), null, "a query string on a source that pins none");
  assert.equal(lookup(t, "drivebc", "999"), cfg.sources.drivebc.enabled ? bc : null, "the table alone never turns a source on");
  assert.deepEqual(parsePath("/api/cams/img/iceland/hellisheidi_1"), { src: "iceland", id: "hellisheidi_1" });
  for (const k of Object.keys(cfg.sources)) assert.ok(parsePath(`/api/cams/img/${k}/a1`), `${k}: the source key fits the relay's address`);
});

test("the label follows the image data: PNG data sent as image/jpeg (Toronto) is served as image/png", async () => {
  const png = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0, 0, 0, 13]), jpg = Uint8Array.from([0xff, 0xd8, 0xff, 0xe0, 0, 16, 0x4a, 0x46]);
  assert.equal(imageType(png.buffer), "image/png"); assert.equal(imageType(jpg.buffer), "image/jpeg");
  assert.equal(imageType(Uint8Array.from([0x47, 0x49, 0x46, 0x38, 0x39, 0x61]).buffer), "image/gif");
  assert.equal(imageType(Uint8Array.from([0x52, 0x49, 0x46, 0x46, 1, 2, 3, 4, 0x57, 0x45, 0x42, 0x50]).buffer), "image/webp");
  assert.equal(imageType(new Uint8Array(4).buffer), ""); assert.equal(imageType(new Uint8Array(0).buffer), "");
  const a = await run("/api/cams/img/tfl/00001.07450", () => new Response(png, { headers: { "content-type": "image/jpeg" } }));
  assert.equal(a.r.status, 200); assert.equal(a.r.headers.get("content-type"), "image/png");
  const b = await run("/api/cams/img/tfl/00001.07450", () => new Response(jpg, { headers: { "content-type": "image/jpeg" } }));
  assert.equal(b.r.headers.get("content-type"), "image/jpeg");
  assert.equal((await run("/api/cams/img/tfl/00001.07450", () => new Response(png, { headers: { "content-type": "text/html" } }))).r.status, 502, "a reply that does not call itself an image is still refused");
});
