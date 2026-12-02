// Unit tests for the World cams collector and its site output (node --test; fixtures are records copied from the live feeds).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseTfl, parseCaltrans, mergeSource, cleanCamsForSite, SOURCES } from "../../scripts/cams.mjs";

const fx = (n) => JSON.parse(readFileSync(new URL(`../fixtures/cams/${n}`, import.meta.url), "utf8"));

test("TfL: keeps available cameras with their S3 image, drops unavailable ones", () => {
  const out = parseTfl(fx("tfl.json"));
  assert.deepEqual(out.map((c) => c.id), ["00002.00865", "00001.02151"]);
  assert.equal(out[0].src, "tfl");
  assert.equal(out[0].img, "https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00002.00865.jpg");
  assert.equal(out[0].name, "A406 Billet Upass E · West");
  assert.equal(out[0].lat, 51.60067); assert.equal(out[0].lng, -0.01594);
  assert.equal(out[0].refresh_s, 300);
});

test("Caltrans: district records become cams, out-of-service and off-host images dropped", () => {
  const d = fx("caltrans-d4.json");
  const out = parseCaltrans(d);
  assert.equal(out.length, 2);
  assert.equal(out[0].id, "d4-tv102i580westofsr24");
  assert.equal(out[0].name, "TV102 -- I-580 : West of SR-24 · Oakland");
  assert.equal(out[0].lat, 37.82539); assert.equal(out[0].lng, -122.27291);
  assert.equal(out[0].refresh_s, 300);
  const mod = structuredClone(d);
  mod.data[0].cctv.inService = "false";
  mod.data[1].cctv.imageData.static.currentImageURL = "https://evil.example/x.jpg";
  assert.equal(parseCaltrans(mod).length, 0);
});

test("parsers throw a coded error on the wrong shape", () => {
  assert.throws(() => parseTfl({ nope: 1 }), (e) => e.code === "bad_shape");
  assert.throws(() => parseCaltrans([]), (e) => e.code === "bad_shape");
});

test("mergeSource keeps the old cameras when a source fails", () => {
  const old = parseTfl(fx("tfl.json"));
  const e = Object.assign(new Error("x"), { code: "http_503" });
  const m = mergeSource(old, e);
  assert.equal(m.ok, false); assert.equal(m.error, "http_503"); assert.equal(m.items.length, 2);
  const n = mergeSource(old, []);
  assert.equal(n.ok, true); assert.equal(n.items.length, 0);
});

test("site output refuses non-https, off-list hosts, bad coordinates and unsafe ids", () => {
  const good = parseTfl(fx("tfl.json"))[0];
  const items = [good,
    { ...good, id: "a", img: "http://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/1.jpg" },
    { ...good, id: "b", img: "https://example.com/jamcams.tfl.gov.uk/1.jpg" },
    { ...good, id: "c", lat: 91 },
    { ...good, id: "d/../e" },
    { ...good, id: "f", src: "nosuch" },
    { ...good, id: "g", img: "https://s3-eu-west-1.amazonaws.com/other-bucket/1.jpg" }];
  const out = cleanCamsForSite({ fetched_at: "2026-12-02T00:00:00Z", sources: {}, items }, SOURCES);
  assert.deepEqual(out.items.map((c) => c.id), [good.id]);
  assert.ok(!("img" in out.items[0]), "the page's list carries no image URL; it only knows src and id");
  assert.equal(out.img.tfl[good.id], good.img);              // the Worker's lookup table (site/data/cams-img.json)
  assert.equal(Object.keys(out.img.tfl).length, 1);
  assert.equal(out.attributions.tfl, SOURCES.tfl.attribution);
});

test("camsDue: once a day (20 hours), or when never fetched", async () => {
  const { camsDue } = await import("../../scripts/cams.mjs");
  const now = Date.parse("2026-12-02T12:00:00Z");
  assert.equal(camsDue({}, now), true);
  assert.equal(camsDue({ fetched_at: "2026-12-02T00:00:00Z" }, now), false);
  assert.equal(camsDue({ fetched_at: "2026-12-01T15:59:00Z" }, now), true);
  assert.equal(camsDue({ fetched_at: "garbage" }, now), true);
});
