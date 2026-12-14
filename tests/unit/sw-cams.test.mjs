// The service worker never stores World cams images (every opened camera would add a copy to the visitor's storage,
// and an offline copy of a live camera is wrong). Runs sw.js against a stubbed worker scope.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("sw.js leaves /api/cams/ requests to the network", () => {
  const handlers = {};
  const self = { location: { origin: "https://cyberview.tools" }, addEventListener: (t, f) => { handlers[t] = f; }, clients: { claim() {} }, skipWaiting() {} };
  new Function("self", "caches", "fetch", readFileSync(new URL("../../site/sw.js", import.meta.url), "utf8"))(self, {}, () => Promise.resolve());
  const ev = (url) => { const e = { request: { method: "GET", url, mode: "no-cors" }, responded: false, respondWith() { e.responded = true; }, waitUntil() {} }; return e; };
  const cam = ev("https://cyberview.tools/api/cams/img/tfl/00001.07450?t=1");
  handlers.fetch(cam);
  assert.equal(cam.responded, false, "camera images go straight to the network, never the offline store");
  const page = ev("https://cyberview.tools/data/bundle.json");
  try { handlers.fetch(page); } catch { /* the stubbed caches cannot serve; only whether it was claimed matters */ }
  assert.equal(page.responded, true, "the rest of the site is still handled");
});
