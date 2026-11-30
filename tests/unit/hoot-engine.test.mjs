// Hoot's in-browser engine (site/hoot-engine.js), loaded in Node the way scripts/hoot-check.mjs loads it.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadEngine, loadBrain } from "../../scripts/lib/hoot-load.mjs";
import { tokenize as buildTokenize } from "../../scripts/hoot-build.mjs";

const H = loadEngine();
const kb = JSON.parse(readFileSync(new URL("../fixtures/hoot/kb.json", import.meta.url), "utf8"));
const brain = loadBrain();

test("tokenize parity with the knowledge builder", () => {
  for (const s of ["Été CVE-2024-3400!", "Ransomware in CANADA this week?", "what's new", "Volt Typhoon / APT-41", "", "  ", "l'été dernier", "Fortinet FortiOS 7.4.2", "who is hoot", "x", "ÇA VA", "naïve café", "C++ & Rust", "IPv6 2001:db8::1", "😀 owl", "a.b.c", "cve-2021-44228 log4j", "Is it patched yet???", "Microsoft's Exchange", "ZERO-DAY"])
    assert.equal(JSON.stringify(H.tokenize(s)), JSON.stringify(buildTokenize(s)), s);
});

test("clip trims, collapses and caps at 500", () => {
  assert.equal(H.clip("a".repeat(5000)).length, 500);
  assert.equal(H.clip("   "), "");
  assert.equal(H.clip("  hi   there "), "hi there");
});

test("correct fixes typos against the vocabulary and leaves nonsense alone", () => {
  const v = H.vocab(kb, brain);
  assert.deepEqual(H.correct(["ransomwre"], v), ["ransomware"]);
  assert.deepEqual(H.correct(["xyzzyq"], v), ["xyzzyq"]);
  assert.deepEqual(H.correct(["cve-2024-3400"], v), ["cve-2024-3400"]);
});

test("entities finds a CVE in any case", () => {
  assert.equal(H.entities("is cve-2024-3400 bad", kb, brain).cve, "CVE-2024-3400");
});

test("entities finds window and country", () => {
  const e = H.entities("attacks in canada this week", kb, brain);
  assert.equal(e.country, "Canada");
  assert.equal(e.window.days, 7);
  assert.equal(H.entities("anything today?", kb, brain).window.days, 1);
});

test("entities finds an actor by name and a category by word", () => {
  const actor = kb.docs.find((d) => d.t === "actor");
  assert.equal(H.entities("tell me about " + actor.title.toLowerCase(), kb, brain).actor, actor.title);
  assert.equal(H.entities("any outages", kb, brain).category, "outage");
});

test("search ranks a title match first", () => {
  const d = kb.docs.find((x) => x.t === "event" && H.tokenize(x.title).length >= 4);
  const r = H.search(kb, H.tokenize(d.title));
  assert.equal(r[0].doc.id, d.id);
});

test("search applies type and window filters", () => {
  const r = H.search(kb, H.tokenize("exploited vulnerability"), { t: ["kev"] }, 5);
  assert.ok(r.length > 0 && r.every((x) => x.doc.t === "kev"));
  const now = Date.parse(kb.pinned_at), r2 = H.search(kb, H.tokenize("attack"), { t: ["event"], window: { days: 1 }, now }, 10);
  const cut = new Date(now - 864e5).toISOString().slice(0, 10);
  assert.ok(r2.every((x) => x.doc.date >= cut));
});

test("odd input never throws and is fast", () => {
  const t0 = performance.now();
  for (const x of ["😀😀😀", "Où sont les rançongiciels ?", "!!!???", "a".repeat(5000), "<img src=x onerror=alert(1)>"]) assert.ok(Array.isArray(H.search(kb, H.tokenize(H.clip(x)))));
  assert.ok(performance.now() - t0 < 200, `${performance.now() - t0} ms`);
});
