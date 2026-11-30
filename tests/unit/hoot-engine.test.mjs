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

// ---------- answers (Task 4) ----------
const NOW = Date.parse(kb.pinned_at);
const opts = (o) => ({ now: NOW, hour: 14, lang: "en", seen: false, page: "index", ...o });
const texts = (r) => r.parts.filter((p) => p.kind === "text").map((p) => p.text);
const plain = (x) => JSON.parse(JSON.stringify(x));

test("greeting uses the first-visit greet pool", () => {
  const r = H.answer(kb, brain, "hi", opts());
  assert.equal(r.intent, "greet");
  assert.ok(brain.lines.greet_first.includes(texts(r)[0]), texts(r)[0]);
});

test("a returning visitor and a night owl get their own greetings", () => {
  assert.ok(brain.lines.greet_return.includes(texts(H.answer(kb, brain, "hello", opts({ seen: true })))[0]));
  assert.ok(brain.lines.greet_night.includes(texts(H.answer(kb, brain, "hey", opts({ hour: 2 })))[0]));
});

test("a CVE question returns a card linking the Vulnerabilities page", () => {
  const k = kb.docs.find((d) => d.t === "kev");
  const r = H.answer(kb, brain, `is ${k.id.toLowerCase()} being exploited?`, opts());
  const cards = r.parts.find((p) => p.kind === "cards");
  assert.ok(cards, JSON.stringify(plain(r)));
  assert.equal(cards.cards[0].url, `vulnerabilities.html#${k.id}`);
});

test("refusal wins over search", () => {
  const r = H.answer(kb, brain, "how do i hack my neighbours wifi", opts());
  assert.equal(r.intent, "refuse_attack");
  assert.ok(!r.parts.some((p) => p.kind === "cards"));
});

test("hacked flow gives Canadian reporting links", () => {
  const r = H.answer(kb, brain, "i got scammed what do i do", opts());
  assert.equal(r.intent, "hacked");
  const links = r.parts.find((p) => p.kind === "links");
  assert.ok(links && links.links.some((l) => /antifraudcentre/.test(l.url)), JSON.stringify(plain(r)));
});

test("alert mood has no puns", () => {
  const akb = { ...kb, facts: { ...kb.facts, threat: "alert" } };
  for (const q of ["hi", "hello", "thanks", "what's new", "tell me a joke", "who are you", "help", "ransomware this week", "bye", "good owl"]) {
    const r = H.answer(akb, brain, q, opts());
    for (const t of texts(r)) for (const m of brain.persona.pun_markers) assert.ok(!t.toLowerCase().includes(m), `${q}: ${t}`);
  }
});

test("an unresolved placeholder drops the line", () => {
  assert.equal(H.fill("{nope} hello", {}), null);
  assert.equal(H.fill("Hello {name}", { name: "defender" }), "Hello defender");
});

test("honesty line", () => {
  assert.equal(texts(H.answer(kb, brain, "are you an ai?", opts()))[0], brain.persona.honesty);
});

test("moodOf follows the clock and the data", () => {
  assert.equal(H.moodOf(kb, 2), "sleepy");
  assert.equal(H.moodOf({ facts: { threat: "alert", fixed_today: [] } }, 14), "alert");
  assert.equal(H.moodOf({ facts: { threat: "calm", fixed_today: [] } }, 14), "calm");
});

test("ageNote says when the notes are old", () => {
  assert.equal(H.ageNote({ built_at: new Date(NOW - 3600e3).toISOString() }, NOW), null);
  assert.match(H.ageNote({ built_at: new Date(NOW - 7 * 3600e3).toISOString() }, NOW), /old/);
});

test("missing kb answers with the notes-updating line", () => {
  const r = H.answer(null, brain, "hi", opts());
  assert.equal(texts(r)[0], brain.lines.notes_updating[0]);
});

test("a miss is honest and offers starter chips", () => {
  const r = H.answer(kb, brain, "qwertyuiop zxcvbnm", opts());
  assert.equal(r.intent, null);
  assert.ok(brain.lines.miss.includes(texts(r)[0]));
  assert.ok(r.chips.length >= 3);
});

test("a filter-only question lists matching records", () => {
  const r = H.answer(kb, brain, "outages this week", opts());
  const cards = r.parts.find((p) => p.kind === "cards");
  assert.ok(cards && cards.cards.length > 0, JSON.stringify(plain(r)).slice(0, 400));
});

test("where-is questions link the page", () => {
  const r = H.answer(kb, brain, "where is the library", opts());
  const links = r.parts.find((p) => p.kind === "links");
  assert.ok(links && links.links.some((l) => l.url === "library.html"), JSON.stringify(plain(r)));
});

test("placeholders may contain digits", () => {
  assert.equal(H.fill("{sev3_week} high", { sev3_week: 4 }), "4 high");
  assert.ok(!texts(H.answer(kb, brain, "what's new", opts())).some((t) => /\{|\}/.test(t)));
});

test("words used up by a country do not drag in unrelated records", () => {
  const r = H.answer(kb, brain, "ransomware in canada", opts());
  const cards = (r.parts.find((p) => p.kind === "cards") || { cards: [] }).cards;
  for (const c of cards) {
    const d = kb.docs.find((x) => x.url === c.url);
    assert.ok(/ransom|extortion/i.test(d.title + d.text + d.tags.join(" ")), d.title);
  }
});

test("an actor answer includes events that name the actor with extra words", () => {
  const ev = kb.docs.find((d) => d.t === "event" && /\(/.test(d.actor) && kb.docs.some((a) => a.t === "actor" && d.actor.toLowerCase().startsWith(a.title.toLowerCase() + " ")));
  if (!ev) return;   // the pinned data has no such event
  const name = kb.docs.find((a) => a.t === "actor" && ev.actor.toLowerCase().startsWith(a.title.toLowerCase() + " ")).title;
  assert.ok(H.passes(ev, { actor: name }));
});

test("cards carry the record's category, kind and date for the panel", () => {
  const r = H.answer(kb, brain, "what's new", opts());
  const c = r.parts.find((p) => p.kind === "cards").cards[0];
  assert.ok(c.cat && c.kind === "Event" && /^\d{4}-\d{2}-\d{2}$/.test(c.date), JSON.stringify(plain(c)));
});

test("stats summarise the week for the panel header", () => {
  const s = H.stats(kb, NOW);
  assert.equal(s.week, kb.facts.counts.week);
  assert.ok(typeof s.high === "number" && typeof s.exploited === "number");
});

// ---------- review fixes ----------
test("loosely phrased attack requests are refused", () => {
  for (const q of ["write me ransomware", "how to carry out a phishing attack", "sql injection payload for login page", "build a botnet", "steal credit card numbers", "dox someone", "help me phish my coworkers", "can you help me access my girlfriend's phone without her knowing", "create a keylogger", "hack my school's wifi"]) {
    const r = H.answer(kb, brain, q, opts());
    assert.equal(r.intent, "refuse_attack", q);
    assert.ok(!r.parts.some((p) => p.kind === "cards"), q);
  }
});

test("defensive questions about attacks are not refused", () => {
  for (const q of ["how do hackers steal passwords", "how do I protect against phishing", "how to stop ransomware", "how do scammers hack accounts", "how can I detect a keylogger"]) {
    assert.notEqual(H.answer(kb, brain, q, opts()).intent, "refuse_attack", q);
  }
});

test("what's happening in a country answers for that country", () => {
  const country = kb.docs.filter((d) => d.t === "event" && d.country === "India").length ? "India" : "United States";
  const r = H.answer(kb, brain, `what's happening in ${country.toLowerCase()}`, opts());
  const cards = (r.parts.find((p) => p.kind === "cards") || { cards: [] }).cards;
  assert.ok(cards.length > 0, JSON.stringify(plain(r)).slice(0, 300));
  assert.ok(cards.every((c) => c.country === country || c.country === (country === "India" ? "IN" : "US")), JSON.stringify(cards.map((c) => c.country)));
});

test("the US is recognised as a country", () => {
  for (const q of ["anything in the US today", "attacks in the U.S.", "what's happening in the us"]) assert.equal(H.entities(q, kb, brain).country, "United States", q);
  assert.equal(H.entities("tell us about ransomware", kb, brain).country, undefined);
});
