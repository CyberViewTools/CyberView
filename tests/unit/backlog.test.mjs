// The research backlog rules (scripts/backlog.mjs). Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { story } from "../../scripts/fuse.mjs";
import { autoReason, backlog, summary, closeLines } from "../../scripts/backlog.mjs";

const NOW = Date.parse("2026-11-19T02:00:00Z");
const lead = (o) => ({ title: "x", url: "https://example.org/" + Math.random(), source: "Example", tier: "news", via: "rss", seen_at: "2026-11-19T01:30:00Z", published: "2026-11-19T01:00:00Z", lang: "en", region: "north-america", _open: true, ...o });
const mk = (leads) => story(leads, [], NOW);

test("rules close only what needs no reading: commentary, routine bulletins, database rows, week-old reports", () => {
  assert.match(autoReason(mk([lead({ title: "Why are so many outages happening?" })]), NOW), /commentary/);
  assert.match(autoReason(mk([lead({ title: "Security update for Example Server", tier: "vendor", source: "Vendor" })]), NOW), /routine/);
  assert.match(autoReason(mk([lead({ title: "CVE-2026-1000 (CVSS 7.1): something", kind: "cve", tier: "gov", source: "NVD" })]), NOW), /database row/);
  assert.match(autoReason(mk([lead({ title: "Bank confirms data breach", published: "2026-11-10T00:00:00Z" })]), NOW), /six days/);
});

test("rules never close an incident, an exploited flaw, a well-reported story or a leak-site claim", () => {
  assert.equal(autoReason(mk([lead({ title: "City water utility confirms cyberattack" })]), NOW), "");
  assert.equal(autoReason(mk([lead({ title: "Security update for Example Server fixes exploited flaw", kind: "exploited", tier: "gov", source: "CERT" })]), NOW), "");
  assert.equal(autoReason(mk(["A", "B", "C"].map((s) => lead({ title: "Why the Example outage happened", source: s }))), NOW), "");
  assert.equal(autoReason(mk([lead({ title: "Acme listed by ransomware group", kind: "claim", source: "ransomwarelive" })]), NOW), "");
});

test("the queue puts incidents first and the summary counts only what still needs a decision", () => {
  const inc = mk([lead({ title: "Hospital hit by ransomware attack" })]), adv = mk([lead({ title: "Researchers describe new loader used by a crime group", tier: "vendor", source: "Lab" })]);
  const noise = mk([lead({ title: "Nine steps to protect your money from a cyber attack" })]), claim = mk([lead({ title: "Acme listed", kind: "claim", source: "ransomwarelive" })]);
  const q = backlog([adv, noise, claim, inc], NOW);
  assert.deepEqual(q.map((s) => s.id), [inc.id, adv.id]);
  const s = summary([adv, noise, claim, inc], NOW);
  assert.equal(s.waiting, 2); assert.equal(s.incidents, 1); assert.equal(s.closable_by_rule, 1); assert.equal(s.claims, 1);
});

test("the age of the queue counts from the oldest lead still open, not from an old lead that was handled hours ago", () => {
  const handled = lead({ title: "Hospital hit by ransomware attack", seen_at: "2026-11-18T10:00:00Z", _open: false });
  const fresh = lead({ title: "Hospital hit by ransomware attack", url: "https://example.org/fresh", seen_at: "2026-11-19T01:40:00Z", _open: true });
  const s = mk([handled, fresh]);
  assert.equal(s.waiting_since, "2026-11-19T01:40:00Z");
  const sum = summary([s], NOW);
  assert.equal(sum.oldest_hours, 0); assert.equal(sum.oldest_incident_hours, 0);
  const old = mk([lead({ title: "Hospital hit by ransomware attack", seen_at: "2026-11-18T22:00:00Z" })]);
  assert.equal(summary([old], NOW).oldest_incident_hours, 4);
});

test("the single-source rule closes English headlines that report nothing, and never judges other languages or official sources", () => {
  assert.match(autoReason(mk([lead({ title: "Nvidia projects AI growth beyond 2027 despite CEO exit" })]), NOW), /single-source/);
  assert.equal(autoReason(mk([lead({ title: "Iran targeted US infrastructure with cyberattacks, Homeland Security chief says" })]), NOW), "");
  assert.equal(autoReason(mk([lead({ title: "New GitDoor backdoors turn GitHub into covert channels" })]), NOW), "");
  assert.equal(autoReason(mk([lead({ title: "Güneş enerjisi santrali hacklendi, 3 aydır çalışamıyor", lang: "tr" })]), NOW), "");
  assert.equal(autoReason(mk([lead({ title: "Quarterly notes from the national centre", lang: "ja" })]), NOW), "");
  assert.equal(autoReason(mk([lead({ title: "Notes on a new loader family", tier: "vendor", source: "Lab" })]), NOW), "");
  assert.equal(autoReason(mk(["A", "B"].map((s) => lead({ title: "Nvidia projects AI growth beyond 2027 despite CEO exit", source: s }))), NOW), "");
});

test("closing a story logs every still-open link, not the first 40 links (closures used to repeat forever)", () => {
  // 45 links already handled, then 5 still open: the old code logged the first 40 (all handled) and never closed the 5
  const handled = Array.from({ length: 45 }, (_, i) => lead({ title: "Acme confirms data breach", url: "https://example.org/h" + i, source: "P" + i, _open: false }));
  const open = Array.from({ length: 5 }, (_, i) => lead({ title: "Acme confirms data breach", url: "https://example.org/o" + i, source: "Q" + i }));
  const s = mk([...handled, ...open]);
  assert.equal(s.urls.length, 50);
  assert.deepEqual(s.open_urls, open.map((l) => l.url));
  const lines = closeLines([{ s, why: "already on file: acme-breach-2026-11" }]);
  assert.deepEqual(lines.map((l) => l.url), open.map((l) => l.url));
  assert.match(lines[0].reason, /^story \w+: already on file: acme-breach-2026-11$/);
  // a story without open_urls (an older plan file) still closes by all its links
  assert.equal(closeLines([{ s: { id: "x", title: "t", urls: ["https://a.example/1"] }, why: "w" }]).length, 1);
});

test("triageVerdict: an on-file answer closes only against an event that exists", async () => {
  const { triageVerdict } = await import("../../scripts/backlog.mjs");
  const s = { kinds: ["news"], publishers: 1 }, ids = new Set(["dwp-online-services-offline-2026-11"]);
  assert.deepEqual(triageVerdict("already on file: dwp-online-services-offline-2026-11", s, ids), { act: "close", why: "triage: already on file: dwp-online-services-offline-2026-11", event: "dwp-online-services-offline-2026-11" });
  assert.equal(triageVerdict("already on file: made-up-event-2026-11", s, ids).act, "keep");
  assert.equal(triageVerdict("vendor marketing, not an event", s, ids).act, "close");
  assert.equal(triageVerdict("vendor marketing, not an event", s, ids).event, "");
  assert.equal(triageVerdict("short", s, ids).act, "keep");
  assert.equal(triageVerdict("already on file: dwp-online-services-offline-2026-11", { kinds: ["exploited"], publishers: 1 }, ids).act, "keep");
  assert.equal(triageVerdict("already on file: dwp-online-services-offline-2026-11", { kinds: [], publishers: 3 }, ids).act, "keep");
});

test("database rows only are closed even when three or more databases list the flaw; an exploited one or a report still goes to a reader (2026-12-05)", () => {
  const row = (src, o = {}) => lead({ title: "CVE-2026-5555 in Example Library (CVSS 6.5)", kind: "cve", tier: "vendor", source: src, ...o });
  const rows = mk(["NVD", "OSV", "GitHub Advisory"].map((s) => row(s)));
  assert.ok(rows.publishers >= 3);
  assert.match(autoReason(rows, NOW), /database row/);
  assert.equal(autoReason(mk([row("NVD"), row("OSV"), row("CISA KEV", { kind: "exploited", tier: "gov" })]), NOW), "");
  assert.equal(autoReason(mk([row("NVD"), row("OSV"), lead({ title: "Example Library flaw CVE-2026-5555 used in attacks", source: "News" })]), NOW), "");
});

test("the sorted record keeps what triagers kept while the story is open, for at most a week (2026-12-05)", async () => {
  const { nextSorted } = await import("../../scripts/backlog.mjs");
  const now = Date.parse("2026-12-05T20:00:00Z"), at = "2026-12-05T20:00:00Z";
  const s = nextSorted({ a: "2026-12-05T10:00:00Z", b: "2026-11-20T00:00:00Z", c: "2026-12-05T11:00:00Z" }, ["d", "x"], new Set(["a", "b", "d"]), at, now);
  assert.deepEqual(s, { a: "2026-12-05T10:00:00Z", d: at });
});

// reopened on file (10 Dec 2026): a story researchers closed as on file goes to the updater when it reopens, unless its pages changed
import { reopenedOnFile, sameAsClosed } from "../../scripts/backlog.mjs";
test("reopenedOnFile: latest on-file closure within the window, event must exist", () => {
  const now = Date.parse("2026-12-10T14:30:00Z"), ids = new Set(["greece-tax-2026-12", "nestle-2026-12"]);
  const lines = [
    { at: "2026-12-10T13:06:00Z", story: "a", reason: "already on file: greece-tax-2026-12 (confirmed)", urls: ["https://x/1", "https://x/2"] },
    { at: "2026-12-10T13:10:00Z", story: "b", reason: "already on file: nestle-2026-12", urls: ["https://y/1"] },
    { at: "2026-12-10T14:10:00Z", story: "b", reason: "updated nestle-2026-12", urls: ["https://y/1"] },     // latest is not on file
    { at: "2026-12-10T13:00:00Z", story: "c", reason: "already on file: missing-event-2026", urls: ["https://z/1"] }, // no such event
    { at: "2026-12-07T13:00:00Z", story: "d", reason: "already on file: greece-tax-2026-12", urls: ["https://w/1"] }, // too old
  ];
  const m = reopenedOnFile(lines, ids, now);
  assert.deepEqual([...m.keys()], ["a"]);
  assert.equal(m.get("a").event, "greece-tax-2026-12");
  assert.ok(m.get("a").urls.has("https://x/2"));
});
test("sameAsClosed: at least half the story's pages were in the closure", () => {
  const prior = { event: "e", urls: new Set(["https://x/1", "https://x/2", "https://x/3"]) };
  assert.equal(sameAsClosed({ urls: ["https://x/1", "https://x/2", "https://new/1"] }, prior), true);
  assert.equal(sameAsClosed({ urls: ["https://x/1", "https://new/1", "https://new/2"] }, prior), false); // mostly new: research
  assert.equal(sameAsClosed({ urls: [] }, prior), false);
  assert.equal(sameAsClosed({ urls: ["https://x/1"] }, undefined), false);
});

// re-sort (10 Dec 2026): stories kept long ago are sorted once more with stricter rules, oldest keep first, never twice
import { resortDue, resortAfterHours } from "../../scripts/backlog.mjs";
test("resortDue: kept more than the threshold ago, never re-sorted, oldest keep first", () => {
  const now = Date.parse("2026-12-10T17:00:00Z"), q = [{ id: "a" }, { id: "b" }, { id: "c" }, { id: "d" }, { id: "e" }];
  const sorted = { a: "2026-12-10T10:00:00Z", b: "2026-12-09T08:00:00Z", c: "2026-12-10T16:30:00Z", d: "2026-12-09T20:00:00Z" };
  assert.deepEqual(resortDue(q, sorted, { d: "2026-12-10T12:00:00Z" }, 6, now).map((s) => s.id), ["b", "a"]);
  assert.deepEqual(resortDue(q, sorted, {}, 0, now), [], "0 turns it off");
  assert.equal(resortAfterHours({ catch_up: { resort_after_hours: 12 } }), 12);
  assert.equal(resortAfterHours({}), 0);
});
