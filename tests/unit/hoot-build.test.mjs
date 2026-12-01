// Hoot's knowledge file (scripts/hoot-build.mjs). Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { buildKb, pageSections, tokenize, writeHoot } from "../../scripts/hoot-build.mjs";

const NOW = Date.parse("2026-11-29T20:00:00Z");
const ev = (o) => ({ id: "x", title: "Example event", date: "2026-11-29", category: "incident", severity: 2, status: "confirmed", summary: "Something happened.", country: "Canada", first_seen: "2026-11-29T10:00:00Z", ...o });

test("kb excludes claimed, duplicate and wire items", () => {
  const bundle = { events: [ev({ id: "a" }), ev({ id: "b", status: "claimed", org: "Acme Clinic", title: "Acme Clinic listed by a gang" }), ev({ id: "c", duplicate_of: "a" })],
    kev: [], docs: { "wire/latest": { items: [{ title: "Unchecked headline" }] } } };
  const kb = buildKb({ bundle }, NOW);
  assert.deepEqual(kb.docs.map((d) => d.id), ["a"]);
  assert.ok(!kb.docs.some((d) => /Acme Clinic|Unchecked/.test(d.title + d.text)));
  assert.equal(kb.index.acme, undefined);
});

test("kb excludes unreviewed community posts and non-live stories", () => {
  const chat = { posts: [{ id: "p1", text: "Patch your routers", reviewed_at: "2026-11-29T00:00:00Z" }, { id: "p2", text: "Unreviewed post" }] };
  const stories = { stories: [{ key: "ok-story", name: "Ok", headline: "A story", in_short: "Short", reviewed_at: "2026-11-28T00:00:00Z" },
    { key: "bad-story", name: "Bad", headline: "Withdrawn", in_short: "x", stale_reason: "card-wrong" }] };
  const kb = buildKb({ chat, stories }, NOW);
  const ids = kb.docs.map((d) => d.t + ":" + d.id);
  assert.ok(ids.includes("community:p1")); assert.ok(!ids.includes("community:p2"));
  assert.ok(ids.includes("library:ok-story")); assert.ok(!ids.includes("library:bad-story"));
});

test("kb leaves out actor profiles that rest on claims only", () => {
  const actors = { profiles: [{ id: "akira", name: "Akira", aliases: [], claims_only: false, last_seen: "2026-11-20", countries: [], sectors: [] },
    { id: "nobody", name: "Nobody Gang", aliases: [], claims_only: true }] };
  const kb = buildKb({ actors }, NOW);
  assert.deepEqual(kb.docs.filter((d) => d.t === "actor").map((d) => d.id), ["akira"]);
  assert.equal(kb.docs[0].url, "actors.html#a=akira");
});

test("pageSections splits by heading and strips markup", () => {
  assert.deepEqual(pageSections('<main><h2 id="x">Who</h2><p>We <b>map</b></p></main>', "about.html"), [{ title: "Who", text: "We map", url: "about.html#x" }]);
});

test("facts.threat is alert for a fresh severity-3 event, calm otherwise", () => {
  assert.equal(buildKb({ bundle: { events: [ev({ id: "a", severity: 3, first_seen: "2026-11-29T12:00:00Z" })], kev: [] } }, NOW).facts.threat, "alert");
  assert.equal(buildKb({ bundle: { events: [ev({ id: "a", severity: 3, first_seen: "2026-11-20T12:00:00Z" })], kev: [] } }, NOW).facts.threat, "calm");
  assert.equal(buildKb({ bundle: { events: [ev({ id: "a", severity: 1 })], kev: [] } }, NOW).facts.threat, "calm");
});

test("event and KEV docs link to their CyberView pages", () => {
  const kb = buildKb({ bundle: { events: [ev({ id: "abc-1" })], kev: [{ cve: "CVE-2024-3400", vendor: "Palo Alto Networks", product: "PAN-OS", name: "PAN-OS command injection", added: "2026-11-29" }] } }, NOW);
  assert.equal(kb.docs.find((d) => d.t === "event").url, "./#e=abc-1");
  const k = kb.docs.find((d) => d.t === "kev");
  assert.equal(k.url, "vulnerabilities.html#CVE-2024-3400");
  assert.deepEqual(k.cves, ["CVE-2024-3400"]);
});

test("tokenize keeps CVE ids and strips accents", () => {
  assert.deepEqual(tokenize("Été CVE-2024-3400!"), ["ete", "cve-2024-3400"]);
});

test("writeHoot survives missing inputs", () => {
  const root = mkdtempSync(join(tmpdir(), "hoot-"));
  mkdirSync(join(root, "config", "hoot"), { recursive: true });
  writeFileSync(join(root, "config", "site.json"), JSON.stringify({ hoot: { enabled: true } }));
  const r = writeHoot(root, NOW);
  assert.ok(r.warnings.length > 0);
  const h = JSON.parse(readFileSync(join(root, "site", "data", "hoot.json"), "utf8"));
  assert.deepEqual(h.kb.docs, []);
  assert.ok(existsSync(join(root, "site", "data", "hoot-mood.json")));
});

test("the off switch reaches hoot-mood.json", () => {
  const root = mkdtempSync(join(tmpdir(), "hoot-"));
  mkdirSync(join(root, "config", "hoot"), { recursive: true });
  writeFileSync(join(root, "config", "site.json"), JSON.stringify({ hoot: { enabled: false } }));
  writeHoot(root, NOW);
  assert.equal(JSON.parse(readFileSync(join(root, "site", "data", "hoot-mood.json"), "utf8")).enabled, false);
});

test("context docs come only from the grid and internet layers, labelled as context", () => {
  const bundle = { events: [], kev: [], context: {
    gdacs: { items: [{ name: "Drought in Somewhere" }] },
    grid: { items: [{ name: "SEC Chile: 8,573 customers without power", kind: "outage", country: "CL" }] },
    ioda: { items: [{ code: "GE", name: "Georgia" }] } } };
  const kb = buildKb({ bundle }, NOW), ctx = kb.docs.filter((d) => d.t === "outage");
  assert.deepEqual(ctx.map((d) => d.title), ["SEC Chile: 8,573 customers without power", "Internet disruption measured in Georgia"]);
  assert.ok(ctx.every((d) => d.text.startsWith("Context, not a cyber event.")));
});

test("top actors leave out unknown", () => {
  const kb = buildKb({ bundle: { events: [ev({ id: "a", actor: "unknown" }), ev({ id: "b", actor: "Akira" })], kev: [] } }, NOW);
  assert.deepEqual(kb.facts.top_actors.map((a) => a[0]), ["Akira"]);
});

test("fixture is real and pinned", () => {
  const f = JSON.parse(readFileSync(new URL("../fixtures/hoot/kb.json", import.meta.url), "utf8"));
  assert.ok(f.pinned_at && /^[0-9a-f]{40}$/.test(f.data_commit));
  for (const t of ["event", "kev", "actor", "page"]) assert.ok(f.docs.some((d) => d.t === t), t);
  assert.ok(f.docs.length > 500);
  assert.ok(!f.docs.some((d) => d.tags.includes("claimed")));
});

test("Hoot knows every known-exploited CVE the workbench holds, not only the map's recent ones (owner, 2026-11-30)", () => {
  const kb = buildKb({ bundle: { events: [], kev: [{ cve: "CVE-2026-1", vendor: "Fortinet", product: "FortiOS", name: "Recent", added: "2026-11-29", desc: "recent one" }] },
    workbench: { kev: [{ cve: "CVE-2026-1", vendor: "Fortinet", product: "FortiOS", name: "Recent", added: "2026-11-29" }, { cve: "CVE-2019-5591", vendor: "Fortinet", product: "FortiOS", name: "Old one", added: "2022-01-10" }] } }, NOW);
  const k = kb.docs.filter((d) => d.t === "kev").map((d) => d.id).sort();
  assert.deepEqual(k, ["CVE-2019-5591", "CVE-2026-1"], "each once");
});
