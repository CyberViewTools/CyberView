// The page of its own each event, country, actor and Library story gets (scripts/event-pages.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, existsSync, readdirSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildEventPages, hasPage, isListed, slug, cut } from "../../scripts/event-pages.mjs";

const ev = (id, x = {}) => ({ id, title: `Title <b>${id}</b> & "more"`, date: "2026-12-20", category: "incident", severity: 2, status: "confirmed", country: "Canada", place: "Toronto", loc: "victim", org: "Org " + id, summary: "What happened, at length.", plain: "What happened.",
  action: "Do this.", cves: [], sources: [{ name: "Paper", url: "https://paper.example/a", published: "2026-12-20" }], np: 1, validation: { state: "single_source" }, review: { state: "passed", at: "2026-12-20T10:00:00Z" }, ...x });

test("claims and duplicates never get a page; disputed, flagged and routine ones are kept from search", () => {
  assert.ok(!hasPage(ev("a-a-a", { status: "claimed" }))); assert.ok(!hasPage(ev("a-a-a", { duplicate_of: "b" }))); assert.ok(!hasPage(ev("../../x")));
  for (const x of [{ validation: { state: "disputed" } }, { review: { state: "flagged" } }, { routine: "why" }]) { assert.ok(hasPage(ev("a-a-a", x))); assert.ok(!isListed(ev("a-a-a", x))); }
});
test("pages, lists and sitemaps", () => {
  const out = mkdtempSync(join(tmpdir(), "cvp-"));
  try {
    const list = [ev("one-a"), ev("two-b", { sources: [{ name: "X", url: "javascript:alert(1)" }, { name: "Y", url: "https://y.example/1" }] }), ev("three-c"), ev("hidden-d", { routine: "why" }), ev("claim-e", { status: "claimed" }), ev("src-f", { category: "report", loc: "source", place: "Ottawa" })];
    const n = buildEventPages({ events: list, actors: { profiles: [{ id: "grp", name: "Grp", aliases: [], attributed: [], named: [{ event_id: "one-a" }] }, { id: "only", name: "Only", named: [], attributed: [], claimed: [{ event_id: "claim-e" }] }] },
      stories: [{ name: "Storm", headline: "Storm", in_short: "s", n: 1, reviewed_at: "2026-12-01T00:00:00Z", sections: [{ h: "who", sentences: [{ t: "A.", cites: ["a".repeat(40)] }] }], src: [{ sha1: "a".repeat(40), title: "R", authors: [] }] }, { name: "Empty", n: 0, reviewed_at: "x", sections: [] }], builtAt: "2026-12-22T00:00:00Z", outDir: out });
    assert.deepEqual([n.events, n.countries, n.actors, n.stories], [5, 1, 1, 1]);
    const h = readFileSync(join(out, "events", "one-a.html"), "utf8");
    assert.ok(h.includes("Title &lt;b&gt;one-a&lt;/b&gt; &amp; &quot;more&quot;") && !h.includes("<b>one-a"));
    assert.ok(h.includes('rel="canonical" href="https://cyberview.tools/events/one-a.html"') && h.includes("https://paper.example/a") && h.includes("1 source"));
    assert.ok(!/<script(?![^>]*\bsrc=)/.test(h) && !/\son[a-z]+=/.test(h) && /Content-Security-Policy/.test(h));
    assert.ok(!readFileSync(join(out, "events", "two-b.html"), "utf8").includes("javascript:"));
    assert.ok(readFileSync(join(out, "events", "hidden-d.html"), "utf8").includes("noindex"));
    assert.ok(!existsSync(join(out, "events", "claim-e.html")) && !existsSync(join(out, "actor", "only.html")));
    assert.ok(!readFileSync(join(out, "events", "src-f.html"), "utf8").includes("Ottawa"), "a source's address is not where it happened");
    const sm = readFileSync(join(out, "sitemap-events.xml"), "utf8");
    assert.ok(sm.includes("events/one-a.html") && !sm.includes("hidden-d") && !sm.includes("claim-e"));
    assert.match(readFileSync(join(out, "sitemap.xml"), "utf8"), /<sitemapindex[\s\S]*sitemap-pages\.xml[\s\S]*sitemap-events\.xml/);
    assert.ok(readdirSync(join(out, "country")).includes("canada.html"));
  } finally { rmSync(out, { recursive: true }); }
});
test("slugs and cuts", () => { assert.equal(slug("Côte d'Ivoire"), "cote-divoire"); assert.equal(cut("one two three", 9), "one two…"); assert.equal(cut("short", 9), "short"); });
