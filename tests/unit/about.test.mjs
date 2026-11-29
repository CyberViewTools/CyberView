import { test } from "node:test";
import assert from "node:assert/strict";
import { problems, fill, aboutSection, about } from "../../scripts/about.mjs";

const inv = { pages: ["index", "about"], views: ["map", "grid"], layers: ["grid"], routines: ["sweep"] };
const a = { tagline: "T", intro: ["{events} events"], capabilities: [
  { key: "globe", title: "Globe", text: "x", link: "./", covers: { pages: ["index", "about"], views: ["map"] } },
  { key: "grid", title: "Grid", text: "{grid} sources", link: "./#grid", covers: { views: ["grid"], layers: ["grid"], routines: ["sweep"] } }] };

test("about: everything covered -> no problems", () => assert.deepEqual(problems(a, inv), []));

test("about: a new view, layer, page or routine with no entry fails, naming it", () => {
  const p = problems(a, { ...inv, views: [...inv.views, "power"], routines: ["sweep", "newjob"] });
  assert.ok(p.some((x) => /views "power" is not described/.test(x)));
  assert.ok(p.some((x) => /routines "newjob" is not described/.test(x)));
});

test("about: an entry covering something that does not exist fails", () => {
  assert.ok(problems(a, { ...inv, layers: [] }).some((x) => /covers layers "grid", which does not exist/.test(x)));
});

test("about: index description must match about.json", () => {
  const b = { ...a, pages: { index: "Live & verified" } };
  assert.deepEqual(problems(b, inv, '<meta name="description" content="Live &amp; verified">'), []);
  assert.ok(problems(b, inv, '<meta name="description" content="old text">').some((x) => /index.html/.test(x)));
});

test("about: numbers fill in, the rendered section escapes everything", () => {
  assert.equal(fill("{events} events, {nope}", { events: "340" }), "340 events, {nope}");
  const html = aboutSection({ ...a, intro: ["<img src=x>"], capabilities: [{ key: "k", title: "<b>", text: "a & b", link: "x.html\"onclick=1" }] }, {});
  assert.ok(!/<img|<b>|"onclick/.test(html) && /&lt;img/.test(html) && /a &amp; b/.test(html));
});

test("about: the real config/about.json has the required shape and labels AI text", () => {
  const r = about();
  assert.ok(r.tagline.length > 40 && r.tagline.length <= 200);
  assert.ok(r.capabilities.length >= 10 && r.capabilities.every((c) => c.key && c.title && c.text && c.link));
  assert.ok(JSON.stringify(r).includes("CyberView AI"));
});

// the data overview on the About page (moved from the status page, owner 2026-11-29)
import { overviewSection, overviewStages } from "../../scripts/about.mjs";
import { NAV, SITEMAP } from "../../scripts/pages.mjs";
const win = (k) => ({ hours: 24 * k, leads: 2000 * k, stories: 1500 * k, rule: 400 * k, researched: 1900 * k, to_event: 130 * k, added: 100 * k, updated: 60 * k, reviewed: 95 * k, passed: 64 * k, corrected: 28 * k, flagged: 3 * k });
const eff = { built_at: "2026-11-29T06:00:00Z", flow: { sources: { feeds: 6977, by_tier: { gov: 882, vendor: 1432, news: 4663 }, languages: 78, regions: 9 }, d1: win(1), d7: win(7) },
  sources: { events: 832, tier: { news: 678, gov: 55, database: 0 }, family: { rss: 484, gdelt: 124 }, publishers: [{ host: "x.example", name: "<b>X</b> News", events: 38 }] } };

test("overview: stages carry the 24-hour and 7-day figures", () => {
  const s = overviewStages(eff.flow);
  assert.deepEqual(s.map((x) => x.name), ["Sources", "Leads collected", "Stories", "Closed by rule", "Researched by AI agents", "Published events", "Second review"]);
  assert.equal(s[1].fig, "2,000"); assert.equal(s[1].f7, "14,000");
  assert.equal(s[5].fig, "160"); assert.match(s[6].sub, /64 passed, 28 corrected, 3 flagged/);
});

test("overview: both panels render, every value escaped, empty rows left out", () => {
  const html = overviewSection(eff);
  assert.match(html, /<section class="panel legal" id="flow">\s*<h2>How the data flows<\/h2>/);
  assert.match(html, /<section class="panel legal" id="from">\s*<h2>Where the data comes from<\/h2>/);
  assert.ok(html.includes("&lt;b&gt;X&lt;/b&gt; News") && !html.includes("<b>X"));
  assert.ok(html.includes("Government or CERT") && !html.includes("Database row"));
  assert.ok(!/<script|\son[a-z]+=/.test(html));
});

test("overview: no figures, no panel", () => {
  assert.equal(overviewSection(null), ""); assert.equal(overviewSection({ error: "x" }), ""); assert.equal(overviewSection({ flow: { error: "x" } }), "");
  assert.deepEqual(overviewStages({ d1: win(1) }), []);
});

test("status page is not in the menu or the sitemap", () => {
  assert.ok(!NAV.some((x) => /status/.test(x[0])) && !SITEMAP.some((p) => /status/.test(p)));
});

// CyberView on X: one address everywhere (config/site.json x_url)
import { readFileSync as rf, readdirSync as rd } from "node:fs";
import { xUrl, render } from "../../scripts/pages.mjs";
test("x link: every page with a top bar, the map page and the search data carry config/site.json x_url", () => {
  const u = xUrl(), site = new URL("../../site/", import.meta.url);
  assert.match(u, /^https:\/\/x\.com\/\w+$/);
  for (const f of ["index", "vulnerabilities", "library", "trends", "tabletop", "community", "actors", "archive", "status"]) {
    const h = rf(new URL(f + ".html", site), "utf8"), all = [...h.matchAll(/https:\/\/x\.com\/\w+/g)].map((m) => m[0]);
    assert.ok(all.length >= 2 && all.every((x) => x === u), f + ".html");
    assert.ok(h.includes(`<a class="xlink" href="${u}" target="_blank" rel="noopener noreferrer"`), f + ".html header link");
  }
  assert.ok(rf(new URL("seo.js", site), "utf8").includes(`"sameAs": ["${u}", "${u.replace("https://x.com/", "https://twitter.com/")}"]`));
  const page = render("terms", "<!-- title: T --><section class=\"intro\"><h1>T</h1></section>", { contact_email: "" });
  assert.ok(page.includes(`class="xlink" href="${u}"`) && page.includes(`class="sheetx" href="${u}"`) && /<footer class="foot">.*x\.com/.test(page));
  assert.ok(rd(site).length > 0);
});
