// What search engines read (owner, 2026-12-22): the home page must name the site in text, and every page needs its own short description
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { SITEMAP, sitemapXml, fullTitle, render, footer } from "../../scripts/pages.mjs";
const root = new URL("../../", import.meta.url), read = (p) => readFileSync(new URL(p, root), "utf8");
const HOME = JSON.parse(read("config/about.json")).pages.index;
const HAND = ["index", "vulnerabilities", "library", "trends", "tabletop", "community", "actors", "archive"], MADE = ["tools", "tool-pq", "tool-verify", "about", "access", "privacy", "terms"];
const meta = (h) => (h.match(/<meta name="description" content="([^"]*)"/) || [])[1] || "";

test("home page: the heading and the intro say what CyberView is, in visible text", () => {
  const h = read("site/index.html"), h1 = h.match(/<h1>([\s\S]*?)<\/h1>/)[1].replace(/<[^>]+>/g, "").trim();
  assert.equal(h1, "CyberView");
  assert.match(h, /<p id="phoneIntro"><span>A free live map of verified cyber threats worldwide/);
});

test("home page: the map's controls and outage panels are never used as the search description", () => {
  const h = read("site/index.html");
  for (const id of ["camp", "gridp", "wlDlg", "listTools", "days", "key", "wall", "notice", "fault"]) assert.match(h, new RegExp(`<(div|section|span)[^>]*id="${id}"[^>]*data-nosnippet`), id);
  // search engines read the attribute on div, section and span only
  assert.ok(!/<(?!div|section|span)[a-z0-9]+[^>]*data-nosnippet/.test(h));
  assert.ok(!/data-nosnippet/.test(h.match(/<h1>[\s\S]*?id="toFeed"/)[0]));
});

test("one home description everywhere it appears", () => {
  const h = read("site/index.html");
  assert.equal(meta(h), HOME);
  assert.ok(h.includes(`<meta property="og:description" content="${HOME}">`));
  assert.equal(JSON.parse(read("site/site.webmanifest")).description, HOME);
  assert.ok(read("site/seo.js").includes(JSON.stringify(HOME)));
});

test("every listed page has its own description, short enough to be shown whole", () => {
  const d = [...HAND.map((n) => [n, meta(read(`site/${n}.html`))]), ...MADE.map((n) => [n, (read(`legal/${n}.html`).match(/<!--\s*description:\s*(.+?)\s*-->/) || [])[1] || ""])];
  assert.equal(d.length, SITEMAP.length);
  for (const [n, t] of d) assert.ok(t.length >= 40 && t.length <= 155, `${n}: ${t.length} characters`);
  assert.equal(new Set(d.map((x) => x[1])).size, d.length);
});

test("every page links to the home page by name", () => {
  assert.ok(footer().includes('<a href="./">CyberView</a>'));
  assert.ok(render("terms", "<!-- title: T --><section></section>", { contact_email: "" }).includes('aria-label="CyberView home"><img src="logo.svg?v=2" alt="CyberView"'));
  for (const n of HAND.slice(1)) { const h = read(`site/${n}.html`); assert.ok(h.includes('<a href="./">CyberView</a>') && h.includes('alt="CyberView" width="32"'), n); }
});

test("titles: the site's name once", () => {
  assert.equal(fullTitle("Tools"), "Tools · CyberView"); assert.equal(fullTitle("How CyberView works"), "How CyberView works");
});

test("sitemap: a change date only where it is true", () => {
  const x = sitemapXml("2026-12-22", "2026-12-19"), mod = (p) => (x.match(new RegExp(`tools/${p}</loc>(?:<lastmod>([^<]+))?`)) || [])[1];
  assert.equal(mod(""), "2026-12-22"); assert.equal(mod("terms.html"), "2026-12-19"); assert.equal(mod("tools.html"), undefined);
  assert.equal((x.match(/<loc>/g) || []).length, SITEMAP.length);
});
