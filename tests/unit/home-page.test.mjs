// The events written into the home page's HTML (site/home-lib.js picks them, scripts/home-page.mjs writes them).
import test from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { render, fill, sentence, homePage } from "../../scripts/home-page.mjs";

const Home = globalThis.CVHome;
const root = new URL("../../", import.meta.url), read = (p) => readFileSync(new URL(p, root), "utf8");
const NOW = Date.parse("2026-12-25T15:00:00Z"), BUILT = "2026-12-25T15:00:00.000Z";
const ev = (id, x = {}) => ({ id, title: `Event ${id}`, date: "2026-12-24", category: "incident", severity: 2, status: "confirmed", summary: "First sentence here. Second one.",
  sources: [{ name: "P", url: "https://p.example/a" }], np: 1, validation: { state: "single_source" }, review: { state: "passed" }, ...x });
const ids = (l) => l.map((e) => e.id);

test("selection: claims and routine items are not counted; disputed and flagged are counted but never headlined", () => {
  const hp = ["Attackers are using it"];
  const s = Home.select([ev("plain-one"), ev("high-one", { hp }), ev("claim-one", { status: "claimed", hp }), ev("routine-one", { routine: "why" }),
    ev("disputed-one", { hp, validation: { state: "disputed" } }), ev("flagged-one", { hp, review: { state: "flagged" } }), ev("unconfirmed-one", { validation: { state: "unconfirmed_claim" } }),
    ev("old-one", { date: "2026-12-01", hp }), ev("dupe-one", { duplicate_of: "plain-one" })], NOW);
  assert.equal(s.total, 5); assert.equal(s.high, 3);
  assert.deepEqual(ids(s.top), ["high-one"]); assert.deepEqual(ids(s.newest), ["plain-one"]);
});

test("selection: five headlined by priority, then the newest, none twice, whatever the input order", () => {
  const list = Array.from({ length: 30 }, (_, i) => ev(`event-${String(i).padStart(2, "0")}`, { date: `2026-12-${20 + (i % 6)}`, hp: i < 8 ? ["x"] : [], severity: 1 + (i % 3) }));
  const s = Home.select(list, NOW), r = Home.select([...list].reverse(), NOW);
  assert.equal(s.top.length, 5); assert.equal(s.newest.length, 12);
  assert.equal(new Set(ids(s.top).concat(ids(s.newest))).size, 17);
  assert.deepEqual(ids(s.top), ids(r.top)); assert.deepEqual(ids(s.newest), ids(r.newest));
  for (let i = 1; i < 5; i++) assert.ok(s.top[i - 1].pri >= s.top[i].pri);
  for (let i = 1; i < 12; i++) assert.ok(s.newest[i - 1].date >= s.newest[i].date);
});

test("the live page ranks and headlines with the same code", () => {
  const app = read("site/app.js"), h = read("site/index.html");
  for (const f of ["CVHome.priority(", "CVHome.urgent(", "CVHome.whatMatters(", "CVHome.byPriority", "CVHome.byNewest", "CVHome.inWindow(", "CVHome.confOf(", "CVHome.sourceLabel("]) assert.ok(app.includes(f), f);
  assert.ok(h.indexOf('src="home-lib.js"') > 0 && h.indexOf('src="home-lib.js"') < h.indexOf('src="app.js"'));
});

test("the writer escapes untrusted text and keeps the marks, so it can run again", () => {
  const sel = Home.select([ev("bad-one", { title: `<script>x()</script> "q" onload='y' $& $1 \u202e`, summary: "<img src=x onerror=alert(1)> done." })], NOW);
  const shell = read("site/index.html"), once = fill(shell, render(sel, BUILT));
  assert.ok(once.includes("&lt;script&gt;x()&lt;/script&gt; &quot;q&quot; onload=&#39;y&#39; $&amp; $1"));
  assert.ok(!once.includes("<script>x()") && !once.includes("<img src=x") && !once.includes("\u202e"));
  assert.ok(once.includes('href="events/bad-one.html"') && once.includes("as of <time") && once.includes("2026-12-25 15:00 UTC") && once.includes("CyberView Tools AI"));
  assert.equal(fill(once, render(sel, BUILT)), once);
  assert.throws(() => fill("<p>no marks</p>", render(sel, BUILT)));
});

test("one plain sentence", () => {
  assert.equal(sentence({ summary: "Version 2.4.1 of the U.S. tool is affected. More." }), "Version 2.4.1 of the U.S. tool is affected.");
  assert.equal(sentence({ plain: "Plain words.", summary: "Other." }), "Plain words.");
  assert.ok(sentence({ summary: "word ".repeat(100) }).length <= 220);
});

test("from a build: only events with a page, plain wording from the day's detail", () => {
  const site = mkdtempSync(join(tmpdir(), "cvh-"));
  try {
    mkdirSync(join(site, "data", "detail"), { recursive: true }); mkdirSync(join(site, "events"));
    writeFileSync(join(site, "index.html"), read("site/index.html"));
    writeFileSync(join(site, "data", "bundle.json"), JSON.stringify({ built_at: BUILT, events: [ev("has-page"), ev("no-page")] }));
    writeFileSync(join(site, "data", "detail", "2026-12-24.json"), JSON.stringify({ events: { "has-page": { plain: "In plain words." } } }));
    writeFileSync(join(site, "events", "has-page.html"), "");
    const h = homePage(site);
    assert.ok(h.includes("In plain words.") && h.includes("events/has-page.html") && !h.includes("no-page"));
  } finally { rmSync(site, { recursive: true }); }
});

test("it can never stop a deploy", () => {
  // the script fails softly (no build here to read, or an unwritable target) and the step is optional in the workflow
  const r = spawnSync(process.execPath, ["scripts/home-page.mjs", "--out", "/nonexistent/dir/x.html"], { cwd: root, encoding: "utf8" });
  assert.equal(r.status, 0); assert.match(r.stderr, /::warning::home page left as the plain shell/);
  assert.match(read(".github/workflows/pages.yml"), /name: Write the current events into the home page \(optional\)\n\s+continue-on-error: true\n\s+timeout-minutes: 2\n\s+run: node scripts\/home-page\.mjs/);
});
