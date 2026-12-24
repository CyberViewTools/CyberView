// The description of CyberView, kept current. No AI model.
// config/about.json is the one description (tagline, intro, one entry per capability). This script
//   - fills {feeds} {events} {cves} {grid} from live data, so the numbers are right at every build
//   - renders the About page's "What CyberView is" section (scripts/pages.mjs calls aboutSection())
//   - `check`: fails when a page, view, map layer or active routine is not covered by an entry, when an entry covers
//     something that does not exist, or when site/index.html's description drifts from about.json. Run in CI (npm run ci)
//     so a new feature cannot ship undescribed.
// Run: node scripts/about.mjs check | show
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, readJson, readStatus } from "./lib/store.mjs";

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
export const about = () => JSON.parse(readFileSync(join(ROOT, "config", "about.json"), "utf8"));
const fmt = (n) => (Number.isFinite(n) && n > 0 ? n.toLocaleString("en-US") : "");

/** Live numbers. Each falls back to "" (and its sentence still reads) when the data is missing. */
export async function numbers() {
  let feeds = 0;
  try { feeds = (await import("./collect.mjs")).FEEDS.length; } catch { feeds = 0; }
  try { const c = await import("./collect.mjs"); feeds = c.activeFeeds(c.loadFeedConfig()).length; } catch { /* counted above */ }
  let events = 0;
  const ed = join(DATA, "events");
  if (existsSync(ed)) for (const m of readdirSync(ed)) { try { events += readdirSync(join(ed, m)).filter((f) => f.endsWith(".json")).length; } catch { /* not a month */ } }
  const cves = Number(readStatus().cve_total) || 0;
  let grid = 0;
  try {
    const { SOURCES } = await import("./grid.mjs"), live = readJson(join(DATA, "grid", "live.json"), {}) || {};
    grid = Object.keys(SOURCES).filter((k) => !SOURCES[k].paused && !/^not connected/.test(((live.sources || {})[k] || {}).error || "")).length;
  } catch { grid = 0; }
  return { feeds: fmt(feeds) || "more than 130", events: fmt(events) || "hundreds of", cves: fmt(cves) || "every published", grid: fmt(grid) || "several" };
}
export const fill = (text, n) => String(text).replace(/\{(\w+)\}/g, (m, k) => (k in n ? n[k] : m));

/** The About page's generated section (HTML, every value escaped). */
export function aboutSection(a, n) {
  const caps = a.capabilities.filter((c) => !c.hidden).map((c) => `    <li><strong><a href="${esc(c.link)}">${esc(c.title)}</a>:</strong> ${esc(fill(c.text, n))}</li>`).join("\n");
  return `<section class="panel legal" id="what">
  <h2>What CyberView is</h2>
${a.intro.map((p) => `  <p>${esc(fill(p, n))}</p>`).join("\n")}
  <ul>
${caps}
  </ul>
</section>`;
}

/* The data overview on the About page (owner, 2026-11-29: moved here from the status page, which is no longer linked).
   Built at every build from site/data/efficiency.json (`flow` and `sources`), no AI model; the same figures and the
   same markup classes (archive.css: ol.flow, ul.hbars) the status page uses. */
const num = (v) => (typeof v === "number" && Number.isFinite(v) ? Math.max(0, Math.round(v)) : 0);
const en = (v) => num(v).toLocaleString("en-US");
const pct = (a, b) => (b ? Math.round(a / b * 100) : 0);
const TIER_LABEL = { gov: "Government or CERT", vendor: "Security vendor", news: "News", database: "Database row (CVE, breach)", untraced: "No lead (own search)", "before-leads": "Before lead files" };
const FAMILY_LABEL = { rss: "Agency, vendor, news RSS", "bing-news": "Bing News", gdelt: "GDELT", "google-news": "Google News (retired)", "cve-kev": "CVE corpus, NVD and KEV", claims: "Leak-site claims",
  grid: "Grid operators", other: "Other open sources", untraced: "No lead (own search)", "before-leads": "Before lead files" };

/** Pure: the flow stages from efficiency.json `flow` ({ sources, d1, d7 }); [] when the figures are missing. */
export function overviewStages(F) {
  const a = F && F.d1, b = F && F.d7, S = F && F.sources;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return [];
  const T = (S && S.by_tier) || {}, out = [];
  if (S && num(S.feeds)) out.push({ name: "Sources", fig: en(S.feeds) + " feeds", sub: `${num(T.gov)} government or CERT, ${num(T.vendor)} vendor, ${num(T.news)} news feeds; ${num(S.languages)} languages, ${num(S.regions)} regions`,
    what: "Government, vendor and news feeds, standing news searches and public databases, checked every 30 minutes." });
  out.push({ name: "Leads collected", fig: en(a.leads), per: true, f7: en(b.leads), what: "New items the feeds, searches and databases filed. Scripts, no AI model." });
  out.push({ name: "Stories", fig: en(a.stories), per: true, f7: en(b.stories), what: "Leads about the same thing grouped into one story by a script, so each is read once." });
  out.push({ name: "Closed by rule", fig: en(a.rule), per: true, f7: en(b.rule), what: "Routine bulletins, commentary, bare database rows and repeats, closed by written rules. No AI model." });
  out.push({ name: "Researched by AI agents", fig: en(a.researched), per: true, f7: en(b.researched), what: "Stories read from the original pages by CyberView Tools AI.",
    share: num(a.researched) ? `${en(a.to_event)} (${pct(num(a.to_event), num(a.researched))}%) became or updated an event` : "" });
  out.push({ name: "Published events", fig: en(num(a.added) + num(a.updated)), per: true, f7: en(num(b.added) + num(b.updated)), sub: `${en(a.added)} new, ${en(a.updated)} updated`,
    what: "Checked events written up from the pages read, then validated and published by scripts." });
  out.push({ name: "Second review", fig: en(a.reviewed), per: true, f7: en(b.reviewed), sub: `${en(a.passed)} passed, ${en(a.corrected)} corrected, ${en(a.flagged)} flagged`,
    what: "A different AI agent checks every new or changed event against its sources." });
  return out;
}

/** Pure: one bar list (label, bar, count), largest first, at most `max` rows; "" when nothing is counted. */
function bars(counts, label, max) {
  const rows = Object.entries(counts || {}).map(([k, v]) => [String(k).slice(0, 80), num(v)]).filter(([, v]) => v > 0).sort((x, y) => y[1] - x[1] || (x[0] < y[0] ? -1 : 1)).slice(0, max);
  if (!rows.length) return "";
  const top = rows[0][1];
  return `<ul class="hbars">${rows.map(([k, v]) => `<li class="hrow"><span class="hlab">${esc(label(k))}</span><span class="htrack"><span class="hfill" style="width:${Math.max(1, Math.round(v / top * 100))}%"></span></span><span class="hval">${en(v)}</span></li>`).join("")}</ul>`;
}

/** The About page's data overview (HTML, every value escaped): how the data flows and where it comes from.
 *  `eff` is site/data/efficiency.json; returns "" when it has no flow figures, so the page never shows an empty panel. */
export function overviewSection(eff) {
  if (!eff || typeof eff !== "object" || eff.error) return "";
  const stages = overviewStages(eff.flow && !eff.flow.error ? eff.flow : null);
  if (!stages.length) return "";
  const day = typeof eff.built_at === "string" && /^\d{4}-\d{2}-\d{2}T/.test(eff.built_at) ? eff.built_at.slice(0, 16).replace("T", " ") + " UTC" : "";
  const flow = stages.map((s, i) => `    <li class="fstage"><div class="fl"><h3 class="fname">${esc(s.name)}</h3><p class="ffig"><span class="fnum">${esc(s.fig)}</span>${s.per ? '<span class="fper"> in 24 h</span>' : ""}${s.f7 ? `<span class="fsep"> · </span><span class="f7">${esc(s.f7)} in 7 days</span>` : ""}</p></div>` +
    `<div class="fr">${s.sub ? `<p class="fsub">${esc(s.sub)}</p>` : ""}<p class="fwhat">${esc(s.what)}</p></div>${s.share ? `<p class="fshare">${esc(s.share)}</p>` : ""}${i < stages.length - 1 ? '<span class="farrow" aria-hidden="true">→</span>' : ""}</li>`).join("\n");
  let html = `<section class="panel legal" id="flow">
  <h2>How the data flows</h2>
  <p>Each stage's count for the last 24 hours, with 7 days in smaller text. Only the reading is done by AI; collecting, rules and publishing are scripts.${day ? ` Figures as of ${esc(day)}, refreshed at every build.` : ""}</p>
  <ol class="flow">
${flow}
  </ol>
  <p>Each stage counts what it did in the window, so the stages need not add up. Reports that are not checked yet appear only in the labelled "Reported, being checked" list on the map page; they are never drawn on the globe or counted as events.</p>
</section>`;
  const S = eff.sources && !eff.sources.error ? eff.sources : null;
  if (S) {
    const pubs = {}, names = {};
    for (const p of Array.isArray(S.publishers) ? S.publishers.slice(0, 10) : []) if (p && typeof p.host === "string") { pubs[p.host] = p.events; names[p.host.slice(0, 80)] = typeof p.name === "string" ? p.name.slice(0, 80) : p.host; }
    const blocks = [
      ["tier", "By source tier", bars(S.tier, (k) => TIER_LABEL[k] || k, 7)],
      ["family", "By collector", bars(S.family, (k) => FAMILY_LABEL[k] || k, 7)],
      ["publishers", "Top publishers cited", bars(pubs, (k) => names[k] || k, 10)],
    ].filter((b) => b[2]);
    if (blocks.length) html += `

<section class="panel legal" id="from">
  <h2>Where the data comes from</h2>
  <p>${en(S.events)} events first seen in the last 7 days, by the kind of source and the collector that found them, and the publishers they cite most.</p>
  <div class="from">
${blocks.map(([k, t, b]) => `    <div class="fblock" data-from="${k}"><h3>${t}</h3>${b}</div>`).join("\n")}
  </div>
  <p>Bars count events, one colour. Tier is the highest of the leads that carried an event, collector the one that found it first; "no lead" means an agent's own search or a feed sync found it.</p>
</section>`;
  }
  return html;
}

/** What exists in the code: pages, views, map layers, routines that are on, and AI routines that ship off (not retired). */
export async function inventory() {
  const { NAV, LIBNAV, APPS, OFFMENU, PAGE_KINDS } = await import("./pages.mjs");
  const index = readFileSync(join(ROOT, "site", "index.html"), "utf8"), app = readFileSync(join(ROOT, "site", "app.js"), "utf8");
  const block = (name) => { const i = app.indexOf(`var ${name}={`); if (i < 0) return []; const j = app.indexOf("\n};", i); return [...app.slice(i, j).matchAll(/^\s{2}([a-z]+):\{label:/gm)].map((m) => m[1]); };
  return {
    pages: [...new Set(NAV.concat(LIBNAV || []).map((x) => x[2]).concat(Object.keys(APPS || {}), OFFMENU || [], PAGE_KINDS || []))],   // the Tools apps count as pages
    views: [...new Set([...index.matchAll(/data-view="([a-z]+)"/g)].map((m) => m[1]))],
    layers: [...block("CTX_DEFS"), ...block("ARC_DEFS")],
    // a routine that ships switched off (not retired) is described already, so turning it on is one edit in routines.json
    routines: (readJson(join(ROOT, "routines.json"), { routines: [] }).routines || []).filter((r) => r.active !== false || (r.tier === "ai" && !r.retired)).map((r) => r.key),
  };
}

/** Pure: problems with the description against the inventory. */
export function problems(a, inv, indexHtml = "") {
  const out = [], covered = { pages: new Set(), views: new Set(), layers: new Set(), routines: new Set() };
  if (!a || !a.tagline || !Array.isArray(a.intro) || !Array.isArray(a.capabilities)) return ["config/about.json: needs tagline, intro and capabilities"];
  for (const c of a.capabilities) {
    if (!c.key || !c.title || !c.text || !c.link) out.push(`capability ${c.key || "?"}: needs key, title, text and link`);
    for (const [kind, list] of Object.entries(c.covers || {})) {
      if (!covered[kind]) { out.push(`capability ${c.key}: unknown covers kind "${kind}"`); continue; }
      for (const k of list) { if (!inv[kind].includes(k)) out.push(`capability ${c.key}: covers ${kind} "${k}", which does not exist`); covered[kind].add(k); }
    }
  }
  for (const kind of Object.keys(covered)) for (const k of inv[kind]) if (!covered[kind].has(k)) out.push(`${kind} "${k}" is not described in config/about.json: add it to a capability's covers (or a new capability)`);
  const m = /<meta name="description" content="([^"]*)">/.exec(indexHtml);
  if (indexHtml && a.pages && a.pages.index && (!m || m[1] !== a.pages.index.replace(/&/g, "&amp;"))) out.push("site/index.html: meta description differs from config/about.json pages.index");
  return out;
}

async function main() {
  const cmd = process.argv[2] || "check", a = about();
  if (cmd === "show") { const n = await numbers(); console.log(a.tagline + "\n"); a.intro.forEach((p) => console.log(fill(p, n) + "\n")); a.capabilities.forEach((c) => console.log(`- ${c.title}: ${fill(c.text, n)}`)); return; }
  const p = problems(a, await inventory(), readFileSync(join(ROOT, "site", "index.html"), "utf8"));
  if (p.length) { console.log(`about: ${p.length} problem(s)`); p.forEach((x) => console.log("  " + x)); process.exit(1); }
  console.log(`about: every page, view, map layer and routine is described (${a.capabilities.length} capabilities)`);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
