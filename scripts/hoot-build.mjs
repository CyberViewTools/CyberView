// Hoot's knowledge file (owner, 2026-11-29; design docs/superpowers/specs/2026-11-29-hoot-assistant-design.md). No AI model.
// Runs at the end of scripts/build.mjs and writes:
//   site/data/hoot.json       { built_at, brain (config/hoot/*.json), kb { built_at, docs, index, facts } }
//   site/data/hoot-mood.json  { enabled, mood, built_at }   (small: the Ask Hoot bubble reads it on every page)
// Hoot answers in the visitor's browser from this file only; nothing a visitor types is sent anywhere.
// Never in the kb: unchecked "being checked" reports (docs["wire/latest"]), claimed events, duplicates, unreviewed Community
// posts, Library stories that are not live (or that cite a card found wrong), actor profiles built on claims only.
// Run: node scripts/hoot-build.mjs                  write both files from the built site/data
//      node scripts/hoot-build.mjs fixture <out>    write a pinned, trimmed kb for tests (tests/fixtures/hoot/kb.json)
import { readFileSync, writeFileSync, mkdirSync, existsSync, readdirSync } from "node:fs";
import { join, dirname } from "node:path";
import { gzipSync } from "node:zlib";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
// 480 KB (was 400): every known-exploited CVE is in his notes since 2026-11-30 (owner); they load only when the chat is opened
export const BUDGET_GZ = 480 * 1024;
const DAY = 864e5;

// The engine (site/hoot-engine.js) has the same tokenizer; tests/unit/hoot-engine.test.mjs checks they agree.
const STOP = new Set("a an and are as at be been but by can do does for from had has have how i if in into is it its me my no not of on or our so than that the their them then there these they this to up us was we were what when where which who why will with you your about any all also get got just more most some very would could should did done".split(" "));
export function tokenize(text) {
  const s = String(text || "").normalize("NFKD").replace(/[̀-ͯ]/g, "").toLowerCase();
  const out = [];
  for (const m of s.matchAll(/cve-\d{4}-\d{4,7}|[a-z0-9]+/g)) { const t = m[0]; if (t.length > 1 && !STOP.has(t)) out.push(t); }
  return out;
}

const clip = (v, n) => { const s = String(v == null ? "" : v).replace(/\s+/g, " ").trim(); return s.length > n ? s.slice(0, n - 1).trimEnd() + "…" : s; };
const day = (v) => (/^\d{4}-\d{2}-\d{2}/.test(String(v || "")) ? String(v).slice(0, 10) : "");
const ymd = (ms) => new Date(ms).toISOString().slice(0, 10);
const arr = (v) => (Array.isArray(v) ? v : []);
const cveList = (v) => arr(v).filter((c) => /^CVE-\d{4}-\d{4,7}$/.test(c)).slice(0, 20);

function doc(o) {
  return { t: o.t, id: String(o.id), title: clip(o.title, 140), text: clip(o.text, 400), url: o.url, date: day(o.date), sev: Number(o.sev) || 0,
    tags: arr(o.tags).map((x) => clip(x, 40)).filter(Boolean).slice(0, 12), country: clip(o.country, 60), cves: cveList(o.cves), actor: clip(o.actor, 80),
    ...(o.seen ? { seen: String(o.seen).slice(0, 30) } : {}) };
}

/** Split a built page into its headed sections. Headings need an id (the link target). */
export function pageSections(html, page) {
  const body = String(html || "").replace(/<(script|style|nav|header|footer)[\s\S]*?<\/\1>/gi, " ");
  const parts = body.split(/(?=<h[23][^>]*\bid="[^"]+")/i).slice(1), out = [];
  const strip = (s) => s.replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&#39;|&apos;/g, "'").replace(/&quot;/g, '"').replace(/\s+/g, " ").trim();
  for (const p of parts) {
    const m = p.match(/^<h[23][^>]*\bid="([^"]+)"[^>]*>([\s\S]*?)<\/h[23]>([\s\S]*)$/i);
    if (!m) continue;
    const title = strip(m[2]), text = strip(m[3]);
    if (title) out.push({ title: clip(title, 140), text: clip(text, 400), url: `${page}#${m[1]}` });
  }
  return out;
}

function eventDocs(bundle) {
  return arr(bundle && bundle.events).filter((e) => e && e.id && !e.duplicate_of && e.status !== "claimed").map((e) => doc({
    t: "event", id: e.id, title: e.title, text: [e.plain || e.summary, e.org].filter(Boolean).join(" "), url: `./#e=${e.id}`, date: e.date, sev: e.severity,
    tags: [e.category, e.status, ...arr(e.sectors && e.sectors.values), e.surface && e.surface.value, e.sector].filter(Boolean), country: e.country,
    cves: e.cves, actor: e.actor, seen: e.first_seen }));
}
/** every entry of CISA's catalog CyberView holds (owner, 2026-11-30: all known exploited): the workbench's full list, with the
 *  map's recent entries (which carry a description) taking precedence */
function kevDocs(bundle, workbench) {
  const recent = arr(bundle && bundle.kev).filter((k) => k && k.cve), seen = new Set(recent.map((k) => k.cve));
  // older entries keep the name, vendor and product (what people ask by) and leave CISA's description to the linked record,
  // so all of them fit Hoot's notes budget
  const all = [...recent, ...arr(workbench && workbench.kev).filter((k) => k && k.cve && !seen.has(k.cve)).map((k) => ({ ...k, desc: "" }))];
  return all.filter((k) => k && /^CVE-\d{4}-\d+$/.test(k.cve || "")).map((k) => doc({
    t: "kev", id: k.cve, title: `${k.cve}: ${k.name || [k.vendor, k.product].filter(Boolean).join(" ")}`, text: [k.vendor, k.product, k.desc].filter(Boolean).join(" "),
    url: `vulnerabilities.html#${k.cve}`, date: k.added, sev: 3, tags: ["exploited", "kev", k.ransomware === true ? "ransomware" : ""].filter(Boolean), cves: [k.cve] }));
}
function cveDocs(workbench, have) {
  return arr(workbench && workbench.vulns).filter((v) => v && /^CVE-/.test(v.cve || "") && !have.has(v.cve)).map((v) => doc({
    t: "cve", id: v.cve, title: `${v.cve}: ${v.title || ""}`, text: [v.vendor, arr(v.products).join(", ")].filter(Boolean).join(" "),
    url: `vulnerabilities.html#${v.cve}`, date: v.date, sev: v.severity, tags: ["vulnerability"], cves: [v.cve] }));
}
function actorDocs(actors) {
  return arr(actors && actors.profiles).filter((p) => p && p.id && !p.claims_only).map((p) => doc({
    t: "actor", id: p.id, title: p.name, text: [arr(p.aliases).length ? "Also called " + arr(p.aliases).slice(0, 8).join(", ") + "." : "",
      arr(p.countries).length ? "Seen in " + arr(p.countries).slice(0, 5).map((c) => c[0] || c.name || c).join(", ") + "." : ""].filter(Boolean).join(" "),
    url: `actors.html#a=${p.id}`, date: p.last_seen, tags: ["actor", ...arr(p.aliases).slice(0, 8)], actor: p.name }));
}
function storyDocs(stories) {
  return arr(stories && stories.stories).filter((s) => s && /^[A-Za-z0-9-]{1,70}$/.test(s.key || "") && s.reviewed_at && s.stale_reason !== "card-wrong" && s.status !== "withdrawn").map((s) => doc({
    t: "library", id: s.key, title: s.headline || s.name, text: [s.name, s.in_short].filter(Boolean).join(": "), url: `library.html#story=${encodeURIComponent(s.key)}`,
    date: s.reviewed_at, tags: ["library", s.kind].filter(Boolean), actor: s.kind === "actor" ? s.name : "" }));
}
function communityDocs(chat) {
  return arr(chat && chat.posts).filter((p) => p && p.reviewed_at && p.id != null && !p.removed).slice(0, 200).map((p) => doc({
    t: "community", id: String(p.id), title: clip(p.text, 100), text: p.text, url: p.event_id ? `community.html#e=${p.event_id}` : "community.html", date: p.at, tags: ["community"] }));
}
function icsDocs(ics) {
  return arr(ics && ics.advisories).filter((a) => a && a.id).slice(0, 400).map((a) => doc({
    t: "ics", id: a.id, title: a.title, text: [a.vendor, arr(a.products).join(", ")].filter(Boolean).join(" "), url: "vulnerabilities.html#ot",
    date: a.published || a.updated, tags: ["ot", "ics", "industrial"], cves: a.cves }));
}
function contextDocs(bundle) {
  const out = [];
  // only the power-grid and internet-disruption layers: disaster alerts and the like are not questions Hoot is for
  for (const layer of ["grid", "ioda"]) {
    const c = bundle && bundle.context && bundle.context[layer];
    for (const [i, it] of arr(c && c.items).slice(0, 80).entries()) {
      const name = it && (layer === "ioda" ? (it.name ? `Internet disruption measured in ${it.name}` : "") : it.name || it.title || it.area || it.region);
      if (!name) continue;
      out.push(doc({ t: "outage", id: `${layer}-${i}`, title: name, text: `Context, not a cyber event. ${[it.kind, it.cause, it.country].filter(Boolean).join(", ")}`,
        url: layer === "grid" ? "./#grid" : "./", date: it.started_at || it.date || it.opened_at, tags: ["context", layer, it.kind].filter(Boolean), country: it.country }));
    }
  }
  return out;
}

function buildIndex(docs) {
  const index = {};
  docs.forEach((d, i) => {
    const w = new Map();
    const add = (text, k) => { for (const t of tokenize(text)) w.set(t, Math.max(w.get(t) || 0, k)); };
    add(d.text, 1); add([d.tags.join(" "), d.cves.join(" "), d.actor, d.country].join(" "), 2); add(d.title, 3);
    d.len = tokenize(d.title + " " + d.text).length || 1;
    for (const [t, k] of w) (index[t] || (index[t] = [])).push(i, k);
  });
  return index;
}

function facts(docs, now) {
  const ev = docs.map((d, i) => [d, i]).filter(([d]) => d.t === "event"), today = ymd(now), weekAgo = ymd(now - 7 * DAY), dayAgo = now - DAY;
  const week = ev.filter(([d]) => d.date >= weekAgo), tally = (list, f) => { const m = {}; for (const x of list) for (const k of f(x)) if (k) m[k] = (m[k] || 0) + 1; return m; };
  const top = (m, n) => Object.entries(m).sort((a, b) => b[1] - a[1] || (a[0] < b[0] ? -1 : 1)).slice(0, n);
  const fresh = (d) => Date.parse(d.seen || d.date) >= dayAgo;
  const sev3 = ev.filter(([d]) => d.sev === 3).sort((a, b) => ((b[0].seen || b[0].date) < (a[0].seen || a[0].date) ? -1 : 1));
  const kev24 = docs.map((d, i) => [d, i]).filter(([d]) => d.t === "kev" && d.date >= ymd(dayAgo));
  return {
    window_days: 7,
    counts: { today: ev.filter(([d]) => d.date === today).length, week: week.length,
      by_category: tally(week, ([d]) => [d.tags[0]]), by_severity: tally(week, ([d]) => [String(d.sev)]) },
    newest_sev3: sev3.slice(0, 5).map(([, i]) => i), new_kev_24h: kev24.slice(0, 10).map(([, i]) => i),
    top_countries: top(tally(week, ([d]) => [d.country].filter((c) => !/^(global|worldwide|multiple|international|unknown)/i.test(c))), 5),
    top_actors: top(tally(week, ([d]) => [d.actor].filter((a) => !/^(unknown|unattributed|none)\b/i.test(a))), 5),
    threat: sev3.some(([d]) => fresh(d)) || kev24.length ? "alert" : "calm",
    fixed_today: [],
  };
}

/** inputs: { bundle, actors, workbench, stories, chat, ics, pages: [{title, text, url}] }, any may be missing. */
export function buildKb(inputs = {}, now = Date.now()) {
  const { bundle, actors, workbench, stories, chat, ics, pages } = inputs;
  const kev = kevDocs(bundle, workbench), have = new Set(kev.map((d) => d.id));
  const docs = [...eventDocs(bundle), ...kev, ...cveDocs(workbench, have), ...actorDocs(actors), ...storyDocs(stories), ...icsDocs(ics),
    ...contextDocs(bundle), ...communityDocs(chat), ...arr(pages).map((p, i) => doc({ t: "page", id: p.url || String(i), title: p.title, text: p.text, url: p.url, tags: ["page"] }))];
  const index = buildIndex(docs);
  return { built_at: new Date(now).toISOString(), docs, index, facts: facts(docs, now) };
}

const readJson = (p) => { try { return JSON.parse(readFileSync(p, "utf8")); } catch { return null; } };
export const PAGES = ["about.html", "tools.html", "tool-pq.html", "tool-verify.html", "terms.html", "privacy.html"];
export const BRAIN_FILES = ["persona", "lines", "intents", "synonyms", "faq", "report-to"];

function brainOf(root) {
  const b = {};
  for (const f of BRAIN_FILES) b[f.replace("-", "_")] = readJson(join(root, "config", "hoot", f + ".json")) || {};
  return b;
}

export function inputsOf(root, warnings = []) {
  const D = join(root, "site", "data"), j = (f) => { const v = readJson(join(D, f)); if (!v) warnings.push(`${f} missing or unreadable`); return v; };
  const pages = [];
  for (const p of PAGES) { const f = join(root, "site", p); if (existsSync(f)) pages.push(...pageSections(readFileSync(f, "utf8"), p)); else warnings.push(`${p} not built`); }
  for (const f of arr(readJson(join(root, "config", "hoot", "faq.json"))?.items)) if (f && f.q && f.a) pages.push({ title: f.q, text: f.a, url: f.url || "about.html#meet-hoot" });
  // the plain wording is kept beside the bundle, one file per day (scripts/build.mjs); Hoot reads it, not the longer summary
  const bundle = j("bundle.json"), days = new Map();
  for (const e of arr(bundle && bundle.events)) { if (!e || e.plain || !/^\d{4}-\d{2}-\d{2}$/.test(e.date || "")) continue;
    if (!days.has(e.date)) days.set(e.date, (readJson(join(D, "detail", `${e.date}.json`)) || {}).events || {});
    const d = days.get(e.date)[e.id]; if (d && d.plain) e.plain = d.plain; }
  return { bundle, actors: j("actors.json"), workbench: j("workbench.json"), stories: readJson(join(D, "library", "stories.json")), chat: j("chat.json"), ics: readJson(join(D, "ics.json")), pages };
}

/** Write site/data/hoot.json and hoot-mood.json. Never throws for missing inputs; returns warnings instead. */
export function writeHoot(root, now = Date.now()) {
  const warnings = [], kb = buildKb(inputsOf(root, warnings), now);
  const site = readJson(join(root, "config", "site.json")) || {}, enabled = !(site.hoot && site.hoot.enabled === false);
  const out = JSON.stringify({ built_at: kb.built_at, brain: brainOf(root), kb }), gz = gzipSync(out).length;
  if (gz > BUDGET_GZ) warnings.push(`hoot.json over budget: ${Math.round(gz / 1024)} KB gzipped (limit ${BUDGET_GZ / 1024} KB)`);
  mkdirSync(join(root, "site", "data"), { recursive: true });
  writeFileSync(join(root, "site", "data", "hoot.json"), out);
  writeFileSync(join(root, "site", "data", "hoot-mood.json"), JSON.stringify({ enabled, mood: kb.facts.threat, built_at: kb.built_at }));
  return { bytes: out.length, gz_bytes: gz, warnings };
}

/** A pinned, trimmed kb from the current build, for tests. */
export function fixture(root, now = Date.now()) {
  const kb = buildKb(inputsOf(root), now), keep = { event: 300, kev: 150, actor: 60, library: 40, community: 30 };
  const seen = {}, docs = kb.docs.filter((d) => { seen[d.t] = (seen[d.t] || 0) + 1; return seen[d.t] <= (d.t === "page" ? 1e9 : keep[d.t] || 50); });
  const m = readJson(join(root, "site", "data", "manifest.json")) || {};
  const out = buildKb({}, now);
  out.docs = docs.map(({ len, ...d }) => d); out.index = buildIndex(out.docs); out.facts = facts(out.docs, now);
  return { pinned_at: new Date(now).toISOString(), data_commit: m.data_commit || "", ...out };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const root = join(HERE, "..");
  if (process.argv[2] === "fixture") {
    const f = fixture(root), out = process.argv[3];
    if (!out) { console.error("usage: node scripts/hoot-build.mjs fixture <out>"); process.exit(2); }
    mkdirSync(dirname(out), { recursive: true }); writeFileSync(out, JSON.stringify(f, null, 1) + "\n");
    const n = {}; f.docs.forEach((d) => { n[d.t] = (n[d.t] || 0) + 1; });
    console.log(`fixture: ${f.docs.length} docs ${JSON.stringify(n)} -> ${out}`);
  } else {
    const r = writeHoot(root); r.warnings.forEach((w) => console.warn("warning: hoot: " + w));
    console.log(`Hoot: ${r.gz_bytes} bytes gzipped (${r.bytes} raw)`);
  }
}
