// One page per checked event, country, actor and Library story (owner, 2026-12-22), so a search engine or a shared link
// reaches the reporting itself instead of the map's front page. No AI model: the pages hold only what is already published.
//   site/events/<id>.html        an event: what happened, what to do, every source, how sure CyberView is
//   site/events/<YYYY-MM>.html   every event of a month, and site/events/index.html the months
//   site/country/<name>.html     a country's events, and site/country/index.html the countries
//   site/actor/<id>.html         an actor named or attributed in checked events
//   site/story/<name>.html       a reviewed Library story that rests on at least one report
//   site/sitemap-events.xml, sitemap-more.xml, listed in sitemap.xml
// Never written: unverified claims, duplicates, and actors known only from claims. Written but kept out of search results
// (noindex): disputed or flagged events, and routine items. Called by scripts/build.mjs; a fault there never stops a deploy.
// The pages are static (no data is fetched); text is escaped; links are https or this site's own.
import { writeFileSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join } from "node:path";
import { ROOT } from "./lib/store.mjs";
import { CSP, NAV, xUrl, sitemapIndex } from "./pages.mjs";
import { withAnalytics } from "./lib/analytics.mjs";

const SITE = "https://cyberview.tools", BY = "CyberView Tools AI";
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const isId = (s) => /^[a-z0-9][a-z0-9-]{2,119}$/.test(s || "");
const https = (u) => { try { const x = new URL(String(u)); return x.protocol === "https:" || x.protocol === "http:" ? x.href : ""; } catch { return ""; } };
const day = (s) => (/^\d{4}-\d{2}-\d{2}/.test(s || "") ? new Date(String(s).slice(0, 10) + "T12:00:00Z").toLocaleDateString("en-CA", { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" }) : "");
const monthName = (m) => new Date(m + "-15T12:00:00Z").toLocaleDateString("en-CA", { year: "numeric", month: "long", timeZone: "UTC" });
export const slug = (s) => String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/['’]/g, "").replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 80);
/** Cut at a word, for the lengths search results and link previews show. */
export const cut = (s, n) => { const t = String(s || "").replace(/\s+/g, " ").trim(); if (t.length <= n) return t; const c = t.slice(0, n - 1); return c.slice(0, Math.max(c.lastIndexOf(" "), n * 0.6)).replace(/[\s,;:.]+$/, "") + "…"; };
const plural = (n, one, many = one + "s") => `${n.toLocaleString("en-CA")} ${n === 1 ? one : many}`;

export const CAT = {
  incident: ["Incident", "Incidents"], report: ["Threat report", "Threat reports"], vuln: ["Patch or advisory", "Patches and advisories"], policy: ["Law and policy", "Law and policy"],
  enforcement: ["Law enforcement", "Law enforcement"], investment: ["Investment and vendors", "Investment and vendors"], outage: ["Outage", "Outages"] };
const SEV = ["", "Low", "Medium", "High"], STATUS = { confirmed: "Confirmed", official: "Official", developing: "Developing" };
const LOC = { victim: "where it happened", org: "the organization's head office", country: "country level only", source: "where the source is, not where anything happened" };

/** Pure: a full page in the site's own shell, one folder down. */
export function shell({ path, title, desc, body, og = "map", index = true, nav = "", type = "website", published = "", modified = "", ld = null }) {
  const link = (h) => (h === "./" ? "../" : `../${h}`), x = xUrl(), handle = "@" + x.split("/").pop();
  const menu = (cls, extra = "") => `<nav class="${cls}" aria-label="Site">${NAV.map(([h, t, k]) => `<a href="${link(h)}"${k === nav ? ' aria-current="page"' : ""}>${t}</a>`).join("")}${extra}</nav>`;
  const url = `${SITE}/${path}`, img = `${SITE}/og/${og}.jpg`;
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${withAnalytics(CSP, path)}">
<meta name="referrer" content="strict-origin-when-cross-origin">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>${esc(title)}</title>
<link rel="canonical" href="${url}">${index ? "" : '\n<meta name="robots" content="noindex, follow">'}
<meta name="description" content="${esc(desc)}">
<link rel="icon" href="../favicon.ico?v=3" sizes="48x48">
<link rel="icon" href="../favicon.svg?v=3" type="image/svg+xml">
<link rel="apple-touch-icon" href="../apple-touch-icon.png?v=3">
<meta property="og:site_name" content="CyberView">
<meta property="og:type" content="${type}">
<meta property="og:title" content="${esc(title.replace(/ · CyberView$/, ""))}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:url" content="${url}">
<meta property="og:image" content="${img}">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">${published ? `\n<meta property="article:published_time" content="${esc(published)}">` : ""}${modified ? `\n<meta property="article:modified_time" content="${esc(modified)}">` : ""}
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="${handle}">
<meta name="twitter:image" content="${img}">
<link rel="stylesheet" href="../archive.css">
<link rel="stylesheet" href="../rail.css">
<link rel="stylesheet" href="../story.css">
</head>
<body${ld ? ` data-ld="${esc(JSON.stringify(ld))}"` : ""}>
<header class="rail" id="rail">
  <a class="brand" href="../" aria-label="CyberView home"><img src="../logo.svg?v=2" alt="CyberView" width="32" height="32"></a>
  ${menu("sitenav", '<button type="button" class="navbtn" id="navBtn" aria-expanded="false" aria-controls="navSheet" aria-label="Open menu">More</button>')}
  <span class="spacer"></span>
  <a class="xlink" href="${x}" target="_blank" rel="noopener noreferrer" aria-label="CyberView on X, ${handle} (opens in a new tab)" title="CyberView on X">X</a>
</header>
<div class="navsheet" id="navSheet" hidden role="dialog" aria-modal="true" aria-label="Menu"><div class="sheethead">CyberView<button type="button" class="sheetclose" id="navClose" aria-label="Close menu">&times;</button></div>${menu("sheetnav")}<a class="sheetx" href="${x}" target="_blank" rel="noopener noreferrer"><span class="xmark" aria-hidden="true">X</span>Follow ${handle}</a></div>
<main class="story">
${body}
</main>
<footer class="foot"><a href="../">CyberView</a><a href="../events/">All events</a><a href="../country/">Countries</a><a href="../about.html">About</a><a href="../privacy.html">Privacy</a><a href="../terms.html">Terms</a><a href="../about.html#corrections">Corrections</a><a href="${x}" target="_blank" rel="noopener noreferrer">X</a></footer>
<script src="../nav.js"></script>
<script src="../seo.js"></script>
<script src="../story.js"></script>
</body>
</html>
`;
}

const chip = (t, cls = "") => `<span class="chip${cls ? " " + cls : ""}">${esc(t)}</span>`;
const crumbs = (list) => `<nav class="crumbs" aria-label="Breadcrumb">${list.map(([h, t]) => (h ? `<a href="${h}">${esc(t)}</a>` : `<span aria-current="page">${esc(t)}</span>`)).join('<span aria-hidden="true">/</span>')}</nav>`;
const crumbLd = (list) => ({ "@type": "BreadcrumbList", itemListElement: list.map(([u, n], i) => ({ "@type": "ListItem", position: i + 1, name: n, item: u })) });
const srcLabel = (n, tier, state) => (n === 1 ? (tier === "primary" ? "1 primary source" : "1 source") : state === "single_source" ? `${n} links, 1 source` : `${n} sources`);
const solid = (n, tier, state) => (n > 1 && state !== "single_source") || (n === 1 && tier === "primary");
/** Pure: is this event one the site stands behind enough to give a page? */
export const hasPage = (e) => !!e && isId(e.id) && !e.duplicate_of && e.status !== "claimed" && !(e.validation && e.validation.state === "unconfirmed_claim");
/** Pure: and enough to offer to search engines? */
export const isListed = (e) => hasPage(e) && !e.routine && !(e.validation && e.validation.state === "disputed") && !(e.review && e.review.state === "flagged");

const row = (e, withCountry = true) => `<li><a class="erow c-${e.category}" href="../events/${e.id}.html"><span class="edate">${esc(day(e.date))}</span><span class="ettl">${esc(e.title)}</span><span class="emeta">${[CAT[e.category][0], withCountry && e.country, srcLabel(e.np || 1, e.source_tier, (e.validation || {}).state)].filter(Boolean).map(esc).join(" · ")}</span></a></li>`;
const rows = (list, c) => `<ul class="elist">${list.map((e) => row(e, c)).join("")}</ul>`;

function eventPage(e, related, countryPages) {
  const cat = CAT[e.category][0], holds = e.place && e.country && e.place.toLowerCase().includes(e.country.toLowerCase());
  const where = e.loc === "source" ? "" : holds ? e.place : [e.place, e.country].filter(Boolean).join(", ");
  const v = e.validation || {}, srcs = (e.sources || []).map((s) => ({ ...s, url: https(s.url) })).filter((s) => s.url), n = e.np || srcs.length || 1;
  const sure = v.state === "corroborated" ? ["Corroborated", `${n > 1 ? `${n} publishers support` : "A primary source supports"} the core facts.`]
    : v.state === "primary" ? ["Primary source", "It rests on the organization's or agency's own statement."] : v.state === "disputed" ? ["Disputed", "Sources conflict, or the organization denies it."] : n > 1 ? ["Single source", "CyberView's check counts these links as one independent source."] : e.source_tier === "primary" ? ["Primary source", "It rests on the organization's or agency's own statement."] : ["Single source", "Only one publisher has been found so far. Read it before acting on this."];
  const rv = e.review && { passed: "A second AI agent re-read the sources and found nothing wrong.", corrected: "A second AI agent re-read the sources and corrected this record.", flagged: "A second review found a problem that is being settled." }[e.review.state];
  const facts = [["Organization", e.org], ["Where", where && `${where}${LOC[e.loc] && e.loc !== "victim" ? ` (${LOC[e.loc]})` : ""}`], ["Date", day(e.date)], ["Severity", SEV[e.severity]], ["Status", STATUS[e.status]], ["Actor named", e.actor && !/^(unknown|none|n\/a|unattributed)/i.test(e.actor) ? e.actor : ""],
    ["Products", (e.products || []).slice(0, 8).join(", ")], ["People or records", typeof e.records_affected === "number" && e.records_affected > 0 ? e.records_affected.toLocaleString("en-CA") : ""]].filter((f) => f[1]);
  const cves = (e.cves || []).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c)).slice(0, 12), path = `events/${e.id}.html`, url = `${SITE}/${path}`;
  const lead = e.plain || cut(e.summary, 260), more = e.summary && e.summary !== lead ? e.summary : "", cp = e.country && countryPages.has(e.country) ? `../country/${slug(e.country)}.html` : "";
  const trail = [["../", "Map"], ["../events/", "Events"], [`../events/${e.date.slice(0, 7)}.html`, monthName(e.date.slice(0, 7))]];
  const body = `${crumbs(trail)}
<article>
  <header class="shead">
    <p class="chips">${chip(cat, "c-" + e.category)}${e.hp ? chip("High priority", "hot") : ""}${chip(srcLabel(n, e.source_tier, v.state), solid(n, e.source_tier, v.state) ? "ok" : "one")}${e.status === "developing" ? chip("Developing") : ""}</p>
    <h1>${esc(e.title)}</h1>
    <p class="when"><time datetime="${esc(e.date)}">${esc(day(e.date))}</time>${where ? ` · ${cp ? `<a href="${cp}">${esc(where)}</a>` : esc(where)}` : ""}${e.updated_at && String(e.updated_at).slice(0, 10) > e.date ? ` · updated ${esc(day(e.updated_at))}` : ""}</p>
    <p class="lead">${esc(lead)}</p>
  </header>${e.action && !/^no action needed; for awareness\.?$/i.test(e.action.trim()) ? `
  <section class="card act"><h2>What to do</h2><p>${esc(e.action)}</p></section>` : ""}${e.hp ? `
  <section class="card"><h2>Why it is high priority</h2><ul>${e.hp.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></section>` : ""}${more ? `
  <section class="card"><h2>What happened</h2><p>${esc(more)}</p>${e.impact ? `<p><strong>Impact:</strong> ${esc(e.impact)}</p>` : ""}</section>` : ""}
  <section class="card" id="sources"><h2>${srcs.length === 1 ? "The source" : "The sources"}</h2>
    <ol class="srcs">${srcs.map((s) => `<li><a href="${esc(s.url)}" rel="noopener" target="_blank">${esc(s.name || new URL(s.url).hostname)}</a><span>${[esc(new URL(s.url).hostname.replace(/^www\./, "")), day(s.published) && `published ${esc(day(s.published))}`].filter(Boolean).join(" · ")}</span></li>`).join("")}</ol>
    <p class="sure"><strong>${esc(sure[0])}.</strong> ${esc(sure[1])}${rv ? " " + esc(rv) : ""}</p>
  </section>
  <section class="card"><h2>At a glance</h2><dl class="facts">${facts.map(([k, x]) => `<div><dt>${esc(k)}</dt><dd>${esc(x)}</dd></div>`).join("")}</dl>${cves.length ? `<p class="cves">${cves.map((c) => `<a class="chip" href="../vulnerabilities.html#${c}">${c}</a>`).join("")}</p>` : ""}</section>
  <p class="acts"><a class="btn" data-live="${esc(e.date)}" href="../#e=${e.id}">See it on the globe</a><a class="btn" href="https://x.com/intent/post?text=${encodeURIComponent(cut(e.title, 200))}&amp;url=${encodeURIComponent(url)}" target="_blank" rel="noopener noreferrer">Share on X</a><button type="button" class="btn" data-copy="${url}">Copy link</button></p>
  <p class="by">Researched and written by ${BY} from the sources listed. Found a mistake? <a href="../about.html#corrections">How corrections work</a>.</p>
</article>${related.length ? `
<section class="rel"><h2>Related</h2>${rows(related)}</section>` : ""}`;
  const desc = cut(e.plain || e.summary || e.title, 155);
  return shell({ path, title: `${cut(e.title, 88)} · CyberView`, desc, body, og: e.category, index: isListed(e), type: "article", published: e.date, modified: e.updated_at || e.date,
    ld: { "@context": "https://schema.org", "@graph": [{ "@type": "Article", headline: cut(e.title, 108), description: desc, datePublished: e.first_seen || e.date, dateModified: e.updated_at || e.first_seen || e.date, mainEntityOfPage: url, image: `${SITE}/og/${e.category}.jpg`,
      author: { "@type": "Organization", name: BY, url: `${SITE}/about.html` }, publisher: { "@id": `${SITE}/#org` }, citation: srcs.slice(0, 8).map((s) => s.url) }, crumbLd([[`${SITE}/`, "CyberView"], [`${SITE}/events/`, "Events"], [url, cut(e.title, 80)]])] } });
}

/** Pure: up to six events worth reading next: the same flaw, organization or actor first, then the same country. */
export function relatedTo(e, ix) {
  const score = new Map(), add = (list, w) => { for (const o of list || []) if (o.id !== e.id) score.set(o, (score.get(o) || 0) + w); };
  for (const c of e.cves || []) add(ix.cve.get(c), 5);
  add(ix.org.get(slug(e.org)), 5); add(ix.actor.get(slug(String(e.actor || "").split(/[;(]/)[0])), 4);
  if (e.country) add((ix.country.get(e.country) || []).filter((o) => o.category === e.category && Math.abs(Date.parse(o.date) - Date.parse(e.date)) < 14 * 864e5).slice(0, 12), 1);
  return [...score].sort((a, b) => b[1] - a[1] || (a[0].date < b[0].date ? 1 : -1)).slice(0, 6).map((x) => x[0]);
}

const SECHEAD = { who: "Who they are", targets: "Who they go after", methods: "How they work", operations: "Notable operations", takeaway: "What defenders should take from it" };
const countBy = (list, f) => [...list.reduce((m, e) => { for (const k of [].concat(f(e) || [])) if (k) m.set(k, (m.get(k) || 0) + 1); return m; }, new Map())].sort((a, b) => b[1] - a[1]);

/** Write every page. events: the live events after scripts/lib/place.mjs and priority.mjs. Returns counts. */
export function buildEventPages({ events, actors, stories, builtAt, outDir = join(ROOT, "site") }) {
  const today = String(builtAt || new Date().toISOString()).slice(0, 10), put = (p, h) => writeFileSync(join(outDir, p), h);
  for (const d of ["events", "country", "actor", "story"]) { const p = join(outDir, d); if (existsSync(p)) rmSync(p, { recursive: true }); mkdirSync(p, { recursive: true }); }
  const all = events.filter(hasPage).sort((a, b) => (a.date < b.date ? 1 : a.date > b.date ? -1 : a.id < b.id ? -1 : 1)), listed = all.filter(isListed), byId = new Map(all.map((e) => [e.id, e]));
  const ix = { cve: new Map(), org: new Map(), actor: new Map(), country: new Map() }, idx = (m, k, e) => { if (k) m.has(k) ? m.get(k).push(e) : m.set(k, [e]); };
  for (const e of listed) { for (const c of e.cves || []) idx(ix.cve, c, e); idx(ix.org, slug(e.org), e); const a = slug(String(e.actor || "").split(/[;(]/)[0]); if (!/^(unknown|none|unattributed|n-a)/.test(a)) idx(ix.actor, a, e); idx(ix.country, e.country, e); }
  const countries = [...ix.country].filter(([, l]) => l.length >= 3).sort((a, b) => b[1].length - a[1].length), countryPages = new Set(countries.map((c) => c[0]));

  // events, months
  for (const e of all) put(`events/${e.id}.html`, eventPage(e, relatedTo(e, ix), countryPages));
  const months = new Map(); for (const e of listed) idx(months, e.date.slice(0, 7), e);
  for (const [m, list] of months) {
    const cats = countBy(list, (e) => CAT[e.category][1]).map(([k, n]) => chip(`${k} ${n}`)).join(""), name = monthName(m);
    put(`events/${m}.html`, shell({ path: `events/${m}.html`, title: `Cyber attacks and incidents in ${name} · CyberView`, desc: `${plural(list.length, "checked cyber event")} from ${name}, each with its sources: incidents, exploited flaws, threat reports, enforcement and policy worldwide.`, nav: "library",
      body: `${crumbs([["../", "Map"], ["../events/", "Events"], ["", name]])}<header class="shead"><h1>Cyber events in ${esc(name)}</h1><p class="lead">${plural(list.length, "event")}, each checked against the sources it lists.</p><p class="chips">${cats}</p></header>${rows(list)}` }));
  }
  put("events/index.html", shell({ path: "events/", title: "Every checked cyber event, by month · CyberView", desc: `${plural(listed.length, "cyber event")} on file, each with its sources. Browse by month or by country.`, nav: "library",
    body: `<header class="shead"><h1>Every checked cyber event</h1><p class="lead">${plural(listed.length, "event")} on file. Browse by month, <a href="../country/">by country</a>, or <a href="../archive.html">search the archive</a>.</p></header><section><h2>By month</h2><ul class="tiles">${[...months].map(([m, l]) => `<li><a href="${m}.html"><b>${esc(monthName(m))}</b><span>${plural(l.length, "event")}</span></a></li>`).join("")}</ul></section><section class="rel"><h2>Latest</h2>${rows(listed.slice(0, 40))}</section>` }));

  // countries
  const since = new Date(Date.parse(today) - 29 * 864e5).toISOString().slice(0, 10);
  for (const [c, list] of countries) {
    const recent = list.filter((e) => e.date >= since), inc = recent.filter((e) => e.category === "incident").length, big = list.filter((e) => e.hp || e.severity === 3).slice(0, 5);
    const the = /^(United|Netherlands|Philippines|Bahamas|Maldives|Dominican|Czech Rep|DR |Republic|Central African)/.test(c) ? `the ${c}` : c, path = `country/${slug(c)}.html`;
    put(path, shell({ path, title: `Cyber attacks in ${the}: latest incidents · CyberView`, desc: cut(`${recent.length ? `${plural(recent.length, "checked cyber event")} in ${the} in the last 30 days${inc ? `, ${plural(inc, "incident")} among them` : ""}. ` : ""}Breaches, exploited flaws, enforcement and policy, each with its sources.`, 155), og: "country", nav: "library",
      body: `${crumbs([["../", "Map"], ["../country/", "Countries"], ["", c]])}<header class="shead"><h1>Cyber attacks and incidents in ${esc(the)}</h1><p class="lead">${plural(list.length, "checked event")} on file, ${recent.length.toLocaleString("en-CA")} in the last 30 days. Counts show what was reported and checked, not everything that happened.</p><p class="chips">${countBy(recent.length ? recent : list, (e) => CAT[e.category][1]).map(([k, n]) => chip(`${k} ${n}`)).join("")}</p></header>${big.length ? `<section class="rel"><h2>Most serious</h2>${rows(big, false)}</section>` : ""}<section class="rel"><h2>Latest</h2>${rows(list.slice(0, 80), false)}</section>` }));
  }
  put("country/index.html", shell({ path: "country/", title: "Cyber attacks by country · CyberView", desc: `Checked cyber events in ${countries.length} countries, each with its sources.`, og: "country", nav: "library",
    body: `${crumbs([["../", "Map"], ["", "Countries"]])}<header class="shead"><h1>Cyber events by country</h1><p class="lead">${countries.length} countries with three or more checked events. A high count can mean better reporting, not more attacks.</p></header><ul class="tiles">${countries.slice().sort((a, b) => a[0].localeCompare(b[0], "en")).map(([c, l]) => `<li><a href="${slug(c)}.html"><b>${esc(c)}</b><span>${plural(l.length, "event")}</span></a></li>`).join("")}</ul>` }));

  // actors named or attributed in checked events
  const acts = [];
  for (const p of (actors && actors.profiles) || []) {
    const evs = [...(p.attributed || []), ...(p.named || [])].map((x) => byId.get(x.event_id)).filter(Boolean).filter(isListed); if (!isId(p.id) || !evs.length) continue;
    const att = (p.attributed || []).filter((x) => byId.has(x.event_id)), al = (p.aliases || []).map((a) => (typeof a === "string" ? a : a && a.name)).filter(Boolean).slice(0, 12), path = `actor/${p.id}.html`;
    acts.push([path, evs]);
    put(path, shell({ path, title: `${p.name}: threat actor profile and activity · CyberView`, desc: cut(`${p.name} is named in ${plural(evs.length, "checked cyber event")} on CyberView${att.length ? `, ${att.length} with an attribution by a government or investigator` : ""}. Each event lists its sources.`, 155), og: "actor", nav: "library",
      body: `${crumbs([["../", "Map"], ["../actors.html", "Threat actors"], ["", p.name]])}<header class="shead"><p class="chips">${chip("Threat actor")}${att.length ? chip("Attributed", "ok") : chip("Named in reports")}</p><h1>${esc(p.name)}</h1><p class="lead">Named in ${plural(evs.length, "checked event")}. ${att.length ? "A government or the investigating firm made the attribution where shown." : "Being named in a report is not an attribution: no government or investigator has attributed these events to the group in the sources read."}</p>${al.length ? `<p class="also"><strong>Also called:</strong> ${al.map(esc).join(", ")}</p>` : ""}</header>${att.length ? `<section class="card"><h2>Who says so</h2><ul>${att.slice(0, 12).map((x) => `<li>${https(x.url) ? `<a href="${esc(https(x.url))}" target="_blank" rel="noopener">${esc(x.by)}</a>` : esc(x.by)}: <a href="../events/${x.event_id}.html">${esc(byId.get(x.event_id).title)}</a></li>`).join("")}</ul></section>` : ""}<section class="rel"><h2>Events</h2>${rows([...new Set(evs)].slice(0, 80))}</section>` }));
  }

  // Library stories that rest on at least one report (a story that only repeats the catalogue has nothing to add to a search)
  const told = [], used = new Set();
  for (const s of stories || []) {
    if (!s || !(s.n > 0) || !s.reviewed_at || !Array.isArray(s.sections)) continue;
    let k = slug(s.name); if (!k) continue; while (used.has(k)) k += "-2"; used.add(k);
    const path = `story/${k}.html`, num = new Map(), src = (s.src || []).map((x, i) => { num.set(x.sha1, i + 1); return `<li id="s${i + 1}">${/^[0-9a-f]{40}$/.test(x.sha1 || "") ? `<a href="https://archive.orkl.eu/${x.sha1}.pdf" target="_blank" rel="noopener">${esc(x.title)}</a>` : esc(x.title)}<span>${esc([(x.authors || []).join(", "), x.year].filter(Boolean).join(" · "))}</span></li>`; });
    told.push([path, s]);
    put(path, shell({ path, title: `${cut(s.headline, 88)} · CyberView`, desc: cut(s.in_short, 155), og: "actor", nav: "library", type: "article", published: s.reviewed_at, modified: s.reviewed_at,
      ld: { "@context": "https://schema.org", "@type": "Article", headline: cut(s.headline, 108), description: cut(s.in_short, 155), datePublished: s.reviewed_at, dateModified: s.reviewed_at, mainEntityOfPage: `${SITE}/${path}`, author: { "@type": "Organization", name: BY, url: `${SITE}/about.html` }, publisher: { "@id": `${SITE}/#org` } },
      body: `${crumbs([["../", "Map"], ["../library.html", "Library"], ["", s.name]])}<article><header class="shead"><p class="chips">${chip("Library story")}${chip(srcLabel(s.n), s.n > 1 ? "ok" : "one")}</p><h1>${esc(s.headline)}</h1><p class="lead">${esc(s.in_short)}</p></header>${s.sections.filter((x) => SECHEAD[x.h]).map((x) => `<section class="card"><h2>${SECHEAD[x.h]}</h2><p>${(x.sentences || []).map((q) => esc(q.t) + (q.cites || []).filter((c) => num.has(c)).map((c) => `<sup><a href="#s${num.get(c)}">${num.get(c)}</a></sup>`).join("")).join(" ")}</p></section>`).join("")}<section class="card"><h2>Reports read</h2><ol class="srcs">${src.join("")}</ol></section><p class="acts"><button type="button" class="btn" data-copy="${SITE}/${path}">Copy link</button></p><p class="by">Written by ${esc(s.by || BY)} from the reports listed, and reviewed ${esc(day(s.reviewed_at))}.</p></article>` }));
  }

  // sitemaps: the newest change of what a page lists is its lastmod
  const u = (p, d) => `  <url><loc>${SITE}/${p}</loc><lastmod>${String(d || today).slice(0, 10)}</lastmod></url>`, last = (l) => l.reduce((m, e) => (String(e.updated_at || e.date) > m ? String(e.updated_at || e.date) : m), "");
  const map = (l) => `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${l.join("\n")}\n</urlset>\n`;
  const ev = listed.slice(0, 45000).map((e) => u(`events/${e.id}.html`, e.updated_at || e.date));
  const more = [u("events/", today), u("country/", today), ...[...months].map(([m, l]) => u(`events/${m}.html`, last(l))), ...countries.map(([c, l]) => u(`country/${slug(c)}.html`, last(l))), ...acts.map(([p, l]) => u(p, last(l))), ...told.map(([p, s]) => u(p, s.reviewed_at))];
  put("sitemap-events.xml", map(ev)); put("sitemap-more.xml", map(more));
  put("sitemap.xml", sitemapIndex(today, ["sitemap-pages.xml", "sitemap-events.xml", "sitemap-more.xml"]));
  return { events: all.length, months: months.size, countries: countries.length, actors: acts.length, stories: told.length, listed: ev.length + more.length };
}
