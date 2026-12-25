// Writes the current picture into the home page's HTML: the counts, "What matters now", the newest checked events and links
// to the main sections, so search engines, link previews and visitors without scripts see it. No AI model, no network.
//   node scripts/home-page.mjs               after a build: fill site/index.html in place (pages.yml, on the runner's copy)
//   node scripts/home-page.mjs --out <file>  write the filled page elsewhere, leaving the tracked file alone (previews)
// The selection is site/home-lib.js, the same code the live page ranks with; app.js replaces the block when the data arrives.
// It can never stop a deploy: on any fault the page stays the plain shell, a warning is printed and the exit status is 0.
import { readFileSync, writeFileSync, existsSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT } from "./lib/store.mjs";
import { cut } from "./event-pages.mjs";
import "../site/home-lib.js";

const Home = globalThis.CVHome;
const BY = "CyberView Tools AI";
// titles and summaries are untrusted text; control and direction-override characters go too
export const esc = (s) => String(s ?? "").replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]+/g, " ")
  .replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const utc = (iso) => new Date(iso).toISOString().slice(0, 16).replace("T", " ") + " UTC";
const dayText = (d) => new Date(d + "T12:00:00Z").toLocaleDateString("en-CA", { month: "short", day: "numeric", timeZone: "UTC" });
/** Pure: one plain sentence about an event: its plain wording, else the first sentence of its summary. */
export function sentence(e) {
  const text = String(e.plain || e.summary || "").replace(/\s+/g, " ").trim();
  // a sentence ends at . ! or ? before a space and a capital, so version numbers and "e.g. this" do not end one
  return cut(text.split(/(?<=[a-z0-9)"'\u201d]{2}[.!?])\s+(?=[A-Z\u201c"])/)[0], 220);
}
const SECTIONS = [["events/", "All events"], ["country/", "Countries"], ["vulnerabilities.html", "Vulnerabilities"], ["tools.html", "Tools"], ["library.html", "Library"],
  ["trends.html", "Trends"], ["actors.html", "Threat actors"], ["archive.html", "Archive"], ["tabletop.html", "Exercise"], ["about.html", "About"], ["about.html#meet-hoot", "Hoot, the CyberView owl"]];
const count = (n, one) => `<b>${n}</b> ${one}${n === 1 ? "" : "s"}`;

const item = (e) => {
  const s = sentence(e);
  return `<li><a href="events/${e.id}.html">${esc(e.title)}</a>${s ? `<p>${esc(s)}</p>` : ""}<span class="pre-meta"><time datetime="${esc(e.date)}">${esc(dayText(e.date))}</time> · ${esc(Home.sourceLabel(e))}</span></li>`;
};
const part = (h, list) => (list.length ? `\n<h2>${h}</h2>\n<ol>\n${list.map(item).join("\n")}\n</ol>` : "");

/** Pure: the two pieces of HTML for a selection (Home.select) of the bundle built at builtAt. */
export function render(sel, builtAt) {
  const counts = `${count(sel.total, "event")} · <b>${sel.high}</b> high priority · as of <time datetime="${esc(builtAt)}">${utc(builtAt)}</time>`;
  return {
    stats: `<span class="pre">${counts}</span>`,
    feed: `<li class="pre">
<p class="pre-count">Last ${Home.WINDOW} days: ${counts}</p>${part("What matters now", sel.top)}${part("Newest checked events", sel.newest)}
<p class="pre-by">Event write-ups by ${BY} from the sources on each event's page.</p>
<nav aria-label="CyberView sections">${SECTIONS.map(([h, t]) => `<a href="${h}">${t}</a>`).join("")}</nav>
</li>`,
  };
}

/** Pure: the page with each piece between its <!--home:name--> marks. Throws if a mark is missing, so nothing is half written. */
export function fill(html, parts) {
  let out = html;
  for (const [name, inner] of Object.entries(parts)) {
    const re = new RegExp(`(<!--home:${name}-->)[\\s\\S]*?(<!--/home:${name}-->)`);
    if (!re.test(out)) throw new Error(`site/index.html has no home:${name} marks`);
    out = out.replace(re, (m, a, b) => a + inner + b);   // a function, so "$" in a title is only a "$"
  }
  return out;
}

/** Read the build in `site` and return the filled page. An event is listed only if its own page was written. */
export function homePage(site, now) {
  const read = (p) => JSON.parse(readFileSync(join(site, p), "utf8"));
  const bundle = read("data/bundle.json");
  const hasPage = (e) => !!e && existsSync(join(site, "events", `${e.id}.html`));
  const sel = Home.select(bundle.events, now ?? Date.parse(bundle.built_at));
  sel.top = sel.top.filter(hasPage); sel.newest = sel.newest.filter(hasPage);
  if (!sel.top.length && !sel.newest.length) throw new Error("no events with a page to list");
  // the plain wording is in each day's detail file; without it the summary's first sentence is used
  const days = new Map();
  for (const e of [...sel.top, ...sel.newest]) {
    if (!days.has(e.date)) { try { days.set(e.date, read(`data/detail/${e.date}.json`).events || {}); } catch { days.set(e.date, {}); } }
    const d = days.get(e.date);
    if (Object.hasOwn(d, e.id) && typeof d[e.id].plain === "string") e.plain = d[e.id].plain.slice(0, 260);
  }
  return fill(readFileSync(join(site, "index.html"), "utf8"), render(sel, bundle.built_at));
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const site = join(ROOT, "site"), at = process.argv.indexOf("--out");
    const out = at > 0 ? process.argv[at + 1] : join(site, "index.html");
    const html = homePage(site);
    writeFileSync(out, html);
    console.log(`Home page: ${(html.match(/href="events\/[a-z0-9-]+\.html"/g) || []).length} events written into ${out}`);
  } catch (e) {
    console.warn(`::warning::home page left as the plain shell: ${String((e && e.message) || e).slice(0, 200)}`);
  }
}
