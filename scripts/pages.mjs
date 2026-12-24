// Builds the static pages that share one template: legal/*.html -> site/<name>.html, and site/.well-known/security.txt.
// Placeholders {{key}} come from config/site.json; text is HTML-escaped. Elements marked data-contact are dropped
// when no contact email is configured, so a page never shows an empty address.
// Called by scripts/build.mjs; run alone with: node scripts/pages.mjs
import { readFileSync, writeFileSync, readdirSync, mkdirSync, existsSync } from "node:fs";
import { join, basename } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT } from "./lib/store.mjs";
import { SITE_URL } from "./lib/site-url.mjs";
import { withAnalytics } from "./lib/analytics.mjs";

const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
/** A page that runs WebAssembly (only the Post-quantum check, whose rules are Rust: crates/pq-web, owner 2026-12-10) may
 *  compile it: 'wasm-unsafe-eval' allows WebAssembly and nothing else (not eval). scripts/security-check.mjs WASM_PAGES. */
export function wasmCsp(csp, wasm) { return wasm ? csp.replace("script-src 'self'", "script-src 'self' 'wasm-unsafe-eval'") : csp; }
export const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; form-action 'self'; base-uri 'none'; object-src 'none'";
export const LEGAL_PAGES = ["about", "privacy", "terms"];
// search engines: the pages listed in site/sitemap.xml (written by buildPages), most important first, and the pages
// kept out of search results (personal account pages; the two "this page moved" stubs carry their own noindex)
export const SITEMAP = ["", "vulnerabilities.html", "tools.html", "tool-pq.html", "tool-verify.html", "library.html", "trends.html", "tabletop.html", "actors.html", "archive.html", "about.html", "access.html", "privacy.html", "terms.html"];
export const NOINDEX = ["account", "unsubscribe"];
/** The Tools launcher and its app pages: no doc layout, the app styles, their own scripts; a tool page keeps Tools marked in the rail. */
export const APPS = {
  tools: { app: true, styles: ["apps.css"], scripts: ["tools-hub.js"] },
  "tool-pq": { app: true, nav: "tools", styles: ["apps.css"], scripts: ["pq/pq_web.js", "pq-lib.js", "tool-pq.js"], wasm: true },
  "tool-verify": { app: true, nav: "tools", styles: ["apps.css"], scripts: ["tool-verify.js"] },
};
/** Pure: the list of sitemaps, sitemap.xml itself. */
export const sitemapIndex = (day, names) => `<?xml version="1.0" encoding="UTF-8"?>\n<sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${names.map((n) => `  <sitemap><loc>https://cyberview.tools/${n}</loc><lastmod>${day}</lastmod></sitemap>`).join("\n")}\n</sitemapindex>\n`;
/** Pages whose records are rebuilt with every data push, so the build day is their real change date. */
const LIVE = ["", "vulnerabilities.html", "library.html", "trends.html", "actors.html", "archive.html"];
/** Pure: the sitemap. A page carries a change date only when it is known to be true: the build day for the live pages, the
 *  legal text's own date for privacy and terms, and none for the rest (search engines stop trusting dates that are always today). */
export const sitemapXml = (day, legal) => {
  const mod = (p) => (LIVE.includes(p) ? day : p === "privacy.html" || p === "terms.html" ? legal : "");
  return `<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n${SITEMAP.map((p) => `  <url><loc>https://cyberview.tools/${p}</loc>${mod(p) ? `<lastmod>${mod(p)}</lastmod>` : ""}</url>`).join("\n")}\n</urlset>\n`;
};
// document pages: a search header, a contents rail and the sections as a full-width grid of glass panels (site/doc.js)
export const DOC_PAGES = { about: "Search this page", privacy: "Search the privacy policy", terms: "Search the terms" };
const SEARCH_SVG = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/></svg>';
const slug = (h) => h.replace(/<[^>]+>/g, "").replace(/&[a-z#0-9]+;/gi, "").toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").slice(0, 40);
const plainText = (h) => h.replace(/<[^>]+>/g, " ").replace(/\s+/g, " ").trim();

/** Lay out a document page: intro -> page head with its own search; any block before the first panel stays as the
 *  facts band; every panel gets an id (existing ids are kept, so old links still work) and a line in the contents rail.
 *  Long panels and panels with tables span the grid and set their text in columns. Input is the page's own template. */
export function docLayout(html, label) {
  const m = html.match(/<section class="intro">([\s\S]*?)<\/section>\s*/);
  if (!m) return html;
  const h1 = (m[1].match(/<h1>[\s\S]*?<\/h1>/) || [""])[0];
  const sub = m[1].replace(h1, "").trim().replace(/<p>/g, '<p class="sub">');
  const rest = html.slice(m.index + m[0].length), first = rest.search(/<section class="panel legal[ "]/);
  const band = first > 0 ? rest.slice(0, first).trim() : "";
  const used = new Set(), toc = [];
  const body = (first >= 0 ? rest.slice(first) : rest).replace(/<section class="panel legal( wide)?"(?: id="([\w-]+)")?>\s*<h2>([\s\S]*?)<\/h2>([\s\S]*?)<\/section>/g, (all, w, id, h, inner) => {
    let s = id || slug(h) || "part";
    while (used.has(s)) s += "-2";
    used.add(s);
    toc.push([s, plainText(h)]);
    const wide = !!w || s === "what" || /<table/.test(inner) || plainText(inner).length > 1300;
    return `<section class="panel legal${wide ? " wide" : ""}" id="${s}" aria-labelledby="${s}-h">\n  <h2 id="${s}-h">${h}</h2>${inner}</section>`;
  });
  return `<section class="intro phead">
  <div>
    ${h1}
    ${sub}
  </div>
  <span class="hl"></span>
  <form class="psearch" id="qform" role="search"><label><span class="sr-only">${label}</span>${SEARCH_SVG}<input id="q" type="search" placeholder="${label}" autocomplete="off" spellcheck="false" maxlength="80"><kbd>/</kbd></label></form>
</section>
${band}
<p class="qcount" id="qcount" aria-live="polite" hidden></p>
<div class="docgrid">
  <aside class="docrail"><nav class="doctoc" aria-label="On this page"><p class="tochead">On this page</p><ol>${toc.map(([s, t]) => `<li><a href="#${s}">${t}</a></li>`).join("")}</ol></nav></aside>
  <div class="docbody">
${body.trim()}
  </div>
</div>`;
}

export function siteConfig() {
  const c = JSON.parse(readFileSync(join(ROOT, "config", "site.json"), "utf8"));
  const email = String(c.contact_email || "").trim();
  if (email && !/^[^\s@<>"]+@[^\s@<>"]+\.[a-z]{2,}$/i.test(email)) throw new Error("config/site.json: contact_email is not a valid address");
  return { ...c, contact_email: email };
}

// the site's top bar (owner, 2026-11-25): Actors and the event Archive live under Library (its section links), not in the bar
export const NAV = [["./", "Map", "index"], ["vulnerabilities.html", "Vulnerabilities", "vulnerabilities"], ["tools.html", "Tools", "tools"], ["library.html", "Library", "library"], ["trends.html", "Trends", "trends"], ["tabletop.html", "Exercise", "tabletop"], ["about.html", "About", "about"]];
// Community is out of the menu, the sitemap and search results for now (owner, 2026-12-22): it had no posts. The page, its rules
// and its reviewer stay, reachable by address, so putting it back is one entry here and one in SITEMAP.
export const OFFMENU = ["community"];
// the page kinds scripts/event-pages.mjs writes, one folder each
export const PAGE_KINDS = ["events", "country", "actor", "story"];
// pages reached from the Library section strip (site/library.html, actors.html, archive.html), no longer in the top bar
export const LIBNAV = [["actors.html", "Actors in events", "actors"], ["archive.html", "Event archive", "archive"]];
export const navMarkup = (cur, cls) => `<nav class="${cls}" aria-label="Site">` + NAV.map(([h, t, k]) => `<a href="${h}"${k === cur ? ' aria-current="page"' : ""}>${t}</a>`).join("") + "</nav>";
// the app navigation (site/rail.css): a rail on the left on wide screens, a dock at the bottom on phones, where this
// button (the dock's fifth item) opens the sheet with every section
const MORE = '<button type="button" class="navbtn" id="navBtn" aria-expanded="false" aria-controls="navSheet" aria-label="Open menu">More</button>';

// CyberView on X (owner, 2026-11-29). The address is config/site.json `x_url`; the static pages under site/ and site/seo.js
// carry the same address, and tests/unit/about.test.mjs fails when one of them differs.
export const xUrl = () => { const u = String(JSON.parse(readFileSync(join(ROOT, "config", "site.json"), "utf8")).x_url || ""); if (!/^https:\/\/x\.com\/[A-Za-z0-9_]{1,15}$/.test(u)) throw new Error("config/site.json: x_url must be https://x.com/<handle>"); return u; };
const xHandle = () => "@" + xUrl().split("/").pop();
export const xLink = () => `<a class="xlink" href="${xUrl()}" target="_blank" rel="noopener noreferrer" aria-label="CyberView on X, ${xHandle()} (opens in a new tab)" title="CyberView on X">X</a>`;
const xSheet = () => `<a class="sheetx" href="${xUrl()}" target="_blank" rel="noopener noreferrer"><span class="xmark" aria-hidden="true">X</span>Follow ${xHandle()}</a>`;

export function footer() {
  return `<footer class="foot"><a href="./">CyberView</a><a href="about.html">About</a><a href="privacy.html">Privacy</a><a href="terms.html">Terms</a><a href="about.html#corrections">Corrections</a><a href="about.html#security">Report a security issue</a><a href="account.html">Account</a><a href="${xUrl()}" target="_blank" rel="noopener noreferrer">X</a></footer>`;
}

export function accountsConfig() {
  let a = {};
  try { a = JSON.parse(readFileSync(join(ROOT, "config", "accounts.json"), "utf8")); } catch { a = {}; }
  const url = String(a.supabase_url || "").trim(), key = String(a.supabase_anon_key || "").trim();
  if (url && !/^https:\/\/[a-z0-9]{20}\.supabase\.co$/.test(url)) throw new Error("config/accounts.json: supabase_url must be https://<20-character ref>.supabase.co");
  if (url && !/^(eyJ[\w-]+\.[\w-]+\.[\w-]+|sb_publishable_[\w-]{20,})$/.test(key)) throw new Error("config/accounts.json: supabase_anon_key must be the public anon (or publishable) key");
  // refuse a secret key outright: it would bypass row-level security for everyone
  if (/^sb_secret_/.test(key) || (key.startsWith("eyJ") && /"role"\s*:\s*"service_role"/.test(Buffer.from(key.split(".")[1] || "", "base64url").toString()))) throw new Error("config/accounts.json: that is a SECRET service key; use the public anon key");
  return { on: !!(url && key), url, key, region: String(a.region || "").slice(0, 40), github: a.github_login === true };
}

/** Pure: a page title with the site's name after it, unless the title already says CyberView. */
export const fullTitle = (t) => (/\bCyberView\b/.test(t) ? t : `${t} · CyberView`);

export function render(name, body, cfg, page = {}) {
  const title = (body.match(/<!--\s*title:\s*(.+?)\s*-->/) || [])[1] || name;
  const desc = (body.match(/<!--\s*description:\s*(.+?)\s*-->/) || [])[1] || "";
  let html = body.replace(/<!--[\s\S]*?-->\n?/g, "").replace(/\{\{(\w+)\}\}/g, (m, k) => (k in cfg ? esc(cfg[k]) : m));
  if (page.doc) html = docLayout(html, page.doc);
  if (/\{\{\w+\}\}/.test(html)) throw new Error(`legal/${name}.html: unknown placeholder ${html.match(/\{\{\w+\}\}/)[0]}`);
  html = cfg.contact_email
    ? html.replace(/<a data-contact-link href="mailto:">/g, `<a href="mailto:${esc(cfg.contact_email)}">`).replace(/ data-contact>/g, ">")
    : html.replace(/<p data-contact>[\s\S]*?<\/p>\n?/g, "");
  return `<!doctype html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="${wasmCsp(withAnalytics(page.connect ? CSP.replace("connect-src 'self'", `connect-src 'self' ${page.connect}`) : CSP, name + ".html"), page.wasm)}">${(page.meta || []).map(([n, v]) => `\n<meta name="${n}" content="${esc(v)}">`).join("")}
<meta name="referrer" content="strict-origin-when-cross-origin">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>${esc(fullTitle(title))}</title>
<link rel="canonical" href="https://cyberview.tools/${name}.html">${NOINDEX.includes(name) ? '\n<meta name="robots" content="noindex, follow">' : ""}
<meta name="description" content="${esc(desc)}">
<link rel="icon" href="favicon.ico?v=3" sizes="48x48">
<link rel="icon" href="favicon.svg?v=3" type="image/svg+xml">
<link rel="icon" href="icon-48.png?v=3" sizes="48x48" type="image/png">
<link rel="icon" href="icon-192.png?v=3" sizes="192x192" type="image/png">
<link rel="apple-touch-icon" href="apple-touch-icon.png?v=3">
<link rel="manifest" href="site.webmanifest">
<meta property="og:site_name" content="CyberView">
<meta property="og:type" content="website">
<meta property="og:title" content="${esc(fullTitle(title))}">
<meta property="og:description" content="${esc(desc)}">
<meta property="og:url" content="https://cyberview.tools/${name}.html">
<meta property="og:image" content="https://cyberview.tools/og-image.png?v=2">
<meta property="og:image:width" content="1200">
<meta property="og:image:height" content="630">
<meta property="og:image:alt" content="CyberView: Hoot the owl beside the live cyber threat map, with tools for defenders and everyday users">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:site" content="${xHandle()}">
<meta name="twitter:image" content="https://cyberview.tools/og-image.png?v=2">
<meta name="twitter:image:alt" content="CyberView: Hoot the owl beside the live cyber threat map, with tools for defenders and everyday users">
<meta name="twitter:creator" content="${xHandle()}">
<link rel="stylesheet" href="archive.css">
<link rel="stylesheet" href="rail.css">${(page.styles || []).map((h) => `\n<link rel="stylesheet" href="${h}">`).join("")}
</head>
<body>
<header class="rail" id="rail">
  <a class="brand" href="./" aria-label="CyberView home"><img src="logo.svg?v=2" alt="CyberView" width="32" height="32"></a>
  ${navMarkup(page.nav || name, "sitenav").replace("</nav>", MORE + "</nav>")}
  <span class="spacer"></span>
  ${xLink()}
</header>
<div class="navsheet" id="navSheet" hidden role="dialog" aria-modal="true" aria-label="Menu"><div class="sheethead">CyberView<button type="button" class="sheetclose" id="navClose" aria-label="Close menu">&times;</button></div>${navMarkup(page.nav || name, "sheetnav")}${xSheet()}</div>
<main${page.doc ? ' class="doc"' : page.app ? ' class="app"' : ""}>
${html.trim()}
</main>
${footer()}${["nav.js", "hoot.js", "seo.js", ...(page.scripts || []), ...(page.doc ? ["doc.js"] : [])].map((s) => `\n<script src="${s}"></script>`).join("")}
</body>
</html>
`;
}

export async function buildPages() {
  const cfg = siteConfig(), out = [];
  for (const f of readdirSync(join(ROOT, "legal")).filter((f) => f.endsWith(".html"))) {
    const name = basename(f, ".html");
    let body = readFileSync(join(ROOT, "legal", f), "utf8");
    // the About page's description is generated from config/about.json with live numbers (scripts/about.mjs)
    if (name === "about") {
      const { about, numbers, aboutSection, overviewSection, fill } = await import("./about.mjs");
      const a = about(), n = await numbers();
      body = body.replace("<p data-about-tagline></p>", `<p>${esc(fill(a.tagline, n))}</p>`).replace("<section data-about-generated></section>", aboutSection(a, n));
      // the data overview (how the data flows, where it comes from), from the efficiency report the build has just written
      let eff = null;
      try { eff = JSON.parse(readFileSync(join(ROOT, "site", "data", "efficiency.json"), "utf8")); } catch { eff = null; }
      body = body.replace("<section data-about-overview></section>\n\n", (() => { const o = overviewSection(eff); return o ? o + "\n\n" : ""; })());
      // power grid data: each source's required credit, from scripts/grid.mjs (the same text the map shows next to the data)
      let credits = "";
      try {
        const { SOURCES, attributionText } = await import("./grid.mjs");
        const list = Object.values(SOURCES).filter((v) => v.attribution && !v.paused).map((v) => `<li>${esc(attributionText(v.attribution))}</li>`);
        credits = `<li><strong>Power grid data</strong>: published by each grid operator under its own terms; CyberView uses only sources whose terms and robots.txt allow it (see <a href="access.html">data CyberView would like to use</a>). Credits the licences require:<ul>${[...new Set(list)].join("")}</ul></li>`;
      } catch { credits = ""; }
      body = body.replace("    <li data-grid-credits></li>\n", credits ? `    ${credits}\n` : "");
      // the situation band: live figures, each shown only when the data gave a real number
      const kpi = (l, v, d) => `<div class="kpi" role="listitem"><div class="kl">${esc(l)}</div><div class="kv">${esc(v)}</div><div class="kd flat">${esc(d)}</div></div>`;
      const num = (v) => /^\d/.test(String(v));
      const tiles = [
        num(n.events) && kpi("Events on file", n.events, "checked and kept"),
        num(n.cves) && kpi("CVEs indexed", n.cves, "every published CVE"),
        num(n.feeds) && kpi("Feeds read", n.feeds, "government, vendor and news"),
        num(n.grid) && kpi("Grid sources", n.grid, "power grid operators"),
        kpi("Capabilities", String(a.capabilities.length), "described below"),
        kpi("Cost", "Free", "non-commercial, open source"),
      ].filter(Boolean);
      body = body.replace("<div data-about-kpis></div>", `<div class="kpis" role="list" aria-label="CyberView at a glance">${tiles.join("")}</div>`);
    }
    // the data access page lists config/data-access.json (scripts/access.mjs); access.js filters it and copies each source's own request
    let page = name in DOC_PAGES ? { doc: DOC_PAGES[name] } : {};
    // Tools (owner, 2026-12-05): the Tools page is a launcher and each tool is its own app page (tool-*.html), with the rail
    // marking Tools; legal/tools.html, legal/tool-pq.html and legal/tool-verify.html are the sources
    if (APPS[name]) {
      page = { ...APPS[name] };
      if (name === "tool-verify") {
        // the id of the key that signs the data (scripts/pq-sign.mjs), so a visitor can match it to the file they download
        let id = "";
        try { const { keyId, PUB_PATH } = await import("./pq-sign.mjs"); id = keyId(readFileSync(PUB_PATH, "utf8")); } catch { id = ""; }
        body = body.replace(/<code data-pq-keyid><\/code>/g, id ? `<code>${esc(id)}</code>` : "<code>(no key published yet)</code>");
      }
    }
    if (name === "access") {
      const { load, accessSection, problems } = await import("./access.mjs");
      let doc = { sources: [] };
      try { doc = load(); } catch (e) { console.warn("access: config/data-access.json unreadable: " + e.message); }
      const bad = problems(doc); if (bad.length) console.warn(`access: ${bad.length} problem(s), those entries left out: ${bad.slice(0, 5).join("; ")}`);
      body = body.replace("<section data-access-generated></section>", accessSection(doc));
      page = { scripts: ["access.js"] };
    }
    writeFileSync(join(ROOT, "site", `${name}.html`), render(name, body, cfg, page));
    out.push(`${name}.html`);
  }
  // account pages: the only pages allowed to reach Supabase, and only when it is configured
  const acct = accountsConfig();
  for (const name of ["account", "unsubscribe"]) {
    const page = acct.on
      ? { connect: acct.url, meta: [["cv-supabase-url", acct.url], ["cv-supabase-key", acct.key], ["cv-region", acct.region], ["cv-github", acct.github ? "1" : "0"]],
          scripts: ["vendor/supabase.min.js", `${name}.js`] }
      : { meta: [["cv-supabase-url", ""]], scripts: [`${name}.js`] };
    writeFileSync(join(ROOT, "site", `${name}.html`), render(name, readFileSync(join(ROOT, "pages", `${name}.html`), "utf8"), cfg, page));
    out.push(`${name}.html`);
  }
  // RFC 9116: how to report security problems; expires within a year, refreshed on every build
  const wk = join(ROOT, "site", ".well-known");
  if (!existsSync(wk)) mkdirSync(wk, { recursive: true });
  const exp = new Date(Date.now() + 180 * 864e5).toISOString().replace(/\.\d+Z$/, "Z");
  writeFileSync(join(wk, "security.txt"), [
    `Contact: https://github.com/${cfg.owner_github}/CyberView/security/advisories/new`,
    ...(cfg.contact_email ? [`Contact: mailto:${cfg.contact_email}`] : []),
    `Expires: ${exp}`,
    "Preferred-Languages: en",
    `Canonical: ${SITE_URL}/.well-known/security.txt`,
    `Policy: ${SITE_URL}/about.html#security`,
    "",
  ].join("\n"));
  out.push(".well-known/security.txt");
  // the public half of the ML-DSA-65 key that signs the published data (scripts/pq-sign.mjs; the Tools page says how to check)
  const pq = join(ROOT, "config", "pq", "mldsa-65.pem");
  if (existsSync(pq)) { writeFileSync(join(wk, "cyberview-mldsa-65.pem"), readFileSync(pq, "utf8")); out.push(".well-known/cyberview-mldsa-65.pem"); }
  // the page list for search engines (robots.txt points at it); every page in it must exist
  const missing = SITEMAP.filter((p) => p && !existsSync(join(ROOT, "site", p)));
  if (missing.length) throw new Error("sitemap: page(s) listed in SITEMAP do not exist: " + missing.join(", "));
  // sitemap.xml is the list of lists; scripts/event-pages.mjs adds its own once its pages are written
  const today = new Date().toISOString().slice(0, 10);
  writeFileSync(join(ROOT, "site", "sitemap-pages.xml"), sitemapXml(today, cfg.legal_updated));
  writeFileSync(join(ROOT, "site", "sitemap.xml"), sitemapIndex(today, ["sitemap-pages.xml"]));
  out.push("sitemap.xml");
  return out;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) console.log("Pages: " + (await buildPages()).join(", "));
