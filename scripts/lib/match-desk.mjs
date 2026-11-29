// The back-end AI desks of My software matching (match schema 3.4 step 8, 3.6, 4.6, 13): pure logic and storage, no model
// call and no network here (scripts/match-desk.mjs runs them). AI works only on public CVE data and public vendor
// advisories, never on a visitor's list (owner, 2026-11-27).
//   alias desk (job match-alias): a name the dictionary's rules could not join (data/products/unresolved/) gets a proposal
//     from a model (Sonnet during the backfill, Haiku after it): one of the existing products the script offers as candidates, "new" (a product of its own) or
//     "unsure". A second, separate call on a different role approves or rejects it. Approved joins become aliases of their
//     own strength "AI" (basis ai-reviewed), held to the same identity test as rule aliases (12.3a): they decide nothing
//     until that stratum is proven at 99% on 300 held-out pairs (identityTest ai_trusted); until then they act like C.
//   range desk (job match-range): a CVE with a product but no usable versions from any structured source gets its vendor
//     advisory (linked from the CVE record) read in passing; a model proposes ranges, each with a quote of at most 160
//     characters that this script checks word for word against the page and that must hold every version it states; a
//     second, separate call checks every range against the same page. Approved ranges are their own source, src "ai": until
//     the gold set proves that source at 99% (12.3c) they may flag "affected" and can never clear an item (may_clear false).
// Stored: CyberView's own structured proposal, the check, codes and quotes. Never the page text, never a model's free text
// beyond a short reason of at most 160 characters (an alias proposal's "why"), never anything from a visitor.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { readJson, writeJson } from "./store.mjs";

export const V = 1;
export const JOBS = ["match-alias", "match-range", "match-gold"];
export const QUOTE_MAX = 160, WHY_MAX = 160, PAGE_CUT = 60000, PAGE_BYTES = 2e6;
export const ALIAS_BATCH = 25, CANDIDATES_MAX = 20, PRODUCTS_MAX = 40, EXACT_MAX = 50;
export const ROLES = { "match-alias": { propose: "match-alias-proposer", check: "match-alias-checker" }, "match-range": { propose: "match-range-reader", check: "match-range-checker" },
  // the gold set (schema 12.4): two independent labellers, never one checking the other (scripts/lib/match-gold.mjs)
  "match-gold": { label1: "match-gold-labeller-1", label2: "match-gold-labeller-2" } };
// item states: terminal ones wait for new input (a changed CVE record, a changed rule result); retry ones wait for next_at
export const TERMINAL = new Set(["approved", "rejected", "new-product", "unsure", "no-advisory", "not-relevant", "no-versions", "no-usable-ranges", "gave-up", "structured"]);
export const RETRY = new Set(["failed", "unreachable"]);
export const MAX_TRIES = 6;

const txt = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const alnum = (s) => String(s || "").toLowerCase().normalize("NFKD").replace(/[̀-ͯ]/g, "").replace(/[^a-z0-9]/g, "");
export const sha256 = (s) => createHash("sha256").update(String(s)).digest("hex");
const iso = (t) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z");

/** Pure: when a failed or unreachable item may be tried again: 1 h after the first failure, doubling, at most 7 days. */
export function retryAt(tries, now) { return iso(now + Math.min(7 * 24, 2 ** Math.max(0, tries - 1)) * 36e5); }
/** Pure: an item after a failure that is not the work's fault of the model or the page (counted, retried, given up at MAX_TRIES). */
export function failed(item, status, code, now) {
  const tries = (Number(item.tries) || 0) + 1;
  return tries >= MAX_TRIES ? { ...item, status: "gave-up", code: txt(code, 40), tries, next_at: null, decided_at: iso(now) } : { ...item, status, code: txt(code, 40), tries, next_at: retryAt(tries, now) };
}
const due = (item, now) => !item.next_at || Date.parse(item.next_at) <= now;

/* ================= text and quotes ================= */
/** Pure: the comparison form of a quote and of a page: Unicode compatibility form, typographic quotes, dashes and spaces made
 *  plain, whitespace collapsed. Case and every word are kept: a quote must be the page's own words. */
export function normQuote(s) {
  return String(s == null ? "" : s).normalize("NFKC").replace(/[‘’‚‛′]/g, "'").replace(/[“”„‟″]/g, '"')
    .replace(/[‐-―−]/g, "-").replace(/[  -​  　]/g, " ").replace(/\s+/g, " ").trim();
}
/** Pure: is the quote on the page word for word (normQuote on both sides)? An empty quote never is. */
export const quoteOnPage = (quote, page) => { const q = normQuote(quote); return q.length > 0 && normQuote(page).includes(q); };

const ENT = { amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", nbsp: " ", ndash: "-", mdash: "-", hellip: "...", bull: "•", copy: "©", reg: "®", trade: "™", lsquo: "'", rsquo: "'", ldquo: '"', rdquo: '"' };
/** Pure: the readable text of an HTML page (scripts, styles and comments dropped, block ends as line breaks, entities decoded).
 *  Plain text and Markdown come back as they are, line ends normalised. */
export function pageText(body, contentType = "") {
  let s = String(body == null ? "" : body).replace(/\r\n?/g, "\n");
  const html = /html|xml/i.test(contentType) || (/^\s*(<!doctype html|<html|<head|<body|<div|<p[\s>])/i.test(s) && !/markdown|plain/i.test(contentType));
  if (!html) return s.split("\n").map((l) => l.replace(/[ \t]+/g, " ").trimEnd()).join("\n").replace(/\n{3,}/g, "\n\n").trim();
  s = s.replace(/<!--[\s\S]*?-->/g, " ").replace(/<(script|style|noscript|template|svg)\b[\s\S]*?<\/\1\s*>/gi, " ")
    .replace(/<(br|hr)\b[^>]*>/gi, "\n").replace(/<\/(p|div|li|tr|h[1-6]|section|article|table|ul|ol|pre|blockquote|dt|dd)\s*>/gi, "\n").replace(/<(td|th)\b[^>]*>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (m, e) => { if (e[0] === "#") { const c = e[1] === "x" || e[1] === "X" ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10); return c > 0 && c < 0x110000 ? String.fromCodePoint(c) : " "; } return ENT[e.toLowerCase()] ?? m; });
  return s.split("\n").map((l) => l.replace(/[ \t ]+/g, " ").trim()).filter((l, i, a) => l || (a[i - 1] && a[i - 1] !== "")).join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

/* ================= advisory links ================= */
// hosts that are never a vendor's own advisory (databases, aggregators, social media, CVE and NVD pages)
export const NOT_ADVISORY = /(^|\.)(nvd\.nist\.gov|cve\.org|cve\.mitre\.org|vuldb\.com|exploit-db\.com|packetstormsecurity\.(com|org)|twitter\.com|x\.com|youtube\.com|medium\.com|euvd\.eu|cvedetails\.com|securityfocus\.com|seclists\.org|openwall\.com|first\.org|cisa\.gov|kb\.cert\.org|wpscan\.com|huntr\.(com|dev)|hackerone\.com|bugcrowd\.com)$/i;
const CODE_HOSTS = /^(github\.com|gitlab\.com|bitbucket\.org|codeberg\.org)$/i;
/** Pure: a github.com file page ("/<owner>/<repo>/blob/<ref>/<path>") as its raw text address, so the page read is the file
 *  itself and not GitHub's page around it; any other address unchanged. */
export function rawUrl(u) {
  const m = /^https:\/\/github\.com\/([^/]+)\/([^/]+)\/blob\/(.+)$/i.exec(String(u || ""));
  return m ? `https://raw.githubusercontent.com/${m[1]}/${m[2]}/${m[3].replace(/[?#].*$/, "")}` : String(u || "");
}
/** Pure: does this address belong to the vendor? Its host names the vendor ("aws.amazon.com" for Amazon), or, on a code host,
 *  its owner is the vendor or the product ("github.com/gl-inet/..." for GL.iNet). Keys under 3 characters never match. */
export function vendorHost(url, vendors) {
  let u; try { u = new URL(url); } catch { return false; }
  const host = u.hostname.toLowerCase().replace(/^www\./, ""), keys = [...new Set((vendors || []).map(alnum).filter((k) => k.length >= 3))];
  if (!keys.length) return false;
  if (CODE_HOSTS.test(host)) { const owner = alnum(u.pathname.split("/")[1] || ""); return owner.length >= 3 && keys.some((k) => owner === k); }
  const labels = host.split(".").slice(0, -1).map(alnum);
  return keys.some((k) => labels.includes(k) || alnum(labels.join("")).includes(k) && k.length >= 5);
}
/** Pure: the vendor advisory pages a CVE record links to, best first: references tagged vendor-advisory, then references on
 *  the assigner's own advisory pages (`assigners`: config/match/advisory-hosts.json `assigners`, by assignerOrgId; the Go
 *  team's pkg.go.dev reports are untagged and "Go standard library" is not a host), then references on the vendor's own host
 *  or code-host owner; https only, never a database or aggregator; at most `max`. record: CVE JSON 5. */
export function advisoryLinks(record, max = 2, { assigners = {} } = {}) {
  const c = (record && record.containers) || {}, cna = c.cna || {};
  const refs = [...(Array.isArray(cna.references) ? cna.references : []), ...(Array.isArray(c.adp) ? c.adp : []).flatMap((a) => (Array.isArray(a && a.references) ? a.references : []))];
  const vendors = [...new Set((Array.isArray(cna.affected) ? cna.affected : []).flatMap((a) => [a && a.vendor]).filter((v) => v && !/^(n\/?a|unknown|-)$/i.test(v)))];
  const out = [], seen = new Set();
  const ok = (u) => { try { const x = new URL(u); return x.protocol === "https:" && !NOT_ADVISORY.test(x.hostname.toLowerCase().replace(/^www\./, "")); } catch { return false; } };
  const own = ((assigners || {})[String(((record && record.cveMetadata) || {}).assignerOrgId || "")] || {}).prefixes || [];
  for (const pass of [0, 1, 2]) for (const r of refs) {
    const url = String((r && r.url) || "").trim(), tags = Array.isArray(r && r.tags) ? r.tags : [];
    if (!url || seen.has(url) || !ok(url) || tags.includes("broken-link")) continue;
    const pick = pass === 0 ? tags.includes("vendor-advisory") : pass === 1 ? own.some((p) => typeof p === "string" && p.startsWith("https://") && url.startsWith(p)) : vendorHost(url, vendors);
    if (pick) { seen.add(url); out.push({ url, fetch: rawUrl(url), why: ["tagged vendor-advisory", "assigner's advisory", "vendor host"][pass] }); }
    if (out.length >= max) return out;
  }
  return out;
}
/** Pure: does a page concern this CVE? It names the CVE id, or one of the record's products as the record writes it. */
export function pageRelevant(text, cve, products) {
  const t = normQuote(text).toLowerCase();
  if (t.includes(String(cve || "").toLowerCase())) return true;
  return (products || []).some((p) => { const n = normQuote(p && p.product).toLowerCase(); return n.length >= 3 && t.includes(n); });
}

/* ================= the range desk ================= */
const NO_VERSION = /^(0|\*|-|\?|n\/?a|unspecified|unknown|all|all versions|earlier|previous versions|latest)$/i;
const VERSION_RE = /^[A-Za-z0-9][A-Za-z0-9._+~:-]{0,63}$/;
const WILDCARD = /(^|[._-])(x|\*)($|[._-])/i;
// the words a quote must hold for an all-versions statement ("ALL", "all versions", "every version", Chinese 所有 / 全部)
const ALL_WORDS = /\ball\b|\bevery\b|所有|全部/i;
/** Pure: the CVE record's products (CNA and ADP affected entries) as [{vendor, product}], de-duplicated, at most PRODUCTS_MAX. */
export function recordProducts(row) {
  const out = [], seen = new Set();
  for (const e of [...(Array.isArray(row && row.rng) ? row.rng : []), ...((row && row.nrng && Array.isArray(row.nrng.e)) ? row.nrng.e : [])]) {
    const vendor = txt(e.vendor, 80), product = txt(e.product || e.pkg, 120); if (!product) continue;
    const k = `${vendor.toLowerCase()}|${product.toLowerCase()}`; if (seen.has(k)) continue; seen.add(k); out.push({ vendor, product });
    if (out.length >= PRODUCTS_MAX) break;
  }
  return out;
}
/** Pure: does any structured source give a usable version (a bound or a listed version) for this CVE? range records as
 *  rangeRecords (scripts/lib/cve.mjs) makes them, plus any from other structured sources (CSAF, OSV) passed in. */
export const hasUsableVersions = (records) => (records || []).some((r) => r && (r.intro || r.fixed || r.last || (Array.isArray(r.exact) && r.exact.length)));

/** Pure: is this CVE left to a structured source (a vendor whose own CSAF feed carries its versions, config match.range)? */
export function structuredSource(row, cfg = {}) {
  const vs = new Set((cfg.structured_vendors || []).map(alnum)), as = new Set((cfg.structured_assigners || []).map((x) => String(x).toLowerCase()));
  if (row && row.cna && as.has(String(row.cna).toLowerCase())) return true;
  const ent = (Array.isArray(row && row.rng) ? row.rng : []).filter((e) => e.vendor || e.product);
  return ent.length > 0 && ent.every((e) => vs.has(alnum(e.vendor)));
}

/** Pure: the range desk's queue: published CVEs with a product and no usable version from any source, not left to a
 *  structured source, that have no stored answer yet, whose record changed since their answer (row.upd later than the
 *  stored one), or whose retry is due. Known-exploited first, then exploited per CISA, then by CVSS, newest first.
 *  rows: corpus rows; records: (row) -> range records; items: Map(cve -> stored item); covered: Set of CVE ids another
 *  structured source (CSAF, OSV) gives versions for. -> { queue: [{cve, row, reason}], counts } */
export function rangeQueue(rows, { records, items = new Map(), covered = new Set(), cfg = {}, now = Date.now() } = {}) {
  const queue = [], counts = { rows: 0, rejected: 0, no_product: 0, usable: 0, structured: 0, covered: 0, candidates: 0, decided: 0, waiting: 0, queued: 0, changed: 0, retry: 0 };
  for (const row of rows) {
    counts.rows++;
    if (!row || row.state === "R") { counts.rejected++; continue; }
    if (!recordProducts(row).length) { counts.no_product++; continue; }
    if (hasUsableVersions(records(row))) { counts.usable++; continue; }
    if (covered.has(row.id)) { counts.covered++; continue; }
    if (structuredSource(row, cfg)) { counts.structured++; continue; }
    counts.candidates++;
    const it = items.get(row.id);
    if (!it) { queue.push({ cve: row.id, row, reason: "new" }); continue; }
    if (TERMINAL.has(it.status)) { if (row.upd && it.upd && row.upd > it.upd) { counts.changed++; queue.push({ cve: row.id, row, reason: "changed" }); } else counts.decided++; continue; }
    if (RETRY.has(it.status) || it.status === "pending") { if (due(it, now)) { counts.retry++; queue.push({ cve: row.id, row, reason: "retry" }); } else counts.waiting++; continue; }
    queue.push({ cve: row.id, row, reason: "unknown-state" });
  }
  const w = (r) => (r.kev ? 4 : 0) + (r.expl === "active" ? 2 : 0);
  queue.sort((a, b) => w(b.row) - w(a.row) || (Number(b.row.cvss) || 0) - (Number(a.row.cvss) || 0) || String(b.row.pub || "").localeCompare(String(a.row.pub || "")) || a.cve.localeCompare(b.cve));
  counts.queued = queue.length;
  return { queue, counts };
}

const vstr = (s) => { const t = txt(s, 64); return t && !NO_VERSION.test(t) ? t : ""; };
/** Pure: check one range proposal by script against the page the model was given (the cut text). Each range is kept or
 *  dropped with a code: a product the record names (by index), a status, at least one version, every version a plain version
 *  string with no wildcard ("4.5.x" states a series, not a version), a quote of at most 160 characters that is on the page
 *  word for word and holds every version (and, when the record names several products, the product too).
 *  -> { found, ranges: [kept ranges], dropped: [{i, code}], bad: code | null (the reply's shape is wrong) } */
export function checkRangeProposal(reply, { text, products }) {
  if (!reply || typeof reply !== "object" || typeof reply.found !== "boolean" || (reply.found && !Array.isArray(reply.ranges))) return { found: false, ranges: [], dropped: [], bad: "shape" };
  if (!reply.found) return { found: false, ranges: [], dropped: [], bad: null };
  const kept = [], dropped = [], seen = new Set(), many = (products || []).length > 1;
  reply.ranges.slice(0, 60).forEach((r, i) => {
    const drop = (code) => dropped.push({ i, code });
    if (!r || typeof r !== "object") return drop("shape");
    const p = Number.isInteger(r.p) && r.p >= 0 && r.p < (products || []).length ? r.p : -1;
    if (p < 0) return drop("unknown-product");
    if (r.status !== "affected" && r.status !== "unaffected") return drop("status");
    // a vendor's own "all versions are affected" is a statement too (AWS: "Affected version: ALL"). Affected only, never
    // "unaffected", with no version beside it, quoted word for word; it flags affected and never clears (may_clear false)
    if (r.all_versions === true) {
      if (r.status !== "affected") return drop("all-versions-unaffected");
      if ([r.intro, r.fixed, r.last, ...(Array.isArray(r.exact) ? r.exact : [])].map(vstr).some(Boolean)) return drop("all-versions-and-bounds");
      const quote = txt(r.quote, 400);
      if (!quote || quote.length > QUOTE_MAX) return drop(quote ? "quote-too-long" : "no-quote");
      if (!quoteOnPage(quote, text)) return drop("quote-not-on-page");
      const q = normQuote(quote).toLowerCase();
      if (!ALL_WORDS.test(q)) return drop("all-not-in-quote");
      if (many && !q.includes(normQuote(products[p].product).toLowerCase())) return drop("product-not-in-quote");
      const out = { p, status: "affected", all_versions: true, intro: null, intro_incl: true, fixed: null, last: null, exact: [], quote: normQuote(quote) };
      const k = JSON.stringify({ ...out, quote: "" }); if (seen.has(k)) return drop("duplicate"); seen.add(k);
      return kept.push(out);
    }
    const raw = [r.intro, r.fixed, r.last, ...(Array.isArray(r.exact) ? r.exact : [])].map((x) => txt(x, 80)).filter(Boolean);
    const intro = vstr(r.intro), fixed = vstr(r.fixed), last = vstr(r.last), exact = [...new Set((Array.isArray(r.exact) ? r.exact : []).map(vstr).filter(Boolean))].slice(0, EXACT_MAX);
    const vers = [intro, fixed, last, ...exact].filter(Boolean);
    if (!vers.length) return drop("no-version");
    if (raw.some((x) => !NO_VERSION.test(x) && (!VERSION_RE.test(x) || WILDCARD.test(x)))) return drop(raw.some((x) => WILDCARD.test(x)) ? "wildcard" : "not-a-version");
    if (fixed && last) return drop("fixed-and-last");
    if (exact.length && (intro || fixed || last)) return drop("exact-and-bounds");
    const quote = txt(r.quote, 400);
    if (!quote || quote.length > QUOTE_MAX) return drop(quote ? "quote-too-long" : "no-quote");
    if (!quoteOnPage(quote, text)) return drop("quote-not-on-page");
    const q = normQuote(quote).toLowerCase();
    if (vers.some((v) => !q.includes(v.toLowerCase()))) return drop("version-not-in-quote");
    if (many && !q.includes(normQuote(products[p].product).toLowerCase())) return drop("product-not-in-quote");
    const out = { p, status: r.status, intro: intro || null, intro_incl: intro ? r.intro_incl !== false : true, fixed: fixed || null, last: last || null, exact, quote: normQuote(quote) };
    const k = JSON.stringify({ ...out, quote: "" }); if (seen.has(k)) return drop("duplicate"); seen.add(k);
    kept.push(out);
  });
  return { found: true, ranges: kept, dropped, bad: null };
}
const RANGE_CODES = new Set(["confirmed", "wrong-version", "wrong-product", "wrong-status", "not-stated", "quote-out-of-context", "other"]);
/** Pure: the checker's reply -> per-range verdicts; ok only when every range is "confirmed". A reply that does not answer
 *  every range exactly once is bad (nothing is approved). */
export function checkRangeVerdict(reply, n) {
  const list = reply && Array.isArray(reply.ranges) ? reply.ranges : null;
  if (!list) return { ok: false, bad: "shape", verdicts: [] };
  const by = new Map();
  for (const v of list) { if (!v || !Number.isInteger(v.i) || v.i < 0 || v.i >= n || by.has(v.i)) return { ok: false, bad: "indexes", verdicts: [] }; by.set(v.i, RANGE_CODES.has(v.verdict) ? v.verdict : "other"); }
  if (by.size !== n) return { ok: false, bad: "missing", verdicts: [] };
  const verdicts = [...by].sort((a, b) => a[0] - b[0]).map(([i, verdict]) => ({ i, verdict }));
  return { ok: verdicts.every((v) => v.verdict === "confirmed"), bad: null, verdicts };
}

/** Pure: approved range items -> the match schema's range records (section 4) with src "ai". `may_clear` is false until the
 *  owner records the ai source as proven by the gold set (config match.ai_source_proven): an unproven source can raise a flag,
 *  never clear one (12.3c). The quote stays with the range as its evidence. */
export function aiRangeRecords(items, { proven = false } = {}) {
  const out = [];
  for (const it of items || []) {
    if (!it || it.status !== "approved" || !it.proposal || !Array.isArray(it.proposal.ranges)) continue;
    for (const r of it.proposal.ranges) {
      const pr = (it.products || [])[r.p] || {};
      out.push({ cve: it.cve, src: "ai", ref: it.advisory, status: r.status, scheme: null, intro: r.intro, intro_incl: r.intro_incl, fixed: r.fixed, last: r.last, exact: r.exact || [],
        changes: [], open: false, all_versions: r.all_versions === true, platforms: [], editions: [], update: null, target_sw: null, target_hw: null, modules: [], requires: [], distro: null, text_parsed: false,
        may_clear: proven === true, evidence: r.quote, checked_at: it.check && it.check.at, product_ref: { vendor: pr.vendor || "", product: pr.product || "" } });
    }
  }
  return out;
}

/* ================= the alias desk ================= */
const STOP = new Set(["the", "for", "and", "of", "software", "server", "client", "app", "application", "plugin", "system", "suite", "edition", "version", "pro", "enterprise", "community", "web", "management", "manager", "service", "services", "platform", "module", "tool", "tools", "library"]);
const toks = (k) => String(k || "").split(/[_\s]+/).filter((t) => t.length >= 3 && !STOP.has(t) && !/^\d+$/.test(t));
/** Index of the dictionary for candidate search: { byVendor: Map(vendor -> [id]), byToken: Map(token -> Set(id)), products: Map(id -> {id,name,vendor}) }. */
export function candidateIndex(products) {
  const byVendor = new Map(), byToken = new Map(), info = new Map();
  for (const p of products || []) {
    if (!p || !p.id) continue;
    const i = p.id.indexOf(":"), v = p.id.slice(0, i), k = p.id.slice(i + 1);
    info.set(p.id, { id: p.id, name: txt(p.name, 120), vendor: txt(p.vendor, 80), kind: p.kind || "" });
    (byVendor.get(v) || byVendor.set(v, []).get(v)).push(p.id);
    for (const t of toks(k.replace(/[^a-z0-9]+/g, "_"))) (byToken.get(t) || byToken.set(t, new Set()).get(t)).add(p.id);
  }
  return { byVendor, byToken, products: info };
}
/** Pure: the existing products a name may be (never its own rule-made id): the vendor's products that share a word of the name,
 *  the products an ambiguous key already points at, and products of any vendor whose name holds every word of it. Best first,
 *  at most CANDIDATES_MAX. u: an unresolved entry ({vendor_key, key, id}); aliasIds: ids the alias index lists for the key. */
export function candidates(u, ix, aliasIds = []) {
  const words = toks(u.key), score = new Map(), add = (id, s) => { if (id !== u.id && ix.products.has(id)) score.set(id, Math.max(score.get(id) || 0, s)); };
  for (const id of aliasIds) add(id, 100);
  const own = new Set(ix.byVendor.get(u.vendor_key) || []);
  for (const id of own) { const k = id.slice(id.indexOf(":") + 1), kw = new Set(toks(k.replace(/[^a-z0-9]+/g, "_"))), shared = words.filter((w) => kw.has(w)).length; if (shared) add(id, 50 + shared * 10 - Math.abs(kw.size - words.length)); }
  if (words.length) {
    let set = null; for (const w of words) { const s = ix.byToken.get(w) || new Set(); set = set ? new Set([...set].filter((x) => s.has(x))) : new Set(s); if (!set.size) break; }
    for (const id of set || []) if (!own.has(id)) add(id, 20);
  }
  return [...score].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, CANDIDATES_MAX).map(([id]) => ix.products.get(id));
}
export const aliasKeyOf = (u) => `${u.vendor_key || ""}|${u.key}`;
/** Pure: the alias desk's queue: unresolved names with no stored answer, or whose rule result changed since (another rule-made
 *  id or reason), or whose retry is due. Most CVEs first. unresolved: entries of data/products/unresolved/<k>.json. */
export function aliasQueue(unresolved, { items = new Map(), now = Date.now() } = {}) {
  const queue = [], counts = { names: 0, decided: 0, waiting: 0, queued: 0, changed: 0, retry: 0 };
  for (const u of unresolved || []) {
    if (!u || !u.key) continue;
    counts.names++;
    const it = items.get(aliasKeyOf(u));
    if (!it) { queue.push({ u, reason: "new" }); continue; }
    if ((it.rule_id || null) !== (u.id || null) || it.rule_reason !== u.reason) { counts.changed++; queue.push({ u, reason: "changed" }); continue; }
    if (TERMINAL.has(it.status)) { counts.decided++; continue; }
    if (due(it, now)) { counts.retry++; queue.push({ u, reason: "retry" }); } else counts.waiting++;
  }
  queue.sort((a, b) => (b.u.cves || 0) - (a.u.cves || 0) || aliasKeyOf(a.u).localeCompare(aliasKeyOf(b.u)));
  counts.queued = queue.length;
  return { queue, counts };
}
/** Pure: batches of at most `size` names across vendors (owner, 2026-11-29: one vendor per batch averaged 1.25 names a call).
 *  Each name keeps its own candidate list, so the answers and checks are per name as before; names of one vendor are kept
 *  next to each other (vendors in the order their first name is queued), so a batch mixes as few vendors as it can. */
export function aliasBatches(queue, size = ALIAS_BATCH) {
  const by = new Map();
  for (const q of queue) { const v = q.u.vendor_key || ""; (by.get(v) || by.set(v, []).get(v)).push(q); }
  const flat = [...by.values()].flat(), n = Math.max(1, Math.floor(Number(size) || ALIAS_BATCH)), out = [];
  for (let i = 0; i < flat.length; i += n) out.push(flat.slice(i, i + n));
  return out;
}
const URLISH = /https?:\/\/|www\.|\b[a-z0-9-]+\.(com|net|org|io|gov)\b|@/i;
/** Pure: check the proposer's reply for one batch. Every name answered once, with a candidate's id, "new" or "unsure", and a
 *  short reason with no link. -> { answers: [{n, to, why}], bad: code | null, dropped: [{n, code}] } */
export function checkAliasProposal(reply, batch) {
  const list = reply && Array.isArray(reply.answers) ? reply.answers : null;
  if (!list) return { answers: [], dropped: [], bad: "shape" };
  const out = [], dropped = [], seen = new Set();
  for (const a of list) {
    if (!a || !Number.isInteger(a.n) || a.n < 0 || a.n >= batch.length || seen.has(a.n)) return { answers: [], dropped: [], bad: "indexes" };
    seen.add(a.n);
    const to = String(a.to || ""), ids = new Set(batch[a.n].candidates.map((c) => c.id)), why = txt(a.why, 400);
    if (to !== "new" && to !== "unsure" && !ids.has(to)) { dropped.push({ n: a.n, code: "not-a-candidate" }); continue; }
    if (why.length > WHY_MAX || URLISH.test(why)) { dropped.push({ n: a.n, code: why.length > WHY_MAX ? "why-too-long" : "link-in-why" }); continue; }
    out.push({ n: a.n, to, why });
  }
  if (seen.size !== batch.length) return { answers: [], dropped: [], bad: "missing" };
  return { answers: out, dropped, bad: null };
}
const ALIAS_CODES = new Set(["same-product", "new-product", "different-product", "other-vendor", "release-not-product", "component-not-product", "not-enough", "other"]);
/** Pure: the checker's reply -> {n -> {verdict, code}}; bad when it does not answer every asked name exactly once. */
export function checkAliasVerdict(reply, asked) {
  const list = reply && Array.isArray(reply.verdicts) ? reply.verdicts : null;
  if (!list) return { bad: "shape", by: new Map() };
  const want = new Set(asked), by = new Map();
  for (const v of list) {
    if (!v || !want.has(v.n) || by.has(v.n) || (v.verdict !== "approve" && v.verdict !== "reject")) return { bad: "indexes", by: new Map() };
    by.set(v.n, { verdict: v.verdict, code: ALIAS_CODES.has(v.code) ? v.code : "other" });
  }
  return by.size === want.size ? { bad: null, by } : { bad: "missing", by: new Map() };
}

/** Apply approved AI joins to a built dictionary (buildDictionary's output, or the identity test's held-out copy). For each
 *  approved join of (vendor_key, key) to an existing id: that key's entries for that vendor are replaced by one alias of
 *  strength "AI", basis "ai-reviewed"; the rule-made id the name had gets the joined id as its successor (one product, two
 *  ids: ranges of either apply to both, 3.5). A join whose target is not in the dictionary is skipped and counted.
 *  -> { applied, skipped } */
export function applyAiAliases(d, approved) {
  let applied = 0, skipped = 0;
  for (const a of approved || []) {
    if (!a || !a.key || !a.to || !d.products.has(a.to)) { skipped++; continue; }
    const vk = a.vendor_key || "", list = d.aliases.get(a.key) || [];
    const same = (t) => (vk ? t.vendor_key === vk || t.id.slice(0, t.id.indexOf(":")) === vk : true);
    const keep = list.filter((t) => !same(t));
    keep.push({ id: a.to, vendor_key: vk || a.to.slice(0, a.to.indexOf(":")), strength: "AI", basis: "ai-reviewed" });
    const R = { A: 0, B: 1, AI: 2, C: 3 };
    d.aliases.set(a.key, keep.sort((x, y) => (R[x.strength] ?? 9) - (R[y.strength] ?? 9) || (x.id < y.id ? -1 : x.id > y.id ? 1 : 0)));
    const rp = a.rule_id && a.rule_id !== a.to ? d.products.get(a.rule_id) : null;
    if (rp && !rp.successor) rp.successor = a.to;
    applied++;
  }
  return { applied, skipped };
}

/* ================= storage (data/match/) ================= */
export const aliasShardOf = (key) => { const c = String(key || "")[0] || ""; return /[a-z]/.test(c) ? c : /[0-9]/.test(c) ? "0" : "_"; };
export const aliasItemShard = (k) => { const [v, key] = String(k).split("|"); return aliasShardOf(v || key); };
export const rangeShardOf = (cve) => { const [, y, n] = String(cve).split("-"); return `${y}/${Math.floor(Number(n) / 1000)}`; };
/** A store of items in shard files under `dir`: { items: Map, put(key, item), save() -> files written }. */
export function openStore(dir, shardOf) {
  const items = new Map(), dirty = new Set();
  const walk = (d) => { if (!existsSync(d)) return; for (const f of readdirSync(d, { withFileTypes: true })) { const p = join(d, f.name); if (f.isDirectory()) walk(p); else if (f.name.endsWith(".json")) { const j = readJson(p, null); if (j && j.items && typeof j.items === "object") for (const [k, v] of Object.entries(j.items)) items.set(k, v); } } };
  walk(dir);
  return {
    items,
    put(key, item) { items.set(key, item); dirty.add(shardOf(key)); },
    save() {
      const by = new Map(); for (const [k, v] of items) { const s = shardOf(k); if (!dirty.has(s)) continue; (by.get(s) || by.set(s, {}).get(s))[k] = v; }
      for (const [s, obj] of by) writeJson(join(dir, `${s}.json`), { v: V, items: Object.fromEntries(Object.entries(obj).sort((a, b) => (a[0] < b[0] ? -1 : 1))) });
      const n = by.size; dirty.clear(); return n;
    },
  };
}
/** The approved AI joins on file (for scripts/products.mjs build): [{vendor_key, key, to, rule_id}]. */
export function approvedAliases(dir) {
  const s = openStore(dir, aliasItemShard);
  return [...s.items.values()].filter((it) => it && it.status === "approved" && it.to && it.to !== "new").map((it) => ({ vendor_key: it.vendor_key, key: it.key, to: it.to, rule_id: it.rule_id || null }));
}
/** Every unresolved name of a dictionary folder (data/products): the shards in unresolved/. */
export function loadUnresolved(dictDir) {
  const d = join(dictDir, "unresolved"); if (!existsSync(d)) return [];
  return readdirSync(d).filter((f) => f.endsWith(".json")).sort().flatMap((f) => (readJson(join(d, f), { unresolved: [] }) || {}).unresolved || []);
}
/** The dictionary's products and alias index (data/products/products, aliases). */
export function loadDictionary(dictDir) {
  const rd = (sub, key) => { const d = join(dictDir, sub); return existsSync(d) ? readdirSync(d).filter((f) => f.endsWith(".json")).sort().flatMap((f) => (readJson(join(d, f), {}) || {})[key] || []) : []; };
  const aliases = new Map(); for (const a of rd("aliases", "aliases")) aliases.set(a.k, a.to || []);
  return { products: rd("products", "products"), aliases };
}
/** Corpus rows (CVE_CORPUS/<year>.jsonl), streamed. */
export function* corpusRows(dir) {
  if (!dir || !existsSync(dir)) return;
  for (const f of readdirSync(dir).filter((f) => /^\d{4}\.jsonl$/.test(f)).sort())
    for (const l of readFileSync(join(dir, f), "utf8").split("\n")) { if (!l) continue; try { yield JSON.parse(l); } catch {} }
}
