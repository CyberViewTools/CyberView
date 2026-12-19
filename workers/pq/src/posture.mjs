// Domain security checks for the Post-quantum check app (owner, 2026-12-05): GET /api/pq/posture?domain=<domain>.
// Public facts only, read the way any browser or mail server would: DNS over HTTPS at Cloudflare's resolver (DNSSEC, CAA,
// MX, SPF, DMARC, MTA-STS, TLS-RPT) and one request each to http://<domain>/, https://<domain>/ and
// https://<domain>/.well-known/security.txt (HTTPS redirect, HSTS, security.txt). Answers raw facts; the page turns them into
// a checklist (site/pq-lib.js `posture`). Nothing of the visitor is sent on; no page body is kept beyond what is checked.
// The domain is also sent to Mozilla's HTTP Observatory (a public scanner that reads the site's headers itself): its grade is
// shown for every domain, and when CyberView's own HTTPS request fails (Cloudflare 520-530, e.g. amazon.com answers 525)
// HSTS is taken from it, named as Mozilla's answer with its scan time.
export const DOH = "https://cloudflare-dns.com/dns-query";
const TIMEOUT_MS = 8000;
const UA = "CyberView-pq/1.0 (+https://cyberview.tools/tool-pq.html)";

async function timed(url, init = {}, ms = TIMEOUT_MS) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), ms);
  try { return await fetch(url, { ...init, signal: ac.signal }); } catch { return null; } finally { clearTimeout(t); }
}

async function dns(name, type, extra = "") {
  const r = await timed(DOH + "?name=" + encodeURIComponent(name) + "&type=" + type + extra, { headers: { accept: "application/dns-json" } });
  if (!r || !r.ok) return null;
  return r.json().catch(() => null);
}

/** Pure: TXT answers -> strings (quotes removed, split strings joined). */
export function txts(d) {
  return (d && Array.isArray(d.Answer) ? d.Answer : []).filter((a) => a && a.type === 16).map((a) => String(a.data || "").replace(/"\s*"/g, "").replace(/^"|"$/g, "").slice(0, 1000));
}
/** Pure: CAA answers -> issuer names allowed to issue ("issue" and "issuewild"). Takes the text form (0 issue "ca.example")
 *  and the generic hex form (\# 22 00 05 69 73 ...). */
export function caaIssuers(d) {
  const out = new Set();
  for (const a of d && Array.isArray(d.Answer) ? d.Answer : []) {
    if (!a || a.type !== 257) continue;
    let s = String(a.data || "");
    const hex = /^\\#\s+\d+\s+([0-9a-f ]+)$/i.exec(s.trim());
    if (hex) {
      const bytes = hex[1].trim().split(/\s+/).join("").match(/../g) || [], b = bytes.map((x) => parseInt(x, 16));
      const tl = b[1] || 0, tag = String.fromCharCode(...b.slice(2, 2 + tl)), val = String.fromCharCode(...b.slice(2 + tl));
      s = `${b[0] || 0} ${tag} "${val}"`;
    }
    const m = /\b(issue|issuewild)\s+"?([a-z0-9.-]*)/i.exec(s);
    if (m && m[2]) out.add(m[2].toLowerCase());
  }
  return [...out].slice(0, 10);
}

/** Pure: CAA answers -> { records, issuers, forbids_all }. records: how many CAA records (any tag); forbids_all: an
 *  `issue` record with an empty value (0 issue ";"), which allows no authority at all (RFC 8659 4.2). */
export function caaOf(d) {
  const recs = (d && Array.isArray(d.Answer) ? d.Answer : []).filter((a) => a && a.type === 257);
  const issuers = caaIssuers(d);
  let forbids = false;
  for (const a of recs) {
    let s = String(a.data || "");
    const hex = /^\\#\s+\d+\s+([0-9a-f ]+)$/i.exec(s.trim());
    if (hex) {
      const b = (hex[1].replace(/\s+/g, "").match(/../g) || []).map((x) => parseInt(x, 16)), tl = b[1] || 0;
      s = `0 ${String.fromCharCode(...b.slice(2, 2 + tl))} "${String.fromCharCode(...b.slice(2 + tl))}"`;
    }
    if (/\bissue\s+"?\s*;?\s*"?\s*$/i.test(s) || /\bissue\s+"\s*;/i.test(s)) forbids = true;
  }
  return { records: recs.length, issuers, forbids_all: forbids && !issuers.length };
}

/** Pure: the parent names to climb for CAA (RFC 8659 section 3) or a DMARC record (the DMARCbis tree walk), nearest
 *  first, never the top-level domain itself: "a.b.example.co.uk" -> ["b.example.co.uk", "example.co.uk", "co.uk"].
 *  A public suffix such as co.uk simply has no record, so asking costs one lookup and finds nothing. At most `max`. */
export function parents(domain, max = 4) {
  const l = String(domain || "").split(".");
  const out = [];
  for (let i = 1; i < l.length - 1 && out.length < max; i++) out.push(l.slice(i).join("."));
  return out;
}

/** Pure: an SPF record's terms -> { all, redirect }. all: the qualifier and "all" of its all term ("+all" for a bare
 *  "all", as RFC 7208 4.6.2 says), or "" when there is none; redirect: the redirect= domain, or "". */
export function spfPolicy(rec) {
  let all = "", redirect = "";
  for (const t of String(rec || "").trim().split(/\s+/).slice(1)) {
    const m = /^([+~?-]?)all$/i.exec(t);
    if (m) { all = (m[1] || "+") + "all"; break; }       // terms after "all" are never reached
    const r = /^redirect=([^\s]+)$/i.exec(t);
    if (r && !/%\{/.test(r[1])) redirect = r[1].toLowerCase().replace(/\.$/, "");
  }
  return { all, redirect: all ? "" : redirect };       // a redirect is ignored when the record has an all term
}

/** The SPF policy that applies to other senders, following redirect= modifiers (at most 5) as a receiver would.
 *  -> { all: "-all" | "~all" | "?all" | "+all" | "" (none: neutral), via: the domain whose record decided it, or "" } */
export async function spfEffective(rec, dnsTxt) {
  let cur = rec, via = "";
  for (let i = 0; i < 5; i++) {
    const p = spfPolicy(cur);
    if (p.all || !p.redirect) return { all: p.all, via };
    const next = ((await dnsTxt(p.redirect).catch(() => [])) || []).filter((x) => /^v=spf1(\s|$)/i.test(x));
    if (next.length !== 1) return { all: "", via: p.redirect, broken: true };
    cur = next[0]; via = p.redirect;
  }
  return { all: "", via, broken: true };
}

/** Pure: MX answers -> the mail server host names (lower case, no trailing dot), without a null MX. */
export function mxHosts(d) {
  return (d && Array.isArray(d.Answer) ? d.Answer : []).filter((a) => a && a.type === 15)
    .map((a) => String(a.data || "").trim().split(/\s+/)[1] || "").map((h) => h.toLowerCase().replace(/\.$/, "")).filter((h) => h && h !== ".").slice(0, 20);
}

/** Pure: an MTA-STS policy -> its mx: patterns (RFC 8461 3.2; "*.example.net" covers exactly one more label). */
export function stsMx(text) { return [...String(text || "").matchAll(/^\s*mx\s*:\s*(\S+)\s*$/gim)].map((m) => m[1].toLowerCase().replace(/\.$/, "")).slice(0, 30); }
/** Pure: the MX hosts that no mx: pattern of the policy covers. Under mode enforce, mail to those servers fails. */
export function stsUncovered(hosts, patterns) {
  const ok = (h, p) => (p.startsWith("*.") ? h.endsWith(p.slice(1)) && !h.slice(0, -(p.length - 1)).includes(".") && h.length > p.length - 1 : h === p);
  return (hosts || []).filter((h) => !(patterns || []).some((p) => ok(h, p)));
}

/** Pure: is a DKIM TXT record a usable key? A record whose p= is empty is a revoked key (RFC 6376 3.6.1), not a key. */
export function dkimKey(rec) { return /(^|;)\s*p\s*=\s*[A-Za-z0-9+/]/.test(String(rec || "")); }
export const OBSERVATORY = "https://observatory-api.mdn.mozilla.net/api/v2/";
const OBS_MAX_BYTES = 8 * 1024 * 1024;

/** Pure: the JSON object that follows `"key":` last in `text`, cut out by matching braces (strings respected) and parsed;
    null when absent or broken. The Observatory's analyze answer starts with years of scan history (2.5 MB for amazon.com);
    only the small `scan` and `tests` objects at its end are parsed. */
export function lastObject(text, key) {
  const t = String(text || ""), at = t.lastIndexOf('"' + key + '":{');
  if (at < 0) return null;
  let i = at + key.length + 3, depth = 0, inStr = false;
  const start = i;
  for (; i < t.length; i++) {
    const c = t[i];
    if (inStr) { if (c === "\\") i++; else if (c === '"') inStr = false; continue; }
    if (c === '"') inStr = true;
    else if (c === "{") depth++;
    else if (c === "}" && --depth === 0) { try { return JSON.parse(t.slice(start, i + 1)); } catch { return null; } }
  }
  return null;
}

/** Pure: the Observatory's scan and tests -> the facts this checker uses, every one marked as Mozilla's. */
export function fromObservatory(scan, tests, host) {
  if (!scan || !tests || typeof tests !== "object") return null;
  const h = tests["strict-transport-security"] || {}, r = tests.redirection || {};
  const pick = (k) => (tests[k] && typeof tests[k].pass === "boolean" ? { pass: tests[k].pass, result: String(tests[k].result || "").slice(0, 80) } : null);
  const route = Array.isArray(r.route) ? r.route.map(String).filter((u) => /^https?:\/\//i.test(u)).slice(0, 6) : [];
  const hstsOn = typeof h.result === "string" && /^hsts-implemented/.test(h.result);
  return {
    source: "Mozilla HTTP Observatory",
    report: "https://developer.mozilla.org/en-US/observatory/analyze?host=" + encodeURIComponent(host),
    scanned_at: typeof scan.scanned_at === "string" ? scan.scanned_at.slice(0, 30) : null,
    grade: typeof scan.grade === "string" ? scan.grade.slice(0, 3) : null,
    score: Number.isFinite(scan.score) ? scan.score : null,
    status_code: Number.isFinite(scan.status_code) ? scan.status_code : null,
    hsts: hstsOn ? { max_age: Number.isFinite(h.max_age) ? h.max_age : 0, subdomains: !!h.include_sub_domains, preload: !!h.preload } : (h.result ? null : undefined),
    hsts_preloaded: !!h.preloaded,
    redirect_https: typeof r.pass === "boolean" ? r.pass : null,
    route,
    destination: typeof r.destination === "string" ? r.destination.slice(0, 200) : null,
    headers: { csp: pick("content-security-policy"), frame: pick("x-frame-options"), nosniff: pick("x-content-type-options"), referrer: pick("referrer-policy"), cookies: pick("cookies") },
  };
}

/** Ask the Mozilla HTTP Observatory, which reads a site's headers from its own scanners, for a fresh scan of `host`
    (it rescans at most once a minute) and return fromObservatory(...), or null. */
/** Why the last observatory() call gave nothing: a short code (never a message from the service), for the posture answer. */
export let observatoryWhy = "";
/** Pure: the newest scan in an analyze answer: its `scan` object, else the last entry of its history list. */
export function latestScan(text) {
  const sc = lastObject(text, "scan");
  if (sc) return sc;
  const t = String(text || ""), cut = t.lastIndexOf('"tests":{'), seg = cut > 0 ? t.slice(Math.max(0, cut - 4000), cut) : "";
  const at = seg.lastIndexOf('{"id":'), close = at >= 0 ? seg.indexOf("}", at) : -1;
  if (close < 0) return null;
  try { return JSON.parse(seg.slice(at, close + 1)); } catch { return null; }
}

async function analyzeText(host) {
  const res = await timed(OBSERVATORY + "analyze?host=" + encodeURIComponent(host), { headers: { "user-agent": UA, accept: "application/json" } }, 20000);
  if (!res) return { why: "analyze-no-answer" };
  if (!res.ok || !res.body) return { why: "analyze-http-" + res.status };
  const reader = res.body.getReader(), dec = new TextDecoder();
  let text = "", n = 0;
  try { for (;;) { const { done, value } = await reader.read(); if (done) break; n += value.byteLength; text += dec.decode(value, { stream: true }); if (n > OBS_MAX_BYTES) { await reader.cancel(); break; } } } catch {}
  const tests = lastObject(text, "tests"), scan = latestScan(text);
  if (!tests || !scan) return { why: "analyze-no-tests-" + n };
  return { tests, scan };
}

/** Mozilla's newest scan of `host`: the stored one when it is under a day old (fast), else a fresh scan first
    (Mozilla rescans at most once a minute). Returns fromObservatory(...) or null with observatoryWhy set. */
export async function observatory(host, now = Date.now()) {
  observatoryWhy = "";
  let a = await analyzeText(host);
  const fresh = (x) => x && x.scan && Date.parse(x.scan.scanned_at) > now - 86400000;
  if (!fresh(a)) {
    const post = await timed(OBSERVATORY + "scan?host=" + encodeURIComponent(host), { method: "POST", headers: { "user-agent": UA } }, 20000);
    const sum = post && post.ok ? await post.json().catch(() => null) : null;
    if (sum && sum.error) { observatoryWhy = "scan-error-" + String(sum.error).replace(/[^a-z0-9-]/gi, "").slice(0, 30); return null; }
    if (sum) { const b = await analyzeText(host); if (b.tests) a = { tests: b.tests, scan: { ...b.scan, grade: sum.grade ?? b.scan.grade, score: sum.score ?? b.scan.score, scanned_at: sum.scanned_at || b.scan.scanned_at } }; }
    else if (!a.tests) { observatoryWhy = post ? "scan-http-" + post.status : "scan-no-answer"; return null; }
  }
  if (!a.tests) { observatoryWhy = a.why || "unknown"; return null; }
  return fromObservatory(a.scan, a.tests, host);
}

export const HSTSPRELOAD = "https://hstspreload.org/api/v2/status";
export const CERTSPOTTER_ISS = "https://api.certspotter.com/v1/issuances";

/** Pure: an MTA-STS policy file -> "enforce" | "testing" | "none" | "" (no mode line). */
export function stsMode(text) { return ((/^\s*mode\s*:\s*(enforce|testing|none)\s*$/im.exec(String(text || "")) || [])[1] || "").toLowerCase(); }

/** Pure: a DMARC record -> { p, rua, pct }. rua: whether aggregate reports are asked for; pct: share of mail the policy covers. */
export function dmarcOf(rec) {
  const r = String(rec || ""), pct = /\bpct\s*=\s*(\d{1,3})/i.exec(r);
  return { p: ((/\bp\s*=\s*(none|quarantine|reject)/i.exec(r) || [])[1] || "").toLowerCase(), rua: /\brua\s*=\s*mailto:/i.test(r), pct: pct ? Math.min(100, Number(pct[1])) : 100 };
}

/** Pure: Cert Spotter issuances (unexpired certificates naming the domain) -> { count, newest_not_after, newest_not_before,
 *  newest_days (that certificate's whole validity), soonest_not_after, issuers, keys, recent_caa }. Revoked certificates are
 *  left out (they are not a replacement); a certificate and its precertificate count once (tbs_sha256). keys: the public key
 *  types in use ("RSA 2048", "ECDSA P-256"); recent_caa: for certificates issued in the last 30 days, the CAA domains of
 *  their issuer, so the posture can say when CAA no longer allows an authority that is issuing for the domain. */
export function certsOf(list, now = Date.now()) {
  const seen = new Set();
  const live = (Array.isArray(list) ? list : []).filter((c) => {
    if (!c || c.revoked === true) return false;
    const k = c.tbs_sha256 || c.id;
    if (k && seen.has(k)) return false;
    if (k) seen.add(k);
    return true;
  }).map((c) => {
    const pk = c.pubkey && typeof c.pubkey === "object" ? c.pubkey : null;
    const key = !pk ? "" : pk.type === "rsa" && Number.isFinite(pk.bit_length) ? "RSA " + pk.bit_length : pk.type === "ecdsa" ? "ECDSA " + String(pk.curve || "").replace(/[^\w-]/g, "").slice(0, 10) : "";
    return { end: Date.parse(c.not_after), start: Date.parse(c.not_before), key,
      iss: c.issuer ? String(c.issuer.friendly_name || c.issuer.name || "").replace(/[^\w .,&()'-]/g, "").slice(0, 60) : "",
      caa: c.issuer && Array.isArray(c.issuer.caa_domains) ? c.issuer.caa_domains.map((x) => String(x).toLowerCase().replace(/[^a-z0-9.-]/g, "")).filter(Boolean).slice(0, 6) : [] };
  }).filter((c) => Number.isFinite(c.end) && c.end > now);
  if (!live.length) return { count: 0, newest_not_after: null, newest_not_before: null, newest_days: null, soonest_not_after: null, issuers: [], keys: [], recent_caa: [] };
  live.sort((x, y) => x.end - y.end);
  const iso = (t) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z"), newest = live[live.length - 1];
  const recent = live.filter((c) => Number.isFinite(c.start) && c.start > now - 30 * 864e5 && c.caa.length);
  return { count: live.length, newest_not_after: iso(newest.end), newest_not_before: Number.isFinite(newest.start) ? iso(newest.start) : null,
    newest_days: Number.isFinite(newest.start) ? Math.round((newest.end - newest.start) / 864e5) : null, soonest_not_after: iso(live[0].end),
    issuers: [...new Set(live.map((c) => c.iss).filter(Boolean))].slice(0, 5), keys: [...new Set(live.map((c) => c.key).filter(Boolean))].slice(0, 4),
    recent_caa: recent.map((c) => ({ issuer: c.iss, caa: c.caa })).filter((x, i, a) => a.findIndex((y) => y.issuer === x.issuer) === i).slice(0, 5) };
}

/** Pure: issuers that issued in the last 30 days but whose CAA domains the domain's CAA set does not list. */
export function caaMismatch(caaSet, recent) {
  if (!Array.isArray(caaSet) || !caaSet.length || !Array.isArray(recent)) return [];
  return recent.filter((r) => Array.isArray(r.caa) && r.caa.length && !r.caa.some((d) => caaSet.includes(d))).map((r) => r.issuer || r.caa[0]).slice(0, 3);
}

/** Every page of Cert Spotter's unexpired issuances for a domain (oldest discovered first, so the newest certificate is on
 *  the last page), at most `pages` pages. -> { list, complete }, or null when the first page gave nothing usable; complete is false when pages were left unread. */
export async function certPages(domain, pages = 4) {
  const base = CERTSPOTTER_ISS + "?domain=" + encodeURIComponent(domain) + "&match_wildcards=true&expand=issuer&expand=issuer.caa_domains&expand=pubkey";
  let all = null, after = "";
  for (let i = 0; i < pages; i++) {
    const r = await timed(base + (after ? "&after=" + encodeURIComponent(after) : ""), { headers: { "user-agent": UA, accept: "application/json" } }, 12000);
    const list = r && r.ok ? await r.json().catch(() => null) : null;
    if (!Array.isArray(list)) return all && { list: all, complete: false };
    all = (all || []).concat(list);
    if (!list.length || !list[list.length - 1].id) return { list: all, complete: true };
    after = String(list[list.length - 1].id);
  }
  return { list: all || [], complete: false };     // more pages wait: the newest certificate may not be among these
}

/** Common DKIM selectors (Google, Microsoft 365, Mailchimp, Amazon SES aside, generic). A custom one cannot be found from outside. */
export const DKIM_SELECTORS = ["google", "selector1", "selector2", "k1", "k2", "default", "dkim", "mail", "s1", "s2", "smtp", "mandrill", "everlytickey1", "zoho", "protonmail"];

/** Pure: the SPF terms that cost a DNS lookup (RFC 7208 section 4.6.4) and the domains to follow. */
export function spfTerms(rec) {
  const r = String(rec || ""), follow = [];
  let n = 0;
  for (const t of r.split(/\s+/).slice(1)) {
    const m = /^[+~?-]?(include|a|mx|ptr|exists|redirect)(?=$|[:=/])(?:[:=]([^/\s]+))?/i.exec(t);
    if (!m) continue;
    n++;
    const k = m[1].toLowerCase();
    if ((k === "include" || k === "redirect") && m[2] && !/%\{/.test(m[2])) follow.push(m[2].toLowerCase());
  }
  return { lookups: n, follow };
}

/** Count SPF's DNS lookups through every include and redirect, as a receiver would; stops past 10 or after 25 queries. */
export async function spfLookups(rec, dnsTxt) {
  let total = 0, queries = 0;
  const seen = new Set();
  async function walk(r, depth) {
    const { lookups, follow } = spfTerms(r);
    total += lookups;
    if (total > 10 || depth > 10) return;
    for (const d of follow) {
      if (seen.has(d) || queries >= 25 || total > 10) continue;
      seen.add(d); queries++;
      const txt = await dnsTxt(d).catch(() => []);
      const next = (txt || []).find((x) => /^v=spf1\b/i.test(x));
      if (next) await walk(next, depth + 1);
    }
  }
  await walk(rec, 0);
  return { lookups: total, complete: total <= 10 && queries < 25 };
}

/** Pure: NS answers -> { count, providers } where a provider is the last two labels of each name server ("awsdns-12.org"). */
export function nsOf(d) {
  const ns = (d && Array.isArray(d.Answer) ? d.Answer : []).filter((a) => a && a.type === 2).map((a) => String(a.data || "").toLowerCase().replace(/\.$/, ""));
  const reg = (h) => { const l = h.split("."); return (l.length > 2 && l[l.length - 1].length === 2 && /^(co|com|net|org|ac|gov|edu|ne|or)$/.test(l[l.length - 2]) ? l.slice(-3) : l.slice(-2)).join("."); };
  const prov = [...new Set(ns.map((h) => reg(h).replace(/^awsdns-\d+\./, "awsdns.")))];
  return { count: ns.length, providers: prov.slice(0, 6) };
}

/** Pure: a security.txt -> { contact, expires (ISO or null), expired }. */
export function secTxt(text, now = Date.now()) {
  const t = String(text || ""), e = /^\s*expires\s*:\s*(\S+)/im.exec(t), ts = e ? Date.parse(e[1]) : NaN;
  return { contact: /^\s*contact\s*:/im.test(t), expires: Number.isFinite(ts) ? new Date(ts).toISOString().replace(/\.\d+Z$/, "Z") : null, expired: Number.isFinite(ts) ? ts < now : null };
}

/** Who routes the site's address and whether that route is signed (RPKI), from Cloudflare Radar's view of global routing
    tables (prefix-to-ASN with longest prefix match, and the ASN's name). Needs the Worker's Radar token. RIPEstat was tried
    first and refuses the Worker's TLS handshake (525). */
export const RADAR_API = "https://api.cloudflare.com/client/v4/radar/";
export let routingWhy = "";
export async function routing(ip, token) {
  routingWhy = "";
  if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(ip || "")) { routingWhy = "no-ipv4"; return null; }
  if (!token) { routingWhy = "no-token"; return null; }
  const j = async (u) => {
    const r = await timed(RADAR_API + u, { headers: { authorization: "Bearer " + token, accept: "application/json" } }, 10000);
    if (!r) return { why: "no-answer" };
    if (!r.ok) return { why: "http-" + r.status };
    return r.json().catch(() => ({ why: "not-json" }));
  };
  const pa = await j("bgp/routes/pfx2as?prefix=" + encodeURIComponent(ip + "/32") + "&longestPrefixMatch=true");
  if (pa && pa.why) { routingWhy = "pfx2as-" + pa.why; return null; }
  const o = pa && pa.result && Array.isArray(pa.result.prefix_origins) ? pa.result.prefix_origins.slice().sort((x, y) => (y.peer_count || 0) - (x.peer_count || 0))[0] : null;
  if (!o || !Number.isFinite(o.origin) || !/^[0-9.]+\/\d+$/.test(String(o.prefix || ""))) { routingWhy = "no-route"; return null; }
  const an = await j("entities/asns/" + o.origin);
  const a = an && an.result && an.result.asn ? an.result.asn : null;
  const holder = a ? String(a.aka || a.name || a.orgName || "").replace(/[^\w .,&()'-]/g, "").slice(0, 80) : "";
  const st = String(o.rpki_validation || "").toLowerCase();
  return { ip, asn: o.origin, holder, prefix: String(o.prefix), rpki: /^(valid|invalid|unknown)$/.test(st) ? st : "", source: "Cloudflare Radar" };
}

/** Pure: a Strict-Transport-Security header -> { max_age, subdomains, preload } or null. */
export function hsts(h) {
  if (!h) return null;
  const m = /max-age\s*=\s*"?(\d+)/i.exec(h);
  return { max_age: m ? Math.min(Number(m[1]), 1e9) : 0, subdomains: /includesubdomains/i.test(h), preload: /preload/i.test(h) };
}

/** Pure: a Server header -> a short, plain product string ("nginx/1.24.0", "Microsoft-IIS/10.0", "cloudflare"), or "". */
export function serverOf(h) { const v = String(h || "").trim(); return /^[\w .\/()+;,:~-]{1,80}$/.test(v) ? v.slice(0, 60) : ""; }

/** Content networks and hosts that terminate TLS for a site, told by the Server header, a CNAME target or the network
 *  that routes the address. Visitors' encryption then ends at that network's edge, not at the owner's server. */
export const EDGES = [
  ["Cloudflare", /^cloudflare$/i, /\.cdn\.cloudflare\.net$/i, [13335]],
  ["Akamai", /^Akamai/i, /\.(edgekey|edgesuite|akamaiedge|akamai|akamaized)\.net$/i, [20940, 16625]],
  ["Fastly", /^$/, /\.(fastly|fastlylb)\.net$/i, [54113]],
  ["Amazon CloudFront", /^CloudFront$/i, /\.cloudfront\.net$/i, []],
  ["Azure Front Door", /^$/, /\.(azurefd|t-msedge|azureedge)\.net$/i, []],
  ["Imperva", /^$/, /\.incapdns\.net$/i, [19551]],
  ["Vercel", /^Vercel$/i, /\.vercel-dns\.com$/i, []],
  ["Netlify", /^Netlify$/i, /\.netlify\.(app|com)$/i, []],
  ["GitHub Pages", /^GitHub\.com$/i, /\.github\.io$/i, []],
];
/** Pure: { server, cnames, asn } -> { provider, by: "server header" | "CNAME" | "network" } or null. */
export function edgeOf({ server = "", cnames = [], asn = null } = {}) {
  for (const [name, sre, cre, asns] of EDGES) {
    if (server && sre.source !== "^$" && sre.test(String(server).split("/")[0].trim())) return { provider: name, by: "server header" };
    if ((cnames || []).some((c) => cre.test(String(c).replace(/\.$/, "")))) return { provider: name, by: "CNAME" };
    if (Number.isFinite(asn) && asns.includes(asn)) return { provider: name, by: "network" };
  }
  return null;
}

/** DNSSEC signing algorithms (IANA DNS Security Algorithm Numbers). All are classical; none is post-quantum yet. */
export const DNSSEC_ALGS = { 5: "RSASHA1", 7: "RSASHA1-NSEC3-SHA1", 8: "RSASHA256", 10: "RSASHA512", 13: "ECDSAP256SHA256", 14: "ECDSAP384SHA384", 15: "ED25519", 16: "ED448" };
/** Pure: DNSKEY answers -> the algorithm names in use ("257 3 13 <key>" -> ECDSAP256SHA256); generic hex answers too. */
export function dnskeyAlgs(d) {
  const out = new Set();
  for (const a of d && Array.isArray(d.Answer) ? d.Answer : []) {
    if (!a || a.type !== 48) continue;
    const t = String(a.data || "").trim(), hex = /^\\#\s+\d+\s+([0-9a-f ]+)$/i.exec(t);
    const n = hex ? parseInt(hex[1].replace(/\s+/g, "").slice(6, 8), 16) : Number((t.split(/\s+/)[2] || ""));
    if (Number.isFinite(n)) out.add(DNSSEC_ALGS[n] || "algorithm " + n);
  }
  return [...out].slice(0, 4);
}

/** Pure: an HTTPS DNS record (type 65) -> { alpn: ["h3", "h2"], ech: bool } or null. Presentation and generic hex forms. */
export function httpsRR(d) {
  const recs = (d && Array.isArray(d.Answer) ? d.Answer : []).filter((a) => a && a.type === 65);
  if (!recs.length) return null;
  const alpn = new Set();
  let ech = false;
  for (const a of recs) {
    const t = String(a.data || "").trim(), hex = /^\\#\s+\d+\s+([0-9a-f ]+)$/i.exec(t);
    if (!hex) {
      const m = /\balpn="?([\w,.-]+)"?/i.exec(t);
      if (m) m[1].split(",").forEach((x) => alpn.add(x.toLowerCase()));
      if (/\bech=/i.test(t)) ech = true;
      continue;
    }
    const b = (hex[1].replace(/\s+/g, "").match(/../g) || []).map((x) => parseInt(x, 16));
    let i = 2;
    while (i < b.length && b[i] !== 0) i += 1 + b[i];       // target name in wire form
    i++;
    while (i + 4 <= b.length) {
      const key = (b[i] << 8) | b[i + 1], len = (b[i + 2] << 8) | b[i + 3], v = b.slice(i + 4, i + 4 + len);
      if (key === 1) for (let j = 0; j < v.length; j += 1 + v[j]) alpn.add(String.fromCharCode(...v.slice(j + 1, j + 1 + v[j])).toLowerCase());
      if (key === 5) ech = true;
      i += 4 + len;
    }
  }
  return { alpn: [...alpn].filter((x) => /^[\w.-]{1,20}$/.test(x)).slice(0, 6), ech };
}

/** Follow http://<domain>/ through at most `hops` redirects, as a browser would, until one lands on https://.
 *  -> { first: the first response (or null), https: true when the chain reaches https://, false when it ends elsewhere,
 *  hops: how many redirects it took }. http://a -> http://www.a -> https://www.a counts as redirecting to HTTPS. */
export async function httpChain(domain, hops = 4) {
  let url = "http://" + domain + "/", first = null;
  for (let i = 0; i <= hops; i++) {
    const r = await timed(url, { method: "GET", redirect: "manual", headers: { "user-agent": UA } });
    try { if (r && r.body) await r.body.cancel(); } catch {}
    if (!r) return { first, https: first ? false : null, hops: i };
    if (!first) first = r;
    const loc = r.status >= 300 && r.status < 400 ? String(r.headers.get("location") || "") : "";
    if (!loc) return { first, https: false, hops: i };
    let next;
    try { next = new URL(loc, url); } catch { return { first, https: false, hops: i }; }
    if (next.protocol === "https:") return { first, https: true, hops: i + 1 };
    if (next.protocol !== "http:") return { first, https: false, hops: i + 1 };
    url = next.href;
  }
  return { first, https: false, hops };
}

/** Pure: a DNS answer that failed validation. Cloudflare's resolver answers SERVFAIL (2) for a signed name whose signatures
 *  do not check out; asked again with checking disabled (cd=1) it then answers. That is a broken DNSSEC chain: validating
 *  resolvers cannot reach the domain at all. */
export function dnssecState(a, aCd) {
  if (!a) return null;
  if (a.AD === true) return true;
  if (a.Status === 2) return aCd && aCd.Status === 0 ? "bogus" : null;
  return a.Status === 0 || a.Status === 3 ? false : null;
}

export async function posture(domain, radarToken = "") {
  const [a, caa0, mx, txt, dmarc0, sts, rpt] = await Promise.all([
    dns(domain, "A", "&do=1"), dns(domain, "CAA"), dns(domain, "MX"), dns(domain, "TXT"),
    dns("_dmarc." + domain, "TXT"), dns("_mta-sts." + domain, "TXT"), dns("_smtp._tls." + domain, "TXT"),
  ]);
  const hasSts = !!sts && txts(sts).some((s) => /^v=STSv1\b/i.test(s));
  // CAA is inherited from the nearest parent that has one (RFC 8659), and DMARC from the nearest parent too (the DMARCbis
  // tree walk; the parent's sp= applies to subdomains): a subdomain without its own record is covered, not unprotected
  let caa = caa0, caaAt = domain, dmarc = dmarc0, dmarcAt = domain;
  const climb = async (prefix, type, has) => { for (const p of parents(domain)) { const d = await dns(prefix + p, type); if (d && has(d)) return { d, at: p }; if (!d) return null; } return null; };
  const isDmarc = (d) => txts(d).some((x) => /^v=DMARC1\b/i.test(x));
  const [caaUp, dmarcUp, aCd] = await Promise.all([
    caa0 && !caaOf(caa0).records ? climb("", "CAA", (d) => caaOf(d).records > 0) : null,
    dmarc0 && !isDmarc(dmarc0) ? climb("_dmarc.", "TXT", isDmarc) : null,
    a && a.Status === 2 ? dns(domain, "A", "&cd=1") : null,
  ]);
  if (caaUp) { caa = caaUp.d; caaAt = caaUp.at; }
  if (dmarcUp) { dmarc = dmarcUp.d; dmarcAt = dmarcUp.at; }
  const [aaaa, stsFile, preload, certs] = await Promise.all([
    dns(domain, "AAAA"),
    // RFC 8461 3.3: the policy is fetched over HTTPS and redirects are never followed
    hasSts ? timed("https://mta-sts." + domain + "/.well-known/mta-sts.txt", { redirect: "manual", headers: { "user-agent": UA } }) : null,
    timed(HSTSPRELOAD + "?domain=" + encodeURIComponent(domain), { headers: { "user-agent": UA, accept: "application/json" } }),
    certPages(domain).catch(() => null),
  ]);
  const stsText = stsFile && stsFile.status === 200 ? (await stsFile.text().catch(() => "")).slice(0, 5000) : "";
  try { if (stsFile && stsFile.status !== 200 && stsFile.body) await stsFile.body.cancel(); } catch {}
  const pre = preload && preload.ok ? await preload.json().catch(() => null) : null;
  const spfRecs = txts(txt).filter((s) => /^v=spf1(\s|$)/i.test(s)), spf = spfRecs[0] || "";
  const ip = a && Array.isArray(a.Answer) ? String((a.Answer.find((x) => x && x.type === 1) || {}).data || "") : "";
  const dnsTxt = async (d) => txts(await dns(d, "TXT"));
  const [nsRec, spfCount, spfEff, dkim, route, cn1, cn2, dnskey, hrr] = await Promise.all([
    dns(domain, "NS"),
    spf ? spfLookups(spf, dnsTxt) : null,
    spf ? spfEffective(spf, dnsTxt) : null,
    Promise.all(DKIM_SELECTORS.map(async (sel) => (txts(await dns(sel + "._domainkey." + domain, "TXT")).some(dkimKey) ? sel : ""))),
    routing(ip, radarToken).catch(() => { routingWhy = "threw"; return null; }),
    dns(domain, "CNAME"), dns("www." + domain, "CNAME"), dns(domain, "DNSKEY"), dns(domain, "HTTPS"),
  ]);
  const cnames = [cn1, cn2].flatMap((d) => (d && Array.isArray(d.Answer) ? d.Answer : []).filter((x) => x && x.type === 5).map((x) => String(x.data || "").toLowerCase()));
  const routeWhy = route ? "" : routingWhy;
  const dms = txts(dmarc).filter((s) => /^v=DMARC1\b/i.test(s)), dm = dms.length === 1 ? dms[0] : "";
  const [chain, secure, sec] = await Promise.all([
    httpChain(domain),
    timed("https://" + domain + "/", { method: "GET", redirect: "manual", headers: { "user-agent": UA } }),
    timed("https://" + domain + "/.well-known/security.txt", { method: "GET", redirect: "follow", headers: { "user-agent": UA } }),
  ]);
  const plain = chain.first;
  // 520-530 are Cloudflare's own answers when the checker could not complete a connection or TLS handshake with the site
  // (525: handshake failed). Then the site's headers were never seen: HSTS and security.txt are unknown, not missing.
  const cfFail = (r) => !!r && r.status >= 520 && r.status <= 530;
  const unreadable = !secure || cfFail(secure);
  // a bare domain that only redirects (amazon.com -> www.amazon.com) usually sets HSTS on the site it sends people to:
  // follow one HTTPS redirect to a host under the same domain and read HSTS there when the bare domain has none
  let hstsHost = domain, hstsVal = secure ? hsts(secure.headers.get("strict-transport-security")) : null;
  const next = secure && secure.status >= 300 && secure.status < 400 ? String(secure.headers.get("location") || "") : "";
  const nh = (/^https:\/\/([a-z0-9.-]+)(?::443)?(?:[/?#]|$)/i.exec(next) || [])[1];
  if (!hstsVal && nh && nh.toLowerCase() !== domain && nh.toLowerCase().endsWith("." + domain)) {
    const r = await timed("https://" + nh.toLowerCase() + "/", { method: "GET", redirect: "manual", headers: { "user-agent": UA } });
    const v = r ? hsts(r.headers.get("strict-transport-security")) : null;
    try { if (r && r.body) await r.body.cancel(); } catch {}
    if (v) { hstsVal = v; hstsHost = nh.toLowerCase(); }
  }
  let secText = "";
  if (sec && sec.ok && /text\/plain/i.test(sec.headers.get("content-type") || "")) secText = (await sec.text().catch(() => "")).slice(0, 20000);
  for (const r of [secure, sec]) { try { if (r && r.body && !r.bodyUsed) await r.body.cancel(); } catch {} }
  const server = secure && !cfFail(secure) ? serverOf(secure.headers.get("server")) : "";
  const caaInfo = caa ? caaOf(caa) : null;
  const certInfo = certs && Array.isArray(certs.list) ? { ...certsOf(certs.list), complete: certs.complete !== false } : null;
  const mxNames = mx ? mxHosts(mx) : [];
  const stsPatterns = stsText ? stsMx(stsText) : [];
  const dmp = dm ? dmarcOf(dm) : null;
  if (dmp && dmarcAt !== domain) { const sp = (/\bsp\s*=\s*(none|quarantine|reject)/i.exec(dm) || [])[1]; if (sp) dmp.p = sp.toLowerCase(); }
  // When CyberView's checker could not complete HTTPS with the site, ask a second, independent reader (Mozilla's HTTP
  // Observatory) and say whose answer it is. Its grade is also shown for every domain it can scan.
  return {
    domain,
    hsts_source: unreadable ? null : "cyberview",
    dnssec: dnssecState(a, aCd),
    caa: caaInfo ? caaInfo.issuers : null,
    caa_at: caaInfo && caaInfo.records && caaAt !== domain ? caaAt : null,
    caa_forbids_all: caaInfo ? caaInfo.forbids_all : null,
    caa_mismatch: caaInfo && certInfo ? caaMismatch(caaInfo.issuers, certInfo.recent_caa) : null,
    mx: mx ? (Array.isArray(mx.Answer) && mx.Answer.some((x) => x && x.type === 15 && !/^0\s+\.$/.test(String(x.data || "").trim()))) : null,
    null_mx: mx ? (Array.isArray(mx.Answer) && mx.Answer.some((x) => x && x.type === 15 && /^0\s+\.$/.test(String(x.data || "").trim()))) : null,
    spf: txt ? (spf ? { all: spfEff ? spfEff.all : spfPolicy(spf).all, via: spfEff && spfEff.via ? spfEff.via : null, broken: !!(spfEff && spfEff.broken) } : false) : null,
    spf_multiple: txt ? spfRecs.length > 1 : null,
    dmarc: dmarc ? (dm ? dmp : dms.length > 1 ? { p: "", multiple: true, rua: false, pct: 100 } : false) : null,
    dmarc_at: dm && dmarcAt !== domain ? dmarcAt : null,
    mta_sts: sts ? hasSts : null,
    mta_sts_mode: hasSts ? (stsText ? stsMode(stsText) || "unknown" : "unreadable") : null,
    mx_hosts: mxNames.slice(0, 10),
    mta_sts_uncovered: hasSts && stsText && mxNames.length ? stsUncovered(mxNames, stsPatterns).slice(0, 5) : null,
    ipv6: aaaa ? (Array.isArray(aaaa.Answer) && aaaa.Answer.some((x) => x && x.type === 28)) : null,
    hsts_preload_list: pre && typeof pre.status === "string" ? pre.status.slice(0, 20) : null,
    certs: certInfo,
    tls_rpt: rpt ? txts(rpt).some((s) => /^v=TLSRPTv1\b/i.test(s)) : null,
    https: secure && !cfFail(secure) ? secure.status > 0 : chain.https === true,
    https_unreadable: unreadable,
    redirect_https: plain ? chain.https === true : null,
    redirect_hops: plain && chain.https ? chain.hops : null,
    https_status: secure ? secure.status : null,
    https_location: next ? (nh ? "https://" + nh.toLowerCase() + "/" : "elsewhere") : null,
    hsts: hstsVal,
    hsts_host: hstsVal ? hstsHost : null,
    security_txt: sec && !cfFail(sec) ? /^\s*contact\s*:/im.test(secText) : null,
    security_txt_expires: secText ? secTxt(secText).expires : null,
    security_txt_expired: secText ? secTxt(secText).expired : null,
    spf_lookups: spfCount ? spfCount.lookups : null,
    dkim: mx && txt ? dkim.filter(Boolean) : null,
    ns: nsRec ? nsOf(nsRec) : null,
    routing: route,
    routing_error: routeWhy || null,
    server: server || null,
    edge: edgeOf({ server, cnames, asn: route ? route.asn : null }),
    dnssec_algs: dnskey ? dnskeyAlgs(dnskey) : null,
    https_rr: hrr ? httpsRR(hrr) : null,
    checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
  };
}

/** GET /api/pq/headers: Mozilla's HTTP Observatory alone, asked separately so a slow scan never holds up the other checks. */
export async function headersCheck(domain) {
  const obs = await observatory(domain).catch(() => { observatoryWhy = "threw"; return null; });
  return { domain, observatory: obs, observatory_error: obs ? null : observatoryWhy || "unknown", checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z") };
}
