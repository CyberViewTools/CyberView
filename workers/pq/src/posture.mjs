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

/** Pure: Cert Spotter issuances (unexpired certificates naming the domain) -> { count, newest_not_after, soonest_not_after, issuers }. */
export function certsOf(list, now = Date.now()) {
  const live = (Array.isArray(list) ? list : []).map((c) => ({ end: Date.parse(c && c.not_after), iss: c && c.issuer ? String(c.issuer.friendly_name || c.issuer.name || "").replace(/[^\w .,&()'-]/g, "").slice(0, 60) : "" }))
    .filter((c) => Number.isFinite(c.end) && c.end > now);
  if (!live.length) return { count: 0, newest_not_after: null, soonest_not_after: null, issuers: [] };
  const ends = live.map((c) => c.end).sort((x, y) => x - y), iso = (t) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z");
  return { count: live.length, newest_not_after: iso(ends[ends.length - 1]), soonest_not_after: iso(ends[0]), issuers: [...new Set(live.map((c) => c.iss).filter(Boolean))].slice(0, 5) };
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

export async function posture(domain, radarToken = "") {
  const [a, caa, mx, txt, dmarc, sts, rpt] = await Promise.all([
    dns(domain, "A", "&do=1"), dns(domain, "CAA"), dns(domain, "MX"), dns(domain, "TXT"),
    dns("_dmarc." + domain, "TXT"), dns("_mta-sts." + domain, "TXT"), dns("_smtp._tls." + domain, "TXT"),
  ]);
  const hasSts = !!sts && txts(sts).some((s) => /^v=STSv1\b/i.test(s));
  const [aaaa, stsFile, preload, certs] = await Promise.all([
    dns(domain, "AAAA"),
    hasSts ? timed("https://mta-sts." + domain + "/.well-known/mta-sts.txt", { headers: { "user-agent": UA } }) : null,
    timed(HSTSPRELOAD + "?domain=" + encodeURIComponent(domain), { headers: { "user-agent": UA, accept: "application/json" } }),
    timed(CERTSPOTTER_ISS + "?domain=" + encodeURIComponent(domain) + "&match_wildcards=true&expand=issuer", { headers: { "user-agent": UA, accept: "application/json" } }, 12000),
  ]);
  const stsText = stsFile && stsFile.ok ? (await stsFile.text().catch(() => "")).slice(0, 5000) : "";
  const pre = preload && preload.ok ? await preload.json().catch(() => null) : null;
  const certList = certs && certs.ok ? await certs.json().catch(() => null) : null;
  const spf = txts(txt).find((s) => /^v=spf1\b/i.test(s)) || "";
  const ip = a && Array.isArray(a.Answer) ? String((a.Answer.find((x) => x && x.type === 1) || {}).data || "") : "";
  const [nsRec, spfCount, dkim, route] = await Promise.all([
    dns(domain, "NS"),
    spf ? spfLookups(spf, async (d) => txts(await dns(d, "TXT"))) : null,
    Promise.all(DKIM_SELECTORS.map(async (sel) => (txts(await dns(sel + "._domainkey." + domain, "TXT")).some((x) => /(^|;)\s*(v=DKIM1|p=)/i.test(x)) ? sel : ""))),
    routing(ip, radarToken).catch(() => { routingWhy = "threw"; return null; }),
  ]);
  const routeWhy = route ? "" : routingWhy;
  const dm = txts(dmarc).find((s) => /^v=DMARC1\b/i.test(s)) || "";
  const [plain, secure, sec] = await Promise.all([
    timed("http://" + domain + "/", { method: "GET", redirect: "manual", headers: { "user-agent": UA } }),
    timed("https://" + domain + "/", { method: "GET", redirect: "manual", headers: { "user-agent": UA } }),
    timed("https://" + domain + "/.well-known/security.txt", { method: "GET", redirect: "follow", headers: { "user-agent": UA } }),
  ]);
  const loc = plain ? String(plain.headers.get("location") || "") : "";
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
  for (const r of [plain, secure]) { try { if (r && r.body) await r.body.cancel(); } catch {} }
  // When CyberView's checker could not complete HTTPS with the site, ask a second, independent reader (Mozilla's HTTP
  // Observatory) and say whose answer it is. Its grade is also shown for every domain it can scan.
  return {
    domain,
    hsts_source: unreadable ? null : "cyberview",
    dnssec: a ? a.AD === true : null,
    caa: caa ? caaIssuers(caa) : null,
    mx: mx ? (Array.isArray(mx.Answer) && mx.Answer.some((x) => x && x.type === 15 && !/^0\s+\.$/.test(String(x.data || "").trim()))) : null,
    null_mx: mx ? (Array.isArray(mx.Answer) && mx.Answer.some((x) => x && x.type === 15 && /^0\s+\.$/.test(String(x.data || "").trim()))) : null,
    spf: txt ? (spf ? { all: (/[~?+-]all\b/i.exec(spf) || [""])[0].toLowerCase() } : false) : null,
    dmarc: dmarc ? (dm ? dmarcOf(dm) : false) : null,
    mta_sts: sts ? hasSts : null,
    mta_sts_mode: hasSts ? (stsText ? stsMode(stsText) || "unknown" : "unreadable") : null,
    ipv6: aaaa ? (Array.isArray(aaaa.Answer) && aaaa.Answer.some((x) => x && x.type === 28)) : null,
    hsts_preload_list: pre && typeof pre.status === "string" ? pre.status.slice(0, 20) : null,
    certs: certList ? certsOf(certList) : null,
    tls_rpt: rpt ? txts(rpt).some((s) => /^v=TLSRPTv1\b/i.test(s)) : null,
    https: secure && !cfFail(secure) ? secure.status > 0 : (plain && /^https:\/\//i.test(loc) ? true : false),
    https_unreadable: unreadable,
    redirect_https: plain ? (/^https:\/\//i.test(loc) && plain.status >= 300 && plain.status < 400) : null,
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
    checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
  };
}

/** GET /api/pq/headers: Mozilla's HTTP Observatory alone, asked separately so a slow scan never holds up the other checks. */
export async function headersCheck(domain) {
  const obs = await observatory(domain).catch(() => { observatoryWhy = "threw"; return null; });
  return { domain, observatory: obs, observatory_error: obs ? null : observatoryWhy || "unknown", checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z") };
}
