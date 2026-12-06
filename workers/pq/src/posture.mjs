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
    headers: { csp: pick("content-security-policy"), frame: pick("x-frame-options"), nosniff: pick("x-content-type-options"), referrer: pick("referrer-policy") },
  };
}

/** Ask the Mozilla HTTP Observatory, which reads a site's headers from its own scanners, for a fresh scan of `host`
    (it rescans at most once a minute) and return fromObservatory(...), or null. */
/** Why the last observatory() call gave nothing: a short code (never a message from the service), for the posture answer. */
export let observatoryWhy = "";
export async function observatory(host) {
  observatoryWhy = "";
  const post = await timed(OBSERVATORY + "scan?host=" + encodeURIComponent(host), { method: "POST", headers: { "user-agent": UA } }, 25000);
  if (!post) { observatoryWhy = "scan-no-answer"; return null; }
  if (!post.ok) { observatoryWhy = "scan-http-" + post.status; return null; }
  const sum = await post.json().catch(() => null);
  if (!sum) { observatoryWhy = "scan-not-json"; return null; }
  if (sum.error) { observatoryWhy = "scan-error-" + String(sum.error).replace(/[^a-z0-9-]/gi, "").slice(0, 30); return null; }
  const res = await timed(OBSERVATORY + "analyze?host=" + encodeURIComponent(host), { headers: { "user-agent": UA, accept: "application/json" } }, 20000);
  if (!res) { observatoryWhy = "analyze-no-answer"; return null; }
  if (!res.ok || !res.body) { observatoryWhy = "analyze-http-" + res.status; return null; }
  const reader = res.body.getReader(), dec = new TextDecoder();
  let text = "", n = 0;
  try { for (;;) { const { done, value } = await reader.read(); if (done) break; n += value.byteLength; text += dec.decode(value, { stream: true }); if (n > OBS_MAX_BYTES) { await reader.cancel(); break; } } } catch {}
  const tests = lastObject(text, "tests");
  if (!tests) { observatoryWhy = "analyze-no-tests-" + n; return null; }
  const scan = lastObject(text, "scan") || sum;
  return fromObservatory({ ...scan, grade: sum.grade ?? scan.grade, score: sum.score ?? scan.score, scanned_at: sum.scanned_at || scan.scanned_at }, tests, host);
}

/** Pure: a Strict-Transport-Security header -> { max_age, subdomains, preload } or null. */
export function hsts(h) {
  if (!h) return null;
  const m = /max-age\s*=\s*"?(\d+)/i.exec(h);
  return { max_age: m ? Math.min(Number(m[1]), 1e9) : 0, subdomains: /includesubdomains/i.test(h), preload: /preload/i.test(h) };
}

export async function posture(domain) {
  const [a, caa, mx, txt, dmarc, sts, rpt] = await Promise.all([
    dns(domain, "A", "&do=1"), dns(domain, "CAA"), dns(domain, "MX"), dns(domain, "TXT"),
    dns("_dmarc." + domain, "TXT"), dns("_mta-sts." + domain, "TXT"), dns("_smtp._tls." + domain, "TXT"),
  ]);
  const spf = txts(txt).find((s) => /^v=spf1\b/i.test(s)) || "";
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
  const obs = await observatory(domain).catch(() => { observatoryWhy = "threw"; return null; });
  const obsWhy = obs ? "" : observatoryWhy;
  if (unreadable && obs && obs.hsts !== undefined) { hstsVal = obs.hsts; hstsHost = obs.destination ? (/^https:\/\/([^/:?#]+)/i.exec(obs.destination) || [])[1] || domain : domain; }
  return {
    domain,
    observatory: obs,
    observatory_error: obsWhy || null,
    hsts_source: unreadable && obs && obs.hsts !== undefined ? "observatory" : (unreadable ? null : "cyberview"),
    dnssec: a ? a.AD === true : null,
    caa: caa ? caaIssuers(caa) : null,
    mx: mx ? (Array.isArray(mx.Answer) && mx.Answer.some((x) => x && x.type === 15 && !/^0\s+\.$/.test(String(x.data || "").trim()))) : null,
    null_mx: mx ? (Array.isArray(mx.Answer) && mx.Answer.some((x) => x && x.type === 15 && /^0\s+\.$/.test(String(x.data || "").trim()))) : null,
    spf: txt ? (spf ? { all: (/[~?+-]all\b/i.exec(spf) || [""])[0].toLowerCase() } : false) : null,
    dmarc: dmarc ? (dm ? { p: ((/\bp\s*=\s*(none|quarantine|reject)/i.exec(dm) || [])[1] || "").toLowerCase() } : false) : null,
    mta_sts: sts ? txts(sts).some((s) => /^v=STSv1\b/i.test(s)) : null,
    tls_rpt: rpt ? txts(rpt).some((s) => /^v=TLSRPTv1\b/i.test(s)) : null,
    https: secure && !cfFail(secure) ? secure.status > 0 : (plain && /^https:\/\//i.test(loc) ? true : false),
    https_unreadable: unreadable,
    redirect_https: plain ? (/^https:\/\//i.test(loc) && plain.status >= 300 && plain.status < 400) : null,
    https_status: secure ? secure.status : null,
    https_location: next ? (nh ? "https://" + nh.toLowerCase() + "/" : "elsewhere") : null,
    hsts: hstsVal,
    hsts_host: hstsVal ? hstsHost : (unreadable && obs && obs.destination ? (/^https:\/\/([^/:?#]+)/i.exec(obs.destination) || [])[1] || null : null),
    security_txt: sec && !cfFail(sec) ? /^\s*contact\s*:/im.test(secText) : null,
    checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
  };
}
