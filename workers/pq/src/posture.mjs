// Domain security checks for the Post-quantum check app (owner, 2026-12-05): GET /api/pq/posture?domain=<domain>.
// Public facts only, read the way any browser or mail server would: DNS over HTTPS at Cloudflare's resolver (DNSSEC, CAA,
// MX, SPF, DMARC, MTA-STS, TLS-RPT) and one request each to http://<domain>/, https://<domain>/ and
// https://<domain>/.well-known/security.txt (HTTPS redirect, HSTS, security.txt). Answers raw facts; the page turns them into
// a checklist (site/pq-lib.js `posture`). Nothing of the visitor is sent on; no page body is kept beyond what is checked.
export const DOH = "https://cloudflare-dns.com/dns-query";
const TIMEOUT_MS = 8000;
const UA = "CyberView-pq/1.0 (+https://cyberview.tools/tool-pq.html)";

async function timed(url, init = {}) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), TIMEOUT_MS);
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
  return {
    domain,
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
    hsts_host: hstsVal ? hstsHost : null,
    security_txt: sec && !cfFail(sec) ? /^\s*contact\s*:/im.test(secText) : null,
    checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z"),
  };
}
