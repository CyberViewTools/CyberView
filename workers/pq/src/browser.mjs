// A real-browser look at a domain for the Post-quantum check (owner, 2026-12-06): GET /api/pq/browser?domain=<domain>.
// Cloudflare's URL Scanner loads https://<domain>/ in a real browser, the way a visitor does, so sites that refuse the Worker's
// own HTTPS request (amazon.com answers it with 525) are still read. From the scan this keeps only facts about the main page:
// the final address and redirects, its security headers, the TLS protocol, key exchange (post-quantum or not), cipher and
// certificate the browser saw, and how many cookies it set without Secure. Scans are Unlisted, so they are not published in
// the scanner's public feed. Needs the Worker secret URLSCAN_API_TOKEN (Account > URL Scanner > Edit) and the account id
// in [vars] CF_ACCOUNT_ID; without them it answers { error: "not-configured" }.
export const URLSCAN = (account) => "https://api.cloudflare.com/client/v4/accounts/" + account + "/urlscanner/v2/";
const POLL_MS = 5000;
const MAX_WAIT_MS = 50000;
const HEADERS = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy", "permissions-policy",
  "cross-origin-opener-policy", "server"];

/** Pure: headers object (any case, string or array values) -> { lower-case name: value } for the names above, values cut short. */
export function pickHeaders(h) {
  const out = {};
  if (!h || typeof h !== "object") return out;
  for (const [k, v] of Object.entries(h)) {
    const n = String(k).toLowerCase();
    if (HEADERS.includes(n)) out[n] = String(Array.isArray(v) ? v.join(", ") : v).slice(0, 300);
  }
  return out;
}

/** Pure: a URL Scanner result -> the facts the app uses, or null when the main page's response is not in it. */
export function fromScan(r, domain) {
  if (!r || typeof r !== "object") return null;
  const page = r.page || {}, reqs = r.data && Array.isArray(r.data.requests) ? r.data.requests : [];
  const finalUrl = typeof page.url === "string" ? page.url : "";
  const resp = (x) => (x && x.response && x.response.response) || (x && x.response) || null;
  // the main document: the request whose response URL is the final page address, else the first document answered
  let main = reqs.map(resp).find((x) => x && x.url === finalUrl) || reqs.map(resp).find((x) => x && x.mimeType === "text/html") || null;
  if (!main) return null;
  const sd = main.securityDetails || {};
  const host = (/^https?:\/\/([^/:?#]+)/i.exec(finalUrl) || [])[1] || "";
  const cookies = r.data && Array.isArray(r.data.cookies) ? r.data.cookies : [];
  const kex = String(sd.keyExchangeGroup || sd.keyExchange || "").slice(0, 40);
  const time = (t) => (Number.isFinite(t) ? new Date(t * 1000).toISOString().replace(/\.\d+Z$/, "Z") : null);
  const hdrs = pickHeaders(main.headers), st = Number.isFinite(main.status) ? main.status : null;
  // a bot challenge (amazon.com answers the scanner 202 with only a Server header) is not the real page: its headers say
  // nothing about the site, so they are not reported
  const challenged = st === 202 || st === 403 || st === 429 || st === 503 || Object.keys(hdrs).filter((k) => k !== "server").length === 0;
  // a certificate with no issuer is the scanner's own interception certificate, not the site's: its details are not reported
  const realCert = !!String(sd.issuer || "").trim();
  return {
    source: "Cloudflare URL Scanner",
    scanned_at: typeof (r.task && r.task.time) === "string" ? r.task.time.slice(0, 30) : null,
    final_url: finalUrl.slice(0, 300),
    final_host: host.toLowerCase(),
    on_domain: host.toLowerCase() === domain || host.toLowerCase().endsWith("." + domain),
    redirects: Array.isArray(page.history) ? page.history.length : null,
    status: st,
    challenged,
    headers: challenged ? {} : hdrs,
    tls: sd.protocol && realCert ? { protocol: String(sd.protocol).slice(0, 20), kex, pq: /MLKEM|Kyber/i.test(kex), cipher: String(sd.cipher || "").slice(0, 60),
      issuer: String(sd.issuer || "").slice(0, 80), valid_to: time(sd.validTo) } : null,
    cookies: { total: cookies.length, insecure: cookies.filter((c) => c && c.secure === false).length, no_httponly: cookies.filter((c) => c && c.httpOnly === false).length },
    malicious: r.verdicts && r.verdicts.overall ? r.verdicts.overall.malicious === true : null,
  };
}

/** Submit an Unlisted scan of https://<domain>/ and wait for it (polling), up to MAX_WAIT_MS. */
export async function browserScan(domain, env, sleep = (ms) => new Promise((ok) => setTimeout(ok, ms))) {
  const token = env && env.URLSCAN_API_TOKEN, account = env && env.CF_ACCOUNT_ID;
  if (!token || !/^[0-9a-f]{32}$/.test(String(account || ""))) return { domain, error: "not-configured" };
  const auth = { authorization: "Bearer " + token, "content-type": "application/json" };
  let sub;
  try {
    const r = await fetch(URLSCAN(account) + "scan", { method: "POST", headers: auth, body: JSON.stringify({ url: "https://" + domain + "/", visibility: "Unlisted" }) });
    if (!r.ok) return { domain, error: "submit-http-" + r.status };
    sub = await r.json();
  } catch { return { domain, error: "submit-failed" }; }
  const id = sub && (sub.uuid || (sub.result && sub.result.uuid));
  if (!/^[0-9a-f-]{36}$/i.test(String(id || ""))) return { domain, error: "no-scan-id" };
  for (let waited = 0; waited < MAX_WAIT_MS; waited += POLL_MS) {
    await sleep(POLL_MS);
    let r;
    try { r = await fetch(URLSCAN(account) + "result/" + id, { headers: auth }); } catch { continue; }
    if (r.status === 404) continue;
    if (!r.ok) return { domain, error: "result-http-" + r.status };
    const facts = fromScan(await r.json().catch(() => null), domain);
    return facts ? { domain, browser: facts } : { domain, error: "no-main-page" };
  }
  return { domain, error: "still-scanning" };
}
