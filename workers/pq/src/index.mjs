// CyberView post-quantum check (Cloudflare Worker route cyberview.tools/api/pq/*, owner 2026-12-05; the Post-quantum check
// app, site/tool-pq.html, calls it).
// GET /api/pq/check?host=<hostname>[&port=<n>][&fresh=1] asks Cloudflare Radar's post-quantum TLS test whether that host
// agrees a post-quantum key exchange (X25519MLKEM768) and answers { host, port, pq, kex, issues, checked_at }. A name with no
// address in DNS answers { host, port, exists: false } without calling Radar (DNS over HTTPS at Cloudflare's resolver).
// Radar's `pq` flag covers X25519MLKEM768 only; `shape` also counts the other post-quantum groups by their code (PQ_GROUPS)
// and marks an obsolete Kyber draft (`draft`). GET /api/pq/probe?host=&port= is CyberView's own handshake test
// (src/probe.mjs): which TLS version, which group the server picks when offered both kinds, whether it supports any
// post-quantum group at all, and on port 22 which SSH key exchanges it offers.
// Blind: nothing about the visitor is sent on or kept, no request is logged (observability is off in wrangler.toml); answers
// are cached at the edge by host and port for an hour so a popular site is not tested again and again; `fresh=1` (the app's
// Retest) skips a cached answer older than five minutes. Only plain public hostnames (no IP address, path or user part) and
// the ports in PORTS; the Radar API token is the Worker secret RADAR_API_TOKEN (Account > Radar > Read), never in the repository.
export const RADAR = "https://api.cloudflare.com/client/v4/radar/post_quantum/tls/support";
export const DOH = "https://cloudflare-dns.com/dns-query";
/** HTTPS, alternative HTTPS and admin panels, DNS over TLS, IMAP and POP3 over TLS, SMTP submission over TLS, and the
 *  SSL VPN portals' usual ports (10443 is Fortinet's default; 4443 is common for others). */
export const PORTS = [443, 8443, 853, 993, 995, 465, 10443, 4443];
import { discover } from "./discover.mjs";
import { posture, headersCheck } from "./posture.mjs";
import { browserScan } from "./browser.mjs";
import { tlsProbe, sshProbe, certProbe, socketOpener, starttlsOpener, STARTTLS } from "./probe.mjs";
/** Ports CyberView's own handshake test (/api/pq/probe) may open: the TLS ports above, 22 for SSH, and the STARTTLS mail
 *  ports (587 submission, 143 IMAP, 110 POP3), which Radar's test cannot reach. */
export const PROBE_PORTS = [...PORTS, 22, ...Object.keys(STARTTLS).map(Number)];
const TTL = 3600;
const FRESH_FLOOR_MS = 5 * 60e3;
const TIMEOUT_MS = 20000;
const BLOCKED_SUFFIX = /(^|\.)(localhost|local|internal|intranet|lan|home|corp|test|example|invalid|onion|arpa)$/;

/** Pure: a visitor's text -> a lowercase public hostname, or null. Takes "https://Example.com/x" as example.com. */
export function cleanHost(input) {
  let s = String(input == null ? "" : input).trim().toLowerCase();
  if (!s || s.length > 300) return null;
  if (/^[a-z][a-z0-9+.-]*:\/\//.test(s)) { try { const u = new URL(s); if (u.username || u.password || u.port) return null; s = u.hostname; } catch { return null; } }
  else s = s.split(/[/?#]/)[0];
  s = s.replace(/\.$/, "");
  if (s.length > 253 || !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(s)) return null;
  if (BLOCKED_SUFFIX.test(s)) return null;
  return s;
}

/** Pure: the port to test: one of PORTS, 443 when not given, null for anything else. */
export function cleanPort(v) {
  if (v == null || v === "") return 443;
  const n = Number(v);
  return PORTS.includes(n) ? n : null;
}

/** Pure: why Radar could not test a host, as a short code the page can explain: refused (nothing listening), timeout,
 *  tls (no TLS 1.3 handshake), dns, or "" when unknown. Radar's own message is never passed on. */
export function reasonOf(body) {
  const msg = String((body && Array.isArray(body.errors) && body.errors[0] && body.errors[0].message) || (body && body.result && body.result.error) || "").toLowerCase();
  if (!msg) return "";
  if (/refused|reset|unreachable|no route|connect(ion)? (failed|error)/.test(msg)) return "refused";
  if (/time ?out|timed out|deadline/.test(msg)) return "timeout";
  if (/handshake|tls|ssl|protocol|version|alert|certificate/.test(msg)) return "tls";
  if (/dns|resolve|lookup|no such host|nxdomain/.test(msg)) return "dns";
  return "";
}

/** TLS named groups (IANA "TLS Supported Groups") that are post-quantum. Radar's own `pq` flag is true only for
 *  X25519MLKEM768, so a server that negotiates another hybrid (SecP256r1MLKEM768, SecP384r1MLKEM1024) or pure ML-KEM
 *  would otherwise be reported as not post-quantum. The Kyber drafts are post-quantum but obsolete: current browsers no
 *  longer offer them, so a server that only has a draft gets classical connections from them. */
export const PQ_GROUPS = Object.freeze({
  0x11eb: "SecP256r1MLKEM768", 0x11ec: "X25519MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
  0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
  0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
});
export const DRAFT_GROUPS = Object.freeze([0x6399, 0x639a]);
/** Pure: is a negotiated group (CurveID number or name) post-quantum? -> { pq, draft } */
export function pqGroup(id, name) {
  const n = Number(id), nm = String(name || "");
  const known = Number.isInteger(n) && Object.prototype.hasOwnProperty.call(PQ_GROUPS, n);
  const pq = known || /MLKEM|ML-KEM|Kyber/i.test(nm);
  return { pq, draft: pq && ((known && DRAFT_GROUPS.includes(n)) || /Kyber/i.test(nm)) };
}

/** Pure: Radar's answer -> what the page shows. Unknown or failed -> null. */
export function shape(host, body, now = new Date(), port = 443) {
  if (!body || body.success !== true || !body.result || typeof body.result !== "object") return null;
  const r = body.result, bugs = r.bugs && typeof r.bugs === "object" ? r.bugs : {};
  const issues = ["hrrFailure", "splitClientHello", "unknownKeyshare"].filter((k) => bugs[k] === true);
  const kex = typeof r.kexName === "string" ? r.kexName.replace(/[^\w.-]/g, "").slice(0, 60) : "";
  const g = pqGroup(r.kex, kex);
  const out = { host, port, pq: r.pq === true || g.pq, kex: kex || (PQ_GROUPS[Number(r.kex)] || ""), issues, checked_at: now.toISOString().replace(/\.\d+Z$/, "Z") };
  if (g.draft) out.draft = true;
  return out;
}

/** Pure: a DNS-over-HTTPS JSON answer -> true (has an address), false (no such name, or no address), null (unknown). */
export function hasAddress(doh) {
  if (!doh || typeof doh.Status !== "number") return null;
  if (doh.Status === 3) return false;
  if (doh.Status !== 0) return null;
  return Array.isArray(doh.Answer) && doh.Answer.some((a) => a && (a.type === 1 || a.type === 28));
}

async function dnsq(name, type) {
  const r = await fetch(DOH + "?name=" + encodeURIComponent(name) + "&type=" + type, { headers: { accept: "application/dns-json" } });
  return r.ok ? r.json().catch(() => null) : null;
}

async function resolves(host) {
  const one = async (type) => {
    const r = await fetch(DOH + "?name=" + encodeURIComponent(host) + "&type=" + type, { headers: { accept: "application/dns-json" } });
    return r.ok ? hasAddress(await r.json().catch(() => null)) : null;
  };
  try {
    const a = await one("A");
    if (a) return true;
    const aaaa = await one("AAAA");
    if (aaaa) return true;
    return a === false || aaaa === false ? false : null;
  } catch { return null; }
}

const json = (status, obj, cache = "no-store") => new Response(JSON.stringify(obj), { status, headers: {
  "content-type": "application/json; charset=utf-8", "cache-control": cache, "x-content-type-options": "nosniff",
  "cross-origin-resource-policy": "same-origin", "referrer-policy": "no-referrer" } });

/** /api/pq/names (certificate-log discovery) and /api/pq/posture (domain security facts): a public domain only, cached
 *  a day (names) or an hour (posture) at the edge by domain. Neither needs the Radar token. */
export const ANSWER_V = 16;
async function domainRoute(url, ctx, env) {
  const domain = cleanHost(url.searchParams.get("domain"));
  if (!domain) return json(400, { error: "bad-host" });
  const names = url.pathname === "/api/pq/names", heads = url.pathname === "/api/pq/headers", brow = url.pathname === "/api/pq/browser", ttl = names ? 86400 : 3600;
  const cache = typeof caches !== "undefined" ? caches.default : null;
  // ANSWER_V: raise it whenever discover.mjs or posture.mjs change what they answer, so cached answers of the old shape are not served
  const key = new Request(url.origin + url.pathname + "?domain=" + encodeURIComponent(domain) + "&v=" + ANSWER_V);
  if (cache) { const hit = await cache.match(key); if (hit) return hit; }
  let out;
  try { out = names ? await discover(domain, resolves, dnsq) : heads ? await headersCheck(domain) : brow ? await browserScan(domain, env) : await posture(domain, env && env.RADAR_API_TOKEN); } catch { return json(502, { error: "unreachable" }); }
  // a names answer missing a log (crt.sh is often slow) is kept an hour, not a day, so the next check can get both
  // an answer missing a source that is often slow (crt.sh, the Observatory, RIPEstat) is kept a short time, so the next check retries it
  const partial = names ? !/ and /.test(out.source || "") : !!(out.observatory_error || out.routing_error || out.error);
  if (brow && out.error === "still-scanning") return json(200, out, "no-store");     // ask again shortly; never cache a scan in progress   // headers: an error is retried after 5 min
  const res = json(200, out, `public, max-age=${partial ? (names ? 3600 : 300) : ttl}`);
  if (cache && ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, res.clone()));
  return res;
}

/** How the probe opens a TCP connection: Cloudflare's connect() in the Worker; the unit tests set their own. */
let opener = null;
export function setOpener(fn) { opener = fn; }
async function getOpener() {
  if (opener) return opener;
  try { const m = await import("./sockets.mjs"); return socketOpener(m.connect); } catch { return null; }
}

/** GET /api/pq/probe?host=<name>[&port=<n>][&fresh=1]: CyberView's own handshake test (src/probe.mjs), cached an hour. */
/** CyberView's own test from outside Cloudflare (services/pq-probe on Google Cloud Run): asked only when this Worker could not
 *  open the connection itself (Cloudflare does not let Workers connect to its own addresses, so every site on its network
 *  fails here). Worker secrets PQ_PROBE_URL (https://...run.app) and PQ_PROBE_KEY; without them nothing changes. Only the
 *  hostname and port are sent. -> the service's answer, or null. */
export async function outsideProbe(env, host, port, withCert, fetcher = fetch) {
  const base = env && typeof env.PQ_PROBE_URL === "string" ? env.PQ_PROBE_URL.replace(/\/+$/, "") : "", key = env && env.PQ_PROBE_KEY;
  if (!/^https:\/\/[a-z0-9.-]+$/i.test(base) || !key) return null;
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), 55000);
  try {
    const r = await fetcher(base + "/probe?host=" + encodeURIComponent(host) + "&port=" + port + (withCert ? "&cert=1" : ""), { headers: { authorization: "Bearer " + key, accept: "application/json" }, signal: ac.signal });
    if (!r.ok) return null;
    const b = await r.json().catch(() => null);
    if (!b || typeof b !== "object" || b.host !== host || b.port !== port) return null;
    return b;
  } catch { return null; } finally { clearTimeout(t); }
}
const OUTSIDE_WHEN = /^(blocked|connect)$/;

async function probeRoute(url, ctx, env) {
  const host = cleanHost(url.searchParams.get("host"));
  if (!host) return json(400, { error: "bad-host" });
  const raw = url.searchParams.get("port"), port = raw == null || raw === "" ? 443 : Number(raw);
  if (!PROBE_PORTS.includes(port)) return json(400, { error: "bad-port" });
  const cache = typeof caches !== "undefined" ? caches.default : null;
  const withCert = url.searchParams.get("cert") === "1" && port !== 22;
  const key = new Request(url.origin + "/api/pq/probe?host=" + encodeURIComponent(host) + "&port=" + port + (withCert ? "&cert=1" : "") + "&v=" + ANSWER_V);
  if (cache) {
    const hit = await cache.match(key);
    if (hit) {
      if (url.searchParams.get("fresh") !== "1") return hit;
      const at = Date.parse((await hit.clone().json().catch(() => ({}))).checked_at || 0);
      if (isFinite(at) && Date.now() - at < FRESH_FLOOR_MS) return hit;
    }
  }
  const now = () => new Date().toISOString().replace(/\.\d+Z$/, "Z");
  if ((await resolves(host)) === false) return json(200, { host, port, exists: false, checked_at: now() }, "public, max-age=600");
  const open = await getOpener();
  if (!open) return json(503, { error: "not-configured" });
  let out;
  const opener = STARTTLS[port] ? starttlsOpener(open, STARTTLS[port]) : open;
  try { out = port === 22 ? await sshProbe(host, open) : await tlsProbe(host, port, opener); } catch { out = { error: "failed" }; }
  // the served certificate (a TLS 1.2-only hello, in the clear), asked for the main name only
  let cert = null;
  if (withCert && out && !/^(blocked|connect|no-starttls)$/.test(String(out.error || ""))) { try { cert = await certProbe(host, port, opener); } catch { cert = { error: "failed" }; } }
  const body = port === 22 ? { host, port, ssh: out && !out.error ? out : null, error: out && out.error ? String(out.error).slice(0, 20) : null, checked_at: now() }
    : { host, port, starttls: STARTTLS[port] || null, tls: out && !out.error ? out : null, error: out && out.error ? String(out.error).slice(0, 20) : null, ...(withCert ? { cert } : {}), checked_at: now() };
  // the Worker could not connect (a site on Cloudflare's network, usually): ask the copy outside Cloudflare
  let final = body;
  if (OUTSIDE_WHEN.test(String(body.error || ""))) {
    const o = await outsideProbe(env, host, port, withCert);
    if (o && !OUTSIDE_WHEN.test(String(o.error || ""))) {
      final = port === 22 ? { host, port, ssh: o.ssh && typeof o.ssh === "object" ? o.ssh : null, error: o.error ? String(o.error).slice(0, 20) : null, via: "outside", checked_at: now() }
        : { host, port, starttls: STARTTLS[port] || null, tls: o.tls && typeof o.tls === "object" ? o.tls : null, error: o.error ? String(o.error).slice(0, 20) : null, ...(withCert ? { cert: o.cert && typeof o.cert === "object" ? o.cert : null } : {}), via: "outside", checked_at: now() };
    }
  }
  // a socket the runtime refused (Cloudflare's own addresses) or a timeout is kept briefly, an answer an hour
  const res = json(200, final, `public, max-age=${final.error ? 300 : TTL}`);
  if (cache && ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, res.clone()));
  return res;
}

export default {
  async fetch(req, env, ctx) {
    if (req.method !== "GET") return json(405, { error: "method-not-allowed" });
    const url = new URL(req.url);
    if (url.pathname === "/api/pq/probe") return probeRoute(url, ctx, env);
    if (url.pathname === "/api/pq/names" || url.pathname === "/api/pq/posture" || url.pathname === "/api/pq/headers" || url.pathname === "/api/pq/browser") return domainRoute(url, ctx, env);
    if (url.pathname !== "/api/pq/check") return json(404, { error: "not-found" });
    const host = cleanHost(url.searchParams.get("host"));
    if (!host) return json(400, { error: "bad-host" });
    const port = cleanPort(url.searchParams.get("port"));
    if (port == null) return json(400, { error: "bad-port" });
    const token = env && env.RADAR_API_TOKEN;
    if (!token) return json(503, { error: "not-configured" });
    const cache = typeof caches !== "undefined" ? caches.default : null;
    const key = new Request(url.origin + "/api/pq/check?host=" + encodeURIComponent(host) + "&port=" + port);
    if (cache) {
      const hit = await cache.match(key);
      if (hit) {
        if (url.searchParams.get("fresh") !== "1") return hit;
        const at = Date.parse((await hit.clone().json().catch(() => ({}))).checked_at || 0);
        if (isFinite(at) && Date.now() - at < FRESH_FLOOR_MS) return hit;     // a retest within five minutes gets the same answer
      }
    }
    // a name with no address is answered without spending a Radar test
    if ((await resolves(host)) === false) {
      const res = json(200, { host, port, exists: false, checked_at: new Date().toISOString().replace(/\.\d+Z$/, "Z") }, "public, max-age=600");
      if (cache && ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, res.clone()));
      return res;
    }
    let body;
    const ac = new AbortController(), t = setTimeout(() => ac.abort(), TIMEOUT_MS);
    try {
      // a fresh request: only the hostname and port go to Radar, nothing of the visitor
      const target = port === 443 ? host : host + ":" + port;
      const r = await fetch(RADAR + "?host=" + encodeURIComponent(target), { headers: { authorization: "Bearer " + token, accept: "application/json" }, signal: ac.signal });
      body = await r.json().catch(() => null);
      if (r.status === 429) return json(429, { error: "busy" });
    } catch { return json(502, { error: "unreachable" }); } finally { clearTimeout(t); }
    const out = shape(host, body, new Date(), port);
    if (!out) return json(502, { error: "unreachable", reason: reasonOf(body) });
    const res = json(200, out, `public, max-age=${TTL}`);
    if (cache && ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, res.clone()));
    return res;
  },
};
