// CyberView post-quantum check (Cloudflare Worker route cyberview.tools/api/pq/*, owner 2026-12-05; the Tools page calls it).
// GET /api/pq/check?host=<hostname> asks Cloudflare Radar's post-quantum TLS test whether that host agrees a post-quantum
// key exchange (X25519MLKEM768) and answers { host, pq, kex, issues, checked_at }. Blind: nothing about the visitor is sent
// on or kept, no request is logged (observability is off in wrangler.toml); answers are cached at the edge by hostname
// for an hour so a popular site is not tested again and again. Only plain public hostnames (no IP address, port, path or
// user part); the Radar API token is the Worker secret RADAR_API_TOKEN (Account > Radar > Read), never in the repository.
export const RADAR = "https://api.cloudflare.com/client/v4/radar/post_quantum/tls/support";
const TTL = 3600;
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

/** Pure: Radar's answer -> what the page shows. Unknown or failed -> null. */
export function shape(host, body, now = new Date()) {
  if (!body || body.success !== true || !body.result || typeof body.result !== "object") return null;
  const r = body.result, bugs = r.bugs && typeof r.bugs === "object" ? r.bugs : {};
  const issues = ["hrrFailure", "splitClientHello", "unknownKeyshare"].filter((k) => bugs[k] === true);
  return { host, pq: r.pq === true, kex: typeof r.kexName === "string" ? r.kexName.slice(0, 60) : "", issues, checked_at: now.toISOString().replace(/\.\d+Z$/, "Z") };
}

const json = (status, obj, cache = "no-store") => new Response(JSON.stringify(obj), { status, headers: {
  "content-type": "application/json; charset=utf-8", "cache-control": cache, "x-content-type-options": "nosniff",
  "cross-origin-resource-policy": "same-origin", "referrer-policy": "no-referrer" } });

export default {
  async fetch(req, env, ctx) {
    if (req.method !== "GET") return json(405, { error: "method-not-allowed" });
    const url = new URL(req.url);
    if (url.pathname !== "/api/pq/check") return json(404, { error: "not-found" });
    const host = cleanHost(url.searchParams.get("host"));
    if (!host) return json(400, { error: "bad-host" });
    const token = env && env.RADAR_API_TOKEN;
    if (!token) return json(503, { error: "not-configured" });
    const cache = typeof caches !== "undefined" ? caches.default : null, key = new Request(url.origin + "/api/pq/check?host=" + encodeURIComponent(host));
    if (cache) { const hit = await cache.match(key); if (hit) return hit; }
    let body;
    const ac = new AbortController(), t = setTimeout(() => ac.abort(), TIMEOUT_MS);
    try {
      // a fresh request: only the hostname goes to Radar, nothing of the visitor
      const r = await fetch(RADAR + "?host=" + encodeURIComponent(host), { headers: { authorization: "Bearer " + token, accept: "application/json" }, signal: ac.signal });
      body = await r.json().catch(() => null);
      if (r.status === 429) return json(429, { error: "busy" });
    } catch { return json(502, { error: "unreachable" }); } finally { clearTimeout(t); }
    const out = shape(host, body);
    if (!out) return json(502, { error: "unreachable" });
    const res = json(200, out, `public, max-age=${TTL}`);
    if (cache && ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, res.clone()));
    return res;
  },
};
