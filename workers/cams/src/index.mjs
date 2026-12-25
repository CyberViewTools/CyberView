// CyberView World cams image relay (Cloudflare Worker, route cyberview.tools/api/cams/*).
// The page asks for /api/cams/img/<src>/<id>; this Worker looks the id up in the site's own published table
// (https://cyberview.tools/data/cams-img.json, built from config/cams-sources.json by scripts/build.mjs), fetches that exact
// image itself and serves it from cyberview.tools. Camera operators never see the visitor: no cookie, referrer or IP is sent
// on, and a URL is never taken from the request. Only images on each source's allow-listed host and path, 2 MB at most.
// The allowlist is config/cams-sources.json itself, bundled at deploy (cams-worker.yml redeploys when that file changes), so a
// source added there is served like every other once it is enabled; a source that is not enabled is refused here too.
import cfg from "../../../config/cams-sources.json" with { type: "json" };

const PATH = /^\/api\/cams\/img\/([a-z0-9]{1,20})\/([A-Za-z0-9_-][A-Za-z0-9._-]{0,59})$/;
const MAX_BYTES = 2 * 1024 * 1024;
const TABLE_TTL_MS = 10 * 60e3;
const SOURCES = cfg.sources;
let table = null, tableAt = 0;

/** "/api/cams/img/<src>/<id>" -> { src, id }, anything else null (encoded slashes, dots-only ids and extra segments included). */
export function parsePath(pathname) {
  const m = PATH.exec(String(pathname));
  if (!m || /^\.+$/.test(m[2]) || m[2].includes("..")) return null;
  return { src: m[1], id: m[2] };
}

const anchored = (re) => typeof re === "string" && /^\^.+[^\\]\$$/.test(re);
// the same test as imgAllowed in scripts/cams.mjs (tests/unit/cams-worker.test.mjs holds the two to one answer): https, the
// source's own host and path, and no query string unless the source pins its exact shape (img_query, anchored like img_path)
function allowed(url, def) {
  let u; try { u = new URL(String(url)); } catch { return false; }
  if (u.protocol !== "https:" || u.username || u.password || u.port || u.hash) return false;
  if (!def || !def.enabled || !Array.isArray(def.img_hosts) || !def.img_hosts.includes(u.hostname.toLowerCase())) return false;
  if (def.img_query === undefined ? u.search !== "" : !(anchored(def.img_query) && anchored(def.img_path) && new RegExp(def.img_query).test(u.search.slice(1)))) return false;
  return def.img_path ? new RegExp(def.img_path).test(u.pathname) : true;
}
export const imgAllowedByWorker = (url, def) => allowed(url, def);

/** The listed image URL for src/id, checked against the source's allowlist again; null when not on the list. */
export function lookup(t, src, id) {
  const bySrc = t && t.img && Object.prototype.hasOwnProperty.call(t.img, src) ? t.img[src] : null;
  const url = bySrc && Object.prototype.hasOwnProperty.call(bySrc, id) ? bySrc[id] : null;
  return url && Object.prototype.hasOwnProperty.call(SOURCES, src) && allowed(url, SOURCES[src]) ? url : null;
}

/** The image format the first bytes show (JPEG, PNG, GIF, WebP), "" when they show none of them. */
export function imageType(buf) {
  const b = new Uint8Array(buf, 0, Math.min(12, buf.byteLength)), at = (i, ...v) => v.every((x, n) => b[i + n] === x);
  if (at(0, 0xff, 0xd8, 0xff)) return "image/jpeg";
  if (at(0, 0x89, 0x50, 0x4e, 0x47)) return "image/png";
  if (at(0, 0x47, 0x49, 0x46, 0x38)) return "image/gif";
  if (at(0, 0x52, 0x49, 0x46, 0x46) && at(8, 0x57, 0x45, 0x42, 0x50)) return "image/webp";
  return "";
}

async function getTable(site) {
  if (table && Date.now() - tableAt < TABLE_TTL_MS) return table;
  const r = await fetch(new Request(site + "/data/cams-img.json", { headers: { accept: "application/json" } }), { cf: { cacheTtl: 600 } });
  if (!r.ok) throw new Error("table " + r.status);
  table = await r.json(); tableAt = Date.now();
  return table;
}

const plain = (status, text) => new Response(text, { status, headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-store", "x-content-type-options": "nosniff" } });

export default {
  async fetch(req, env, ctx) {
    if (req.method !== "GET" && req.method !== "HEAD") return plain(405, "method not allowed");
    const p = parsePath(new URL(req.url).pathname);
    if (!p) return plain(404, "not found");
    const site = (env && env.SITE) || "https://cyberview.tools";
    const cache = typeof caches !== "undefined" ? caches.default : null, key = new Request(new URL(req.url).origin + "/api/cams/img/" + p.src + "/" + p.id);
    if (cache) { const hit = await cache.match(key); if (hit) return hit; }
    let url;
    try { url = lookup(await getTable(site), p.src, p.id); } catch { return plain(503, "camera list unavailable"); }
    if (!url) return plain(404, "not found");
    let up;
    try {
      // a fresh request: nothing of the visitor's (cookies, referrer, IP headers) is carried over
      up = await fetch(new Request(url, { method: "GET", redirect: "manual", headers: { accept: "image/*", "user-agent": "CyberView-cams/1.0 (+https://cyberview.tools)" } }), { cf: { cacheTtl: 60, cacheEverything: true } });
    } catch { return plain(502, "camera unavailable"); }
    const type = (up.headers.get("content-type") || "").toLowerCase().split(";")[0].trim();
    const len = Number(up.headers.get("content-length") || 0);
    if (up.status !== 200 || !/^image\/(jpeg|png|webp|gif)$/.test(type) || len > MAX_BYTES) return plain(502, "camera unavailable");
    const body = await up.arrayBuffer();
    if (body.byteLength > MAX_BYTES || body.byteLength === 0) return plain(502, "camera unavailable");
    // some operators label one image format as another (Toronto sends PNG data as image/jpeg): the label we send follows the data
    const res = new Response(req.method === "HEAD" ? null : body, { status: 200, headers: {
      "content-type": imageType(body) || type, "cache-control": "public, max-age=60", "x-content-type-options": "nosniff",
      "cross-origin-resource-policy": "same-origin", "referrer-policy": "no-referrer" } });
    if (cache && req.method === "GET" && ctx && ctx.waitUntil) ctx.waitUntil(cache.put(key, res.clone()));
    return res;
  },
};
