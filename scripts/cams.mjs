// World cams layer, no AI model. Run: node scripts/cams.mjs   (behind a proxy: NODE_USE_ENV_PROXY=1; feeds.yml runs it daily)
// `--if-due` (feeds.yml) skips the run unless the list is 20 hours old. Reads each enabled source in config/cams-sources.json (agency traffic cameras published on purpose) into
// data/cams/cameras.json. The build turns it into site/data/cams.json (what the page draws: no image URLs) and
// site/data/cams-img.json (the Worker's lookup table). Visitors never contact a camera host: the cams Worker
// (workers/cams) fetches each image and serves it from cyberview.tools. A failing source keeps its old cameras, marked stale.
// Cameras are context, not cyber events, and are never counted as events.
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { DATA, ROOT, readJson, writeJson, nowIso, writeRunLog, readStatus } from "./lib/store.mjs";
import { get } from "./lib/net.mjs";

export const SOURCES = JSON.parse(readFileSync(join(ROOT, "config", "cams-sources.json"), "utf8")).sources;
export const ID_RE = /^[A-Za-z0-9._-]{1,60}$/;
export const MAX_CAMS = 20000;

const str = (s, n) => String(s == null ? "" : s).replace(/\\\//g, "/").replace(/[\u0000-\u001f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const badShape = () => Object.assign(new Error("unexpected shape"), { code: "bad_shape" });
const num = (v, lo, hi) => { const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v; return typeof n === "number" && isFinite(n) && n >= lo && n <= hi ? n : null; };

/** True when url is an https image URL on the source's allow-listed host and path. */
export function imgAllowed(url, srcDef) {
  if (!srcDef || !Array.isArray(srcDef.img_hosts)) return false;
  let u; try { u = new URL(String(url)); } catch { return false; }
  if (u.protocol !== "https:" || u.username || u.password || u.port || u.search || u.hash) return false;
  if (!srcDef.img_hosts.includes(u.hostname.toLowerCase())) return false;
  return srcDef.img_path ? new RegExp(srcDef.img_path).test(u.pathname) : true;
}

function cam(src, id, name, lat, lng, img) {
  const def = SOURCES[src];
  if (!ID_RE.test(id) || lat === null || lng === null || !imgAllowed(img, def)) return null;
  return { id, src, name: str(name, 120) || id, lat, lng, img, refresh_s: def.refresh_s || 300 };
}

/** TfL /Place/Type/JamCam -> cams (available ones only). */
export function parseTfl(d) {
  if (!Array.isArray(d)) throw badShape();
  return d.map((x) => {
    if (!x || typeof x !== "object" || !Array.isArray(x.additionalProperties)) return null;
    const p = {}; x.additionalProperties.forEach((a) => { if (a && typeof a.key === "string") p[a.key] = a.value; });
    if (String(p.available) !== "true") return null;
    const id = String(x.id || "").replace(/^JamCams_/, ""), view = str(p.view, 60);
    return cam("tfl", id, str(x.commonName, 80) + (view ? " · " + view : ""), num(x.lat, -90, 90), num(x.lon, -180, 180), p.imageUrl);
  }).filter(Boolean);
}

/** Caltrans cctvStatusDnn.json -> cams (in service only). */
export function parseCaltrans(d) {
  if (!d || !Array.isArray(d.data)) throw badShape();
  return d.data.map((r) => {
    const c = r && r.cctv; if (!c || String(c.inService) !== "true") return null;
    const loc = c.location || {}, st = (c.imageData && c.imageData.static) || {}, img = String(st.currentImageURL || "");
    const slug = (img.match(/\/([a-z0-9]+)\.jpg$/) || [])[1] || "", dist = String(loc.district || "").replace(/\D/g, "");
    if (!slug || !dist) return null;
    const out = cam("caltrans", `d${dist}-${slug}`, str(loc.locationName, 80) + (loc.nearbyPlace ? " · " + str(loc.nearbyPlace, 40) : ""),
      num(loc.latitude, -90, 90), num(loc.longitude, -180, 180), img);
    const f = num(st.currentImageUpdateFrequency, 1, 1440);           // minutes
    if (out && f) out.refresh_s = Math.max(60, f * 60);
    return out;
  }).filter(Boolean);
}

/** Fintraffic Digitraffic /api/weathercam/v1/stations (GeoJSON) -> one cam per gathering station: its first preset in collection. */
export function parseDigitraffic(d) {
  if (!d || !Array.isArray(d.features)) throw badShape();
  return d.features.map((f) => {
    const p = f && f.properties, g = f && f.geometry && Array.isArray(f.geometry.coordinates) ? f.geometry.coordinates : [];
    if (!p || p.collectionStatus !== "GATHERING" || !Array.isArray(p.presets)) return null;
    const pre = p.presets.find((x) => x && x.inCollection === true && /^C\d{7}$/.test(String(x.id)));
    if (!pre) return null;
    return cam("digitraffic", pre.id, str(p.name, 80).replace(/_/g, " "), num(g[1], -90, 90), num(g[0], -180, 180), `https://weathercam.digitraffic.fi/${pre.id}.jpg`);
  }).filter(Boolean);
}

const xmlText = (s) => String(s).replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&#39;|&apos;/g, "'").replace(/&amp;/g, "&");
/** Hong Kong Transport Department Traffic_Camera_Locations_En.xml -> cams. */
export function parseHkTd(x) {
  const t = String(x || "");
  if (!/<image-list[\s>]/.test(t)) throw badShape();
  const tag = (blk, n) => { const m = blk.match(new RegExp(`<${n}>([^<]*)</${n}>`)); return m ? xmlText(m[1]).trim() : ""; };
  return (t.match(/<image>[\s\S]*?<\/image>/g) || []).map((b) => {
    const key = tag(b, "key"), desc = tag(b, "description").replace(/\s*\[[^\]]*\]\s*$/, ""), dist = tag(b, "district");
    return cam("hktd", key, desc + (dist ? " · " + dist : ""), num(tag(b, "latitude"), -90, 90), num(tag(b, "longitude"), -180, 180), tag(b, "url"));
  }).filter(Boolean);
}

const PARSERS = { tfl: parseTfl, caltrans: parseCaltrans, digitraffic: parseDigitraffic, hktd: parseHkTd };
const PARSE_AS = { hktd: "text" };

/** A source's result (cams or an Error) against its previous cameras: an error keeps the old ones, marked not ok. */
export function mergeSource(oldItems, res) {
  if (res instanceof Error) return { ok: false, error: str(res.code || res.message, 60), items: Array.isArray(oldItems) ? oldItems : [] };
  return { ok: true, error: "", items: res };
}

/** data/cams/cameras.json -> { list for the page (no image URLs), img lookup for the Worker }. Everything checked again. */
export function cleanCamsForSite(d, sources = SOURCES) {
  const items = [], img = {}, attributions = {}, srcs = {}, seen = new Set();
  for (const c of (d && Array.isArray(d.items) ? d.items : [])) {
    if (items.length >= MAX_CAMS) break;
    if (!c || typeof c !== "object") continue;
    const def = sources[c.src];
    if (!def || !def.enabled || !ID_RE.test(String(c.id)) || !imgAllowed(c.img, def)) continue;
    const lat = num(c.lat, -90, 90), lng = num(c.lng, -180, 180), key = c.src + "/" + c.id;
    if (lat === null || lng === null || seen.has(key)) continue;
    seen.add(key);
    items.push({ id: c.id, src: c.src, name: str(c.name, 120) || c.id, lat, lng, refresh_s: num(c.refresh_s, 60, 86400) || 300 });
    (img[c.src] = img[c.src] || {})[c.id] = c.img;
  }
  for (const [k, def] of Object.entries(sources)) {
    if (!def.enabled) continue;
    attributions[k] = def.attribution;
    const s = (d && d.sources && d.sources[k]) || {};
    srcs[k] = { name: def.name, operator: def.operator, country: def.country, page: def.page, ok: s.ok === true, fetched_at: str(s.fetched_at, 30), count: items.filter((c) => c.src === k).length };
  }
  return { built_at: nowIso(), fetched_at: str(d && d.fetched_at, 30), sources: srcs, attributions, items, img };
}

/** True when the camera list is a day old (20 hours, so a daily run never slips a day), was never fetched, or an enabled source has never been fetched. */
export function camsDue(old, now = Date.now(), sources = SOURCES) {
  const t = Date.parse(old && old.fetched_at), had = (old && old.sources) || {};
  if (Object.keys(sources).some((k) => sources[k] && sources[k].enabled && !Object.prototype.hasOwnProperty.call(had, k))) return true; // a source added since the last fetch
  return !isFinite(t) || now - t >= 20 * 3600e3;
}

async function main() {
  const p = join(DATA, "cams", "cameras.json"), old = readJson(p, { items: [], sources: {} });
  if (process.argv.includes("--if-due") && !camsDue(old)) { console.log("cams: not due (list fetched " + old.fetched_at + ")"); return; }
  const log = { started_at: nowIso(), sources: {}, failed: [] }, items = [], sources = {};
  for (const [k, def] of Object.entries(SOURCES)) {
    if (!def.enabled) continue;
    let res;
    try {
      res = [];
      for (const u of def.urls) res.push(...PARSERS[def.parser](await get(u, { timeoutMs: 60000, as: PARSE_AS[def.parser] || "json" })));
      if (!res.length) throw Object.assign(new Error("empty"), { code: "empty" });
    } catch (e) { res = e; }
    const m = mergeSource((old.items || []).filter((c) => c && c.src === k), res);
    sources[k] = { ok: m.ok, error: m.error, fetched_at: m.ok ? nowIso() : str(old.sources && old.sources[k] && old.sources[k].fetched_at, 30), count: m.items.length };
    items.push(...m.items);
    log.sources[k] = m.items.length; if (!m.ok) log.failed.push(`${k}: ${m.error}`);
  }
  writeJson(p, { fetched_at: nowIso(), sources, items: items.slice(0, MAX_CAMS) });
  const st = readStatus(); st.last_cams_at = nowIso(); writeJson(join(DATA, "status.json"), st);
  log.finished_at = nowIso(); writeRunLog("cams", log);
  console.log(`cams: ${Object.entries(log.sources).map(([k, v]) => `${k} ${v}`).join(", ") || "nothing"}` + (log.failed.length ? `; failed: ${log.failed.join("; ")}` : ""));
  process.exit(items.length ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
