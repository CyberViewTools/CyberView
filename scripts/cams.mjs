// World cams layer, no AI model. Run: node scripts/cams.mjs   (behind a proxy: NODE_USE_ENV_PROXY=1; feeds.yml runs it daily)
// `--if-due` (feeds.yml) skips the run unless the list is 20 hours old. Reads each enabled source in config/cams-sources.json (agency traffic cameras published on purpose) into
// data/cams/cameras.json. The build turns it into site/data/cams.json (what the page draws: no image URLs) and
// site/data/cams-img.json (the Worker's lookup table). Visitors never contact a camera host: the cams Worker
// (workers/cams) fetches each image and serves it from cyberview.tools. A failing source keeps its old cameras, marked stale.
// Cameras are context, not cyber events, and are never counted as events.
// Sources are either one of the four first parsers (tfl, caltrans, digitraffic, hktd) or a format reader (FORMATS: arcgis,
// geojson, json, csv, kml, datex) with the source's own field map in config ("map"), so a new source that publishes one of
// those formats is a config entry and a fixture, not a new parser.
import { join } from "node:path";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { DATA, ROOT, readJson, writeJson, nowIso, writeRunLog, readStatus } from "./lib/store.mjs";
import { get } from "./lib/net.mjs";
import { defaultGate } from "./lib/robots.mjs";

export const SOURCES = JSON.parse(readFileSync(join(ROOT, "config", "cams-sources.json"), "utf8")).sources;
export const ID_RE = /^[A-Za-z0-9._-]{1,60}$/;
// The whole list (the page's file is about 135 bytes a camera, 27 compressed: 20,000 is about 2.7 MB, 550 KB on the wire, which
// a phone still loads, fetched only when the Cams view is opened; the page clusters them, see drawCams in site/app.js). One source never takes more than
// MAX_PER_SOURCE (its config "max" overrides it); past MAX_CAMS every source is cut to the same ceiling (capShares), so the
// largest give way first and no source is dropped whole. A cut is recorded (sources[k].cut) and shown on the page.
export const MAX_CAMS = 20000;
export const MAX_PER_SOURCE = 5000;

const str = (s, n) => String(s == null ? "" : s).replace(/\\\//g, "/").replace(/[\u0000-\u001f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const badShape = () => Object.assign(new Error("unexpected shape"), { code: "bad_shape" });
const num = (v, lo, hi) => { const n = typeof v === "string" && v.trim() !== "" ? Number(v) : v; return typeof n === "number" && isFinite(n) && n >= lo && n <= hi ? n : null; };

const anchored = (re) => typeof re === "string" && /^\^.+[^\\]\$$/.test(re);
/** True when url is an https image URL on the source's allow-listed host and path. A query string is refused unless the
 *  source pins its exact shape: img_query and img_path both present and anchored at both ends; such a source's query (empty
 *  included) must match img_query, so "^(v=[0-9]{1,9})?$" makes it optional and "^action=get&id=...$" requires it.
 *  workers/cams checks the same (tests/unit/cams-worker.test.mjs holds the two to one answer). */
export function imgAllowed(url, srcDef) {
  if (!srcDef || !Array.isArray(srcDef.img_hosts)) return false;
  let u; try { u = new URL(String(url)); } catch { return false; }
  if (u.protocol !== "https:" || u.username || u.password || u.port || u.hash) return false;
  if (!srcDef.img_hosts.includes(u.hostname.toLowerCase())) return false;
  if (srcDef.img_query === undefined ? u.search !== "" : !(anchored(srcDef.img_query) && anchored(srcDef.img_path) && new RegExp(srcDef.img_query).test(u.search.slice(1)))) return false;
  return srcDef.img_path ? new RegExp(srcDef.img_path).test(u.pathname) : true;
}

function cam(src, id, name, lat, lng, img, def = SOURCES[src]) {
  img = String(img == null ? "" : img).trim();
  if (!ID_RE.test(id) || /^\.|\.\./.test(id) || lat === null || lng === null || !imgAllowed(img, def)) return null;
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

/* ---------- format readers: a reply -> flat records; the source's field map (config "map") turns records into cams ---------- */
const own = (o, k) => o != null && typeof o === "object" && Object.prototype.hasOwnProperty.call(o, k);
/** rec[path] when the record has that very key (ArcGIS and DATEX names can hold dots), else rec.a.b.0 walked through own
 *  properties only. */
export function pick(rec, path) {
  if (own(rec, path)) return rec[path];
  let v = rec;
  for (const k of String(path).split(".")) { if (!own(v, k)) return undefined; v = v[k]; }
  return v;
}
/** One mapped value. spec is a field ("camName"), a template ("{smallDir}{camId}_newest.jpg", empty when a part is missing)
 *  or { f, re }: the capture groups of re in field f, joined by "-". Values are read as text, 2,000 characters at most. */
export function val(rec, spec) {
  if (spec && typeof spec === "object") {
    const m = new RegExp(spec.re).exec(String(val(rec, spec.f)).slice(0, 2000));
    return m ? m.slice(1).filter((x) => x != null && x !== "").join("-") : "";
  }
  if (typeof spec !== "string" || !spec) return "";
  if (spec.includes("{")) {
    let miss = false;
    const out = spec.replace(/\{([^{}]+)\}/g, (_, k) => { const v = pick(rec, k); if (v == null || v === "") miss = true; return v == null ? "" : String(v); });
    return miss ? "" : out;
  }
  const v = pick(rec, spec);
  return v == null || typeof v === "object" ? "" : v;
}
/** Records -> cams by the source's map: { id, name: [..], lat, lng, img, keep: { field: [allowed values] }, fresh: { f, days },
 *  refresh_min }. lat and lng default to the point the format reader found ("@lat", "@lng"). Dropped: a record its "keep"
 *  rule refuses, one whose newest image (fresh.f, a time) is older than fresh.days, no coordinates (or 0,0), an image that is
 *  not on the source's allowlist (video pages, other hosts, plain http), a repeated id. */
export function mapRecords(src, recs, def = SOURCES[src], now = Date.now()) {
  const m = (def && def.map) || {}, out = [], seen = new Set();
  for (const r of Array.isArray(recs) ? recs : []) {
    if (!r || typeof r !== "object") continue;
    if (m.keep && !Object.entries(m.keep).every(([k, ok]) => Array.isArray(ok) && ok.map(String).includes(String(pick(r, k))))) continue;
    if (m.fresh) { const t = Date.parse(val(r, m.fresh.f)); if (!isFinite(t) || now - t > (num(m.fresh.days, 1, 3650) || 30) * 864e5) continue; }
    const id = String(val(r, m.id)).trim().replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^[-.]+|[-.]+$/g, "");
    const lat = num(val(r, m.lat || "@lat"), -90, 90), lng = num(val(r, m.lng || "@lng"), -180, 180);
    if (!id || seen.has(id) || (lat === 0 && lng === 0)) continue;
    const parts = []; for (const n of [].concat(m.name || [])) { const t = str(val(r, n), 80); if (t && !parts.includes(t)) parts.push(t); }
    const c = cam(src, id, parts.join(" · "), lat, lng, val(r, m.img), def);
    if (!c) continue;
    const f = m.refresh_min ? num(val(r, m.refresh_min), 1, 1440) : null;                // minutes, where the source states it
    if (f) c.refresh_s = Math.max(60, Math.round(f * 60));
    seen.add(id); out.push(c);
  }
  return out;
}

/** CSV text -> rows of cells (quoted cells, doubled quotes, line breaks inside quotes, a leading byte-order mark). */
export function csvRows(text) {
  const rows = [], s = String(text == null ? "" : text).replace(/^\uFEFF/, ""); let row = [], f = "", q = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) { if (ch === '"') { if (s[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += ch; continue; }
    if (ch === '"' && f === "") q = true;
    else if (ch === ",") { row.push(f); f = ""; }
    else if (ch === "\n" || ch === "\r") { if (ch === "\r" && s[i + 1] === "\n") i++; row.push(f); rows.push(row); row = []; f = ""; }
    else f += ch;
  }
  if (f !== "" || row.length) { row.push(f); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim() !== ""));
}
/** `callback({...})` -> the object inside (Open Data Euskadi wraps its GeoJSON this way). The text is parsed, never run. */
export function unwrapJsonp(text) {
  const m = /^\s*[A-Za-z_$][\w$.]{0,60}\s*\(([\s\S]*)\)\s*;?\s*$/.exec(String(text == null ? "" : text).replace(/^\uFEFF/, ""));
  try { return JSON.parse(m ? m[1] : String(text)); } catch { throw Object.assign(new Error("bad json"), { code: "bad_json" }); }
}
const local = (n) => n.replace(/^[A-Za-z0-9_.-]+:/, "");
/** The leaf elements of an XML block as { localName: text } (the first of each name wins; CDATA and entities decoded). */
function leaves(blk) {
  const o = {};
  for (const m of blk.matchAll(/<([A-Za-z_][\w:.-]*)(?:\s[^<>]*)?>(?:<!\[CDATA\[([\s\S]*?)\]\]>|([^<]*))<\/\1\s*>/g)) {
    const k = local(m[1]); if (!own(o, k)) o[k] = m[2] != null ? m[2].trim() : xmlText(m[3]).trim();
  }
  return o;
}

export const FORMATS = {
  /** An ArcGIS layer query reply (f=json, outSR=4326): attributes, with the point as "@lat" and "@lng". */
  arcgis(d) {
    if (!d || d.error || !Array.isArray(d.features)) throw badShape();
    return d.features.map((f) => (f && f.attributes && typeof f.attributes === "object"
      ? { ...f.attributes, "@lat": f.geometry ? f.geometry.y : null, "@lng": f.geometry ? f.geometry.x : null } : null));
  },
  /** GeoJSON (a WFS or OGC API reply, a file; JSONP-wrapped text too): properties, with the feature id as "@id" and its point. */
  geojson(d) {
    if (typeof d === "string") d = unwrapJsonp(d);
    if (!d || !Array.isArray(d.features)) throw badShape();
    return d.features.map((f) => {
      const g = f && f.geometry, c = g && g.type === "Point" && Array.isArray(g.coordinates) ? g.coordinates : [];
      return f && f.properties && typeof f.properties === "object" ? { ...f.properties, "@id": f.id, "@lat": c[1], "@lng": c[0] } : null;
    });
  },
  /** A JSON array of records, at the root or at map.list ("Items"). */
  json(d, def) {
    const l = def && def.map && def.map.list ? pick(d, def.map.list) : d;
    if (!Array.isArray(l)) throw badShape();
    return l;
  },
  /** CSV with a header row: one record per row, keyed by the header. */
  csv(t) {
    const rows = csvRows(t), head = (rows[0] || []).map((h) => h.trim());
    if (rows.length < 1 || head.length < 3) throw badShape();
    return rows.slice(1).map((r) => { const o = {}; head.forEach((h, i) => { if (h && !own(o, h)) o[h] = r[i] == null ? "" : r[i]; }); return o; });
  },
  /** KML placemarks: name, description (entities decoded, so an <img> in it can be read), each ExtendedData value as
   *  "data.<name>", the placemark's id as "@id" and its point. */
  kml(t) {
    const x = String(t || "");
    if (!/<kml[\s>]/.test(x)) throw badShape();
    return (x.match(/<Placemark[\s>][\s\S]*?<\/Placemark>/g) || []).map((b) => {
      const o = leaves(b.replace(/<ExtendedData>[\s\S]*?<\/ExtendedData>/g, "")), id = /^<Placemark[^>]*\sid="([^"]*)"/.exec(b);
      for (const d of b.matchAll(/<Data\s+name="([^"]{1,60})"\s*>\s*<Value>([^<]*)<\/Value>/g)) o["data." + d[1]] = xmlText(d[2]).trim();
      const c = String(o.coordinates || "").split(",");
      return { ...o, "@id": id ? id[1] : "", "@lng": c[0], "@lat": c[1] };
    });
  },
  /** DATEX II device publication (v3): each <device> as its leaf elements by local name (typeOfDevice, roadName, latitude,
   *  longitude, deviceUrl, ...), with the device's id attribute as "@id". */
  datex(t) {
    const x = String(t || "");
    if (!/<(?:[\w.-]+:)?payload[\s>]/.test(x)) throw badShape();
    return (x.match(/<(?:[\w.-]+:)?device\s[\s\S]*?<\/(?:[\w.-]+:)?device>/g) || []).map((b) => {
      const id = /^<[^>]*\sid="([^"]*)"/.exec(b), o = leaves(b);
      return { ...o, "@id": id ? id[1] : "", "@lat": o.latitude, "@lng": o.longitude };
    });
  },
};
const TEXT_FORMATS = new Set(["csv", "kml", "datex"]);

/* ArcGIS layers cap a reply (the layer's own maxRecordCount): the collector reads that number from the layer at run time
   and follows resultOffset until the layer says nothing is left. */
export const arcgisQuery = (layer, { offset = 0, count = 0, order = "" } = {}) =>
  `${String(layer).replace(/\/+$/, "")}/query?where=1%3D1&outFields=*&returnGeometry=true&outSR=4326`
  + (order ? `&orderByFields=${encodeURIComponent(order)}` : "") + (count ? `&resultOffset=${offset}&resultRecordCount=${count}` : "") + "&f=json";
/** The layer description -> { size: records to ask for per page (0: the layer cannot page, one request), order: its id field }. */
export function arcgisPlan(meta) {
  if (!meta || meta.error || !Array.isArray(meta.fields)) throw badShape();
  const oid = meta.fields.find((f) => f && f.type === "esriFieldTypeOID"), max = num(meta.maxRecordCount, 1, 1e6);
  const pages = !!(meta.advancedQueryCapabilities && meta.advancedQueryCapabilities.supportsPagination);
  return { size: pages ? Math.min(max || 1000, 2000) : 0, order: pages && oid && /^[A-Za-z_]\w{0,40}$/.test(oid.name) ? oid.name : "" };
}
/** Every record of a layer, page by page, up to `cap` records. `fetchJson(url)` does the reading (the collector's get). */
export async function arcgisAll(fetchJson, layer, cap = MAX_PER_SOURCE) {
  const plan = arcgisPlan(await fetchJson(`${String(layer).replace(/\/+$/, "")}?f=json`)), out = [];
  if (!plan.size) return FORMATS.arcgis(await fetchJson(arcgisQuery(layer)));
  for (let offset = 0, page = 0; out.length < cap && page < 50; page++) {
    const d = await fetchJson(arcgisQuery(layer, { offset, count: plan.size, order: plan.order })), recs = FORMATS.arcgis(d);
    out.push(...recs); offset += recs.length;
    if (!recs.length || !(d.exceededTransferLimit === true || recs.length >= plan.size)) break;
  }
  return out;
}
/** True when a feed's "next page" link stays on the feed itself (same origin and path as the first page). */
export function sameFeed(first, next) {
  try { const a = new URL(first), b = new URL(String(next)); return b.protocol === "https:" && a.origin === b.origin && a.pathname === b.pathname; } catch { return false; }
}
/** Every record of one source, through its format reader (the reading is `fetch(url, as)`, so tests can stand in for the network). */
export async function readSource(key, def, fetch, now = Date.now()) {
  if (PARSERS[def.parser]) {
    const res = [];
    for (const u of def.urls) res.push(...PARSERS[def.parser](await fetch(u, PARSE_AS[def.parser] || "json")));
    return res;
  }
  const F = FORMATS[def.parser], cap = num(def.max, 1, MAX_CAMS) || MAX_PER_SOURCE, recs = [];
  if (!F || !def.map) throw Object.assign(new Error("no parser"), { code: "no_parser" });
  for (const first of def.urls) {
    if (def.parser === "arcgis") { recs.push(...await arcgisAll((u) => fetch(u, "json"), first, cap)); continue; }
    for (let u = first, page = 0; u && page < 20 && recs.length < cap; page++) {
      const d = await fetch(u, TEXT_FORMATS.has(def.parser) || def.jsonp ? "text" : "json");
      recs.push(...F(d, def));
      const next = def.map.next && d && typeof d === "object" ? pick(d, def.map.next) : "";
      u = next && sameFeed(first, next) ? String(next) : "";
    }
  }
  return mapRecords(key, recs, def, now).slice(0, cap);
}

/** How many cameras each source keeps when the list is over `max`: every source is cut to the same ceiling, the highest
 *  that fits, so small sources stay whole and the largest give way first. counts { key: n } -> { key: kept }. */
export function capShares(counts, max = MAX_CAMS) {
  const keys = Object.keys(counts), n = (k) => Math.max(0, Math.floor(Number(counts[k]) || 0));
  if (keys.reduce((a, k) => a + n(k), 0) <= max) return Object.fromEntries(keys.map((k) => [k, n(k)]));
  let lo = 0, hi = Math.max(...keys.map(n));
  while (lo < hi) { const mid = Math.ceil((lo + hi) / 2); if (keys.reduce((a, k) => a + Math.min(n(k), mid), 0) <= max) lo = mid; else hi = mid - 1; }
  return Object.fromEntries(keys.map((k) => [k, Math.min(n(k), lo)]));
}

const PARSERS = { tfl: parseTfl, caltrans: parseCaltrans, digitraffic: parseDigitraffic, hktd: parseHkTd };
const PARSE_AS = { hktd: "text" };

// The whole run's time: feeds.yml gives this step 8 minutes and must never wait on it. Past the budget no further request
// starts (the source fails with "out_of_time" and keeps its earlier cameras) and the last ones get only the time that is left,
// so the list is always written before the step's limit.
export const BUDGET_MS = 6 * 60e3;
/** fetch(url, as) for readSource that stops at `deadline`: `get(url, { as, timeoutMs, retries })` is the real reader. */
export function withDeadline(get, deadline, clock = Date.now) {
  return (u, as) => {
    const left = deadline - clock();
    if (left < 2000) throw Object.assign(new Error("out of time"), { code: "out_of_time" });
    return get(u, { as, timeoutMs: Math.min(60000, left), retries: left > 150e3 ? 2 : 0 });
  };
}

/** A source's result (cams or an Error) against its previous cameras: an error keeps the old ones, marked not ok. */
export function mergeSource(oldItems, res) {
  if (res instanceof Error) return { ok: false, error: str(res.code || res.message, 60), items: Array.isArray(oldItems) ? oldItems : [] };
  return { ok: true, error: "", items: res };
}

/** A source's cameras held to its own cap and, past MAX_CAMS in all, to the shared ceiling. bySrc { key: cams[] } -> { items, cut: { key: n left out } }. */
export function capCams(bySrc, sources = SOURCES, max = MAX_CAMS) {
  const own1 = {}, cut = {};
  for (const [k, list] of Object.entries(bySrc)) own1[k] = list.slice(0, num(sources[k] && sources[k].max, 1, MAX_CAMS) || MAX_PER_SOURCE);
  const keep = capShares(Object.fromEntries(Object.entries(own1).map(([k, l]) => [k, l.length])), max), items = [];
  for (const [k, list] of Object.entries(own1)) { items.push(...list.slice(0, keep[k])); if (bySrc[k].length > keep[k]) cut[k] = bySrc[k].length - keep[k]; }
  return { items, cut };
}

const r5 = (n) => Math.round(n * 1e5) / 1e5;             // about a metre: enough for a pin, and a third off the page's file
/** data/cams/cameras.json -> { list for the page (no image URLs), img lookup for the Worker }. Everything checked again.
 *  The page's list is kept small: coordinates to five decimals, and refresh_s only where it differs from the source's own. */
export function cleanCamsForSite(d, sources = SOURCES) {
  const bySrc = {}, img = {}, attributions = {}, srcs = {}, seen = new Set(), urls = new Map();
  for (const c of (d && Array.isArray(d.items) ? d.items : [])) {
    if (!c || typeof c !== "object") continue;
    const def = own(sources, c.src) ? sources[c.src] : null;
    if (!def || !def.enabled || !ID_RE.test(String(c.id)) || /^\.|\.\./.test(String(c.id)) || !imgAllowed(c.img, def)) continue;
    const lat = num(c.lat, -90, 90), lng = num(c.lng, -180, 180), key = c.src + "/" + c.id;
    if (lat === null || lng === null || seen.has(key)) continue;
    seen.add(key);
    const it = { id: c.id, src: c.src, name: str(c.name, 120) || c.id, lat: r5(lat), lng: r5(lng) }, rf = num(c.refresh_s, 60, 86400) || 300;
    if (rf !== (def.refresh_s || 300)) it.refresh_s = rf;
    urls.set(it, c.img);
    (bySrc[c.src] = bySrc[c.src] || []).push(it);
  }
  const { items, cut } = capCams(bySrc, sources);
  for (const c of items) (img[c.src] = img[c.src] || {})[c.id] = urls.get(c);
  for (const [k, def] of Object.entries(sources)) {
    if (!def.enabled) continue;
    attributions[k] = def.attribution;
    const s = (d && d.sources && d.sources[k]) || {};
    srcs[k] = { name: def.name, operator: def.operator, country: def.country, region: str(def.region, 60), page: def.page, refresh_s: def.refresh_s || 300, ok: s.ok === true,
      fetched_at: str(s.fetched_at, 30), count: items.filter((c) => c.src === k).length, cut: (cut[k] || 0) + (num(s.cut, 0, 1e7) || 0) };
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
  const log = { started_at: nowIso(), sources: {}, failed: [], cut: {} }, bySrc = {}, sources = {};
  defaultGate().setBudget(BUDGET_MS);
  const fetch = withDeadline((u, o) => get(u, o), Date.now() + BUDGET_MS);
  for (const [k, def] of Object.entries(SOURCES)) {
    if (!def.enabled) continue;
    let res;
    try {
      res = await readSource(k, def, fetch);
      if (!res.length) throw Object.assign(new Error("empty"), { code: "empty" });
    } catch (e) { res = e instanceof Error ? e : new Error(String(e)); }
    const m = mergeSource((old.items || []).filter((c) => c && c.src === k), res);
    sources[k] = { ok: m.ok, error: m.error, fetched_at: m.ok ? nowIso() : str(old.sources && old.sources[k] && old.sources[k].fetched_at, 30), count: m.items.length };
    bySrc[k] = m.items;
    if (!m.ok) log.failed.push(`${k}: ${m.error}`);
  }
  // never past the caps silently: what a cap leaves out is counted per source, in the file, the run log and on the page
  const { items, cut } = capCams(bySrc);
  for (const k of Object.keys(sources)) { sources[k].count = items.filter((c) => c.src === k).length; if (cut[k]) { sources[k].cut = cut[k]; log.cut[k] = cut[k]; } log.sources[k] = sources[k].count; }
  writeJson(p, { fetched_at: nowIso(), sources, items });
  const st = readStatus(); st.last_cams_at = nowIso(); writeJson(join(DATA, "status.json"), st);
  log.finished_at = nowIso(); writeRunLog("cams", log);
  const cutNote = Object.entries(log.cut).map(([k, v]) => `${k} ${v}`).join(", ");
  console.log(`cams: ${Object.entries(log.sources).map(([k, v]) => `${k} ${v}`).join(", ") || "nothing"}` + (cutNote ? `; left out by the cap: ${cutNote}` : "") + (log.failed.length ? `; failed: ${log.failed.join("; ")}` : ""));
  process.exit(items.length ? 0 : 1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
