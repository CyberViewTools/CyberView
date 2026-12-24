// Where an event is drawn, and what that point means (owner, 2026-12-22). Pure rules, no AI model, no network; applied by
// scripts/build.mjs to a copy of each event, so the stored record is never changed. Three jobs:
//   1. one name per country: records say "US", "United States", "KR", "South Korea", "Unknown", "Global"; every count, filter
//      and page uses the one name countryName() gives, and words that name no country become no country;
//   2. no invented points: a pin at 0,0 is a placeholder, not a place, and is taken off the map;
//   3. what the point means (`loc`), so a publisher's office is never drawn like a victim:
//        victim   the place the report gives for the attack or the outage
//        org      the head office of the organization affected (incidents and outages only)
//        country  only the country is known; the point is the middle of the country
//        source   where the vendor, researcher, agency or lawmaker is; nothing happened there
//        ""       not on the map
//      A country-level incident moves to its city when the record itself names one: the place field, or a public body named
//      after its city ("Chicago Public Schools"). `loc_by` says so. Nothing is guessed from a language or a domain.
// Tests: tests/unit/place.test.mjs.
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
// the names the site uses where the standard list's differ
const NAMES = { TR: "Turkey", HK: "Hong Kong", MO: "Macao", MM: "Myanmar", PS: "Palestine", CZ: "Czechia", CI: "Côte d'Ivoire", CD: "DR Congo", CG: "Republic of the Congo", BA: "Bosnia and Herzegovina", TT: "Trinidad and Tobago", AG: "Antigua and Barbuda", KN: "Saint Kitts and Nevis", LC: "Saint Lucia", VC: "Saint Vincent and the Grenadines", ST: "São Tomé and Príncipe", VA: "Vatican City" };
const dn = new Intl.DisplayNames(["en"], { type: "region", fallback: "none" });
const CODES = {}, BY_NAME = new Map();
const key = (s) => String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/[’`]/g, "'").replace(/&/g, "and").replace(/^the /, "").replace(/\s+/g, " ").trim();
for (let a = 65; a < 91; a++) for (let b = 65; b < 91; b++) {
  const c = String.fromCharCode(a, b), n = dn.of(c);
  // not countries: groupings, and codes the standard list keeps only as another code's old name (UK, DD, SU ...)
  if (!n || ["EU", "EZ", "UN", "ZZ", "XA", "XB", "QO"].includes(c) || new Intl.Locale(`und-${c}`).region !== c) continue;
  const name = NAMES[c] || n;
  if (BY_NAME.has(key(name))) continue;
  CODES[c] = name; BY_NAME.set(key(name), c); if (!BY_NAME.has(key(n))) BY_NAME.set(key(n), c);
}
for (const [n, c] of Object.entries({ "GB": "GB", "UK": "GB", "great britain": "GB", england: "GB", scotland: "GB", wales: "GB", "northern ireland": "GB", usa: "US", "u.s.": "US", "u.s": "US", "u.k.": "GB", "united states of america": "US", "republic of korea": "KR", "korea, republic of": "KR", korea: "KR", "south korea": "KR", "north korea": "KP", "czech republic": "CZ", turkiye: "TR", "russian federation": "RU", "viet nam": "VN", "ivory coast": "CI", "democratic republic of the congo": "CD", "dem. rep. congo": "CD", "congo-kinshasa": "CD", burma: "MM", holland: "NL", "hong kong sar": "HK", "hong kong, china": "HK", "macau": "MO", uae: "AE", "peoples republic of china": "CN", "people's republic of china": "CN", "mainland china": "CN", "state of palestine": "PS", "palestinian territories": "PS", swaziland: "SZ", "cape verde": "CV", "east timor": "TL", macedonia: "MK", "islamic republic of iran": "IR", "syrian arab republic": "SY", "republic of moldova": "MD", "united republic of tanzania": "TZ", bosnia: "BA", "bosnia-herzegovina": "BA" })) BY_NAME.set(key(n), c);

/** Pure: the ISO code for however a record names a country, or "" (unknown, global, several countries). */
export function countryCode(v) {
  const s = String(v || "").trim();
  if (!s) return "";
  if (/^[A-Z]{2}$/.test(s)) return CODES[s] ? s : BY_NAME.get(key(s)) || "";
  return BY_NAME.get(key(s)) || BY_NAME.get(key(s.replace(/\s*\(.*\)\s*$/, ""))) || "";
}
/** Pure: the one name the site shows for a country, or "". */
export const countryName = (v) => CODES[countryCode(v)] || "";
export const nameOf = (cc) => CODES[cc] || "";

// ---------- cities ----------
const STATES = { Alabama: "AL", Alaska: "AK", Arizona: "AZ", Arkansas: "AR", California: "CA", Colorado: "CO", Connecticut: "CT", Delaware: "DE", Florida: "FL", Georgia: "GA", Hawaii: "HI", Idaho: "ID", Illinois: "IL", Indiana: "IN", Iowa: "IA", Kansas: "KS", Kentucky: "KY", Louisiana: "LA", Maine: "ME", Maryland: "MD", Massachusetts: "MA", Michigan: "MI", Minnesota: "MN", Mississippi: "MS", Missouri: "MO", Montana: "MT", Nebraska: "NE", Nevada: "NV", "New Hampshire": "NH", "New Jersey": "NJ", "New Mexico": "NM", "New York": "NY", "North Carolina": "NC", "North Dakota": "ND", Ohio: "OH", Oklahoma: "OK", Oregon: "OR", Pennsylvania: "PA", "Rhode Island": "RI", "South Carolina": "SC", "South Dakota": "SD", Tennessee: "TN", Texas: "TX", Utah: "UT", Vermont: "VT", Virginia: "VA", Washington: "WA", "West Virginia": "WV", Wisconsin: "WI", Wyoming: "WY", "District of Columbia": "DC", "D.C.": "DC" };
// GeoNames numbers Canada's provinces
const PROV = { Alberta: "01", "British Columbia": "02", Manitoba: "03", "New Brunswick": "04", Newfoundland: "05", "Newfoundland and Labrador": "05", "Nova Scotia": "07", Ontario: "08", "Prince Edward Island": "09", Quebec: "10", Québec: "10", Saskatchewan: "11", Yukon: "12", "Northwest Territories": "13", Nunavut: "14" };
const ABBR = { CA: { AB: "01", BC: "02", MB: "03", NB: "04", NL: "05", NS: "07", ON: "08", PE: "09", QC: "10", SK: "11" }, US: Object.fromEntries(Object.values(STATES).map((v) => [v, v])) };
const adminIn = (cc, text) => {
  const T = cc === "US" ? STATES : cc === "CA" ? PROV : null; if (!T) return "";
  for (const part of String(text || "").split(/[,()]/).map((x) => x.trim())) { const k = Object.keys(T).find((n) => n.toLowerCase() === part.toLowerCase()); if (k) return T[k]; if (ABBR[cc][part]) return ABBR[cc][part]; }
  return "";
};
let INDEX = null;
/** The gazetteer (config/places/cities.json) as {CC: Map(name -> [[lat, lng, admin], ...largest first])}; {} when missing. */
export function cityIndex() {
  if (INDEX) return INDEX;
  INDEX = {};
  try {
    const d = JSON.parse(readFileSync(join(HERE, "..", "..", "config", "places", "cities.json"), "utf8")).cities;
    for (const [cc, rows] of Object.entries(d)) { const m = (INDEX[cc] = new Map()); for (const [n, lat, lng, adm] of rows) { const k = key(n); m.has(k) ? m.get(k).push([lat, lng, adm, n]) : m.set(k, [[lat, lng, adm, n]]); } }
  } catch { INDEX = {}; }
  return INDEX;
}
function lookup(idx, cc, name, admin) {
  const m = idx[cc]; if (!m) return null;
  const k = key(name), rows = m.get(k) || m.get(k.replace(/ city$/, "")) || m.get(`${k} city`) || m.get(k.replace(/^saint /, "st. ")) ; if (!rows) return null;
  if (admin) { const r = rows.find((x) => x[2] === admin); return r ? r : null; }
  // the same name in several states or provinces and none stated: not known which one
  if (rows.length > 1 && new Set(rows.map((r) => r[2])).size > 1) return null;
  return rows[0];
}
// a public body named after its city; a company's name is not evidence of where it is ("Boston Consulting", "Orange")
const BODY = /\b(public schools?|school (district|board)|schools|universit\w+|college|city (of|council|hall)|city|town of|town|township|municipality|municipal|council|borough|village of|police( department)?|fire department|library|airport|port of|transit|hospital|general hospital|gemeente|kommune|kommun|stadt|stadtverwaltung|stadtwerke|ville de|mairie|comune di|ayuntamiento( de)?|prefeitura de|gmina|urz[aą]d|municipalidad de)\b/i;
const WORDS = new Set(["university", "union", "central", "liberty", "enterprise", "commerce", "independence", "progress", "mission", "national", "orange", "reading", "nice", "best", "bath", "mobile", "most", "same", "of", "police", "council", "college", "hospital", "municipal", "international"]);

/** Pure: the city a record names itself: {lat, lng, city, by} or null. idx is cityIndex(). */
export function findCity(e, cc, idx) {
  if (!cc || !idx[cc]) return null;
  const place = String(e.place || ""), admin = adminIn(cc, place) || adminIn(cc, e.title) || adminIn(cc, e.org);
  for (const raw of [e.city, ...place.split(/[,;/(]/)]) {
    const p = String(raw || "").replace(/\)$/, "").replace(/\b(city|town) of /i, "").trim();
    if (p.length < 3 || countryCode(p) === cc && !["SG", "HK", "MO", "LU", "MC"].includes(cc)) continue;
    if ((cc === "US" && STATES[p] && !/new york/i.test(p)) || (cc === "CA" && PROV[p])) continue;
    const r = lookup(idx, cc, p, adminIn(cc, place));
    if (r) return { lat: r[0], lng: r[1], city: r[3], by: "place" };
  }
  const org = String(e.org || "").replace(/\(.*?\)/g, " ");
  if (BODY.test(org)) {
    const w = org.split(/[\s,]+/).filter(Boolean);
    for (let n = Math.min(4, w.length); n >= 1; n--) for (let i = 0; i + n <= w.length; i++) {
      const p = w.slice(i, i + n).join(" ");
      if (p.length < 4 || !/^\p{Lu}/u.test(p) || WORDS.has(key(p)) || (n === 1 && (STATES[p] || PROV[p])) || countryCode(p) || /county|parish|state/i.test(w[i + n] || "")) continue;
      const r = lookup(idx, cc, p, admin);
      if (r) return { lat: r[0], lng: r[1], city: r[3], by: "name" };
    }
  }
  return null;
}

const NO_CITY = /country[- ]?(level|cent(re|er)|wide)|country (as stated|only)|national (point|centre|center)|cent(re|er|roid) of (the )?(country|\p{Lu})|no (city|street|town|municipality)|city (is )?not (stated|named|given)|names? no (city|town|location|place)|no (single )?(victim )?(city|location|place) (is )?(stated|named|given)/iu;
const HAPPENED = new Set(["incident", "outage"]);

/** Pure: the country a public body's name states, or "". */
export function bodyCountry(org) {
  const s = String(org || ""), m = s.match(/\b(?:Government|Parliament|Republic|Ministry of [\p{L} ]+|Police|Embassy) of (?:the )?(\p{Lu}[\p{L}' -]+)$/u) || s.match(/^(\p{Lu}[\p{L} ]+?)['’]s? (?:\p{L}+ )*(?:Centre|Center|Ministry|Government|Parliament|Police|Agency|Authority|Commission|Commissioner|Department|CSIRT|CERT)\b/u);
  return m ? countryCode(m[1]) : "";
}

/** Pure: the event with one country name, no invented point, and what its point means. Returns a copy. */
export function placeEvent(e, idx = cityIndex()) {
  const o = { ...e }, happened = HAPPENED.has(e.category);
  // a record with no country of its own takes the one its place names ("Ottawa, Canada"), or the one a public body's name
  // states ("Government of Canada", "Canada's Centre for Cyber Security"); a company's name states nothing ("Bank of America")
  const cc = countryCode(e.country) || String(e.place || "").split(/[,;()]/).map((x) => (/^[A-Z]{2}$/.test(x.trim()) ? "" : countryCode(x))).filter(Boolean).pop() || bodyCountry(e.org);
  o.country = CODES[cc] || ""; o.cc = cc;
  // "Unknown", "Not stated", "Global": words that name no place are not shown as one
  if (/^(unknown|not (stated|known|given|specified)|global|worldwide|international|online|n\/a|none)\b/i.test(String(e.place || "").trim())) o.place = "";
  let lat = typeof e.lat === "number" ? e.lat : null, lng = typeof e.lng === "number" ? e.lng : null;
  if (lat === null || lng === null || (Math.abs(lat) < 0.01 && Math.abs(lng) < 0.01)) lat = lng = null;
  const t = String(e.pin_type || ""), basis = String(e.geo_basis || "");
  let loc = "";
  if (["none", "unknown", "global"].includes(t)) lat = lng = null;
  else if (lat !== null) {
    if (t === "country" || (t !== "victim" && NO_CITY.test(basis))) loc = "country";
    else if (["victim", "city", "region"].includes(t)) loc = NO_CITY.test(basis) && !e.place ? "country" : "victim";
    else if (t === "actor") loc = "source";
    else if (["hq", "headquarters", "agency"].includes(t)) loc = happened ? "org" : "source";
    else loc = happened && t !== "researcher" ? "country" : "source";
    // the point of a law, a patch or a report is where its author is, never a place something happened
    if (!happened && loc === "country") loc = "source";
    // a country-level point with no country on record is a placeholder
    if (loc === "country" && !cc) { lat = lng = null; loc = ""; }
  }
  if (happened && (loc === "country" || loc === "")) {
    const c = findCity(e, cc, idx);
    if (c) { lat = c.lat; lng = c.lng; loc = "victim"; o.loc_by = c.by === "place" ? `${c.city}, the place the record names` : `${c.city}, from the organization's name`; if (!o.place) o.place = c.city; }
  }
  o.lat = lat; o.lng = lng; o.loc = loc;
  return o;
}
