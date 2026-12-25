// Exchange rates for showing money in US dollars (owner, 2026-11-30), no AI model.
// Run: node scripts/fx.mjs            fetch the rates of every day an event or document with a foreign amount needs
//      node scripts/fx.mjs status     how many days are on file and which are missing
// (behind a proxy: NODE_USE_ENV_PROXY=1)
//
// The rates are the daily snapshots of the open currency-api dataset (github.com/fawazahmed0/exchange-api, CC0), read from
// the npm registry, where each day is published as a version of @fawazahmed0/currency-api (2024-03-02 onwards). Only
// v1/currencies/usd.json is taken from each package, and only the currencies in CODES (scripts/lib/usd.mjs) are kept:
//   data/fx/usd.json  { source, updated_at, rates: { "YYYY-MM-DD": { eur: 0.86, gbp: 0.76, ... } } }   (units per US dollar)
// A day with no snapshot uses the nearest earlier one (ratesOn). A failure keeps the rates on file and never stops the run:
// the build then shows the amount as written. Rates are never removed once on file (history does not change).
import { join } from "node:path";
import { gunzipSync } from "node:zlib";
import { pathToFileURL } from "node:url";
import { DATA, readJson, writeJson, nowIso, listEventFiles } from "./lib/store.mjs";
import { CODES, EVENT_TEXT, eventDay, daysNeeded } from "./lib/usd.mjs";
import { politeFetch } from "./lib/robots.mjs";

export const FILE = () => join(DATA, "fx", "usd.json");
const PKG = "https://registry.npmjs.org/@fawazahmed0/currency-api";
const MAX_FETCH = Number(process.env.FX_MAX || 60);          // days fetched per run (each package is about 1 MB)

/** Pure: the version to read for a day: that day's, else the nearest earlier one, else the first (versions are YYYY.M.D). */
export function versionFor(versions, day) {
  const asDay = (v) => { const m = /^(\d{4})\.(\d{1,2})\.(\d{1,2})$/.exec(v); return m ? `${m[1]}-${m[2].padStart(2, "0")}-${m[3].padStart(2, "0")}` : null; };
  const list = versions.map((v) => [asDay(v), v]).filter(([d]) => d).sort((a, b) => (a[0] < b[0] ? -1 : 1));
  let pick = null;
  for (const [d, v] of list) if (d <= day) pick = [d, v];
  return pick || list[0] || null;
}

/** Pure: one file out of a tar archive (512-byte headers, as npm packs them). */
export function tarFile(buf, wanted) {
  for (let at = 0; at + 512 <= buf.length; ) {
    const name = buf.toString("utf8", at, at + 100).replace(/\0.*$/s, "");
    if (!name) break;
    const size = parseInt(buf.toString("utf8", at + 124, at + 136).replace(/\0.*$/s, "").trim() || "0", 8);
    const prefix = buf.toString("utf8", at + 345, at + 500).replace(/\0.*$/s, "");
    const full = prefix ? `${prefix}/${name}` : name;
    if (full === wanted) return buf.subarray(at + 512, at + 512 + size);
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return null;
}

/** Pure: only the currencies the site converts, as plain positive numbers. */
export function keep(usd) {
  const out = {};
  for (const c of CODES) { const v = Number(usd && usd[c]); if (v > 0 && Number.isFinite(v)) out[c] = v; }
  return out;
}

/** Every day the shown text needs a rate for: events (their own day) and the analysis and brief (the day they were written). */
export function neededDays() {
  const items = [];
  for (const f of listEventFiles()) {
    const e = f.e; if (!e || e.duplicate_of) continue;
    const text = EVENT_TEXT.map((k) => e[k] || "").concat([(e.review && e.review.note) || "", (e.validation && e.validation.note) || ""], (e.report && e.report.key_findings) || []).join(" \n ");
    items.push({ text, day: eventDay(e), country: e.country });
  }
  const today = nowIso().slice(0, 10);
  items.push({ text: "€1", day: today });                    // the Library, the analysis and the brief use the build day
  return daysNeeded(items);
}

async function fetchJson(url) {
  const r = await politeFetch(url, { headers: { "user-agent": "cyberview-fx/1.0 (+https://cyberview.tools)" } }, { timeoutMs: 30000 });
  if (!r.ok) throw new Error(`${url}: HTTP ${r.status}`);
  return r.json();
}

export async function run() {
  const file = FILE(), fx = readJson(file, null) || { rates: {} };
  fx.rates = fx.rates || {};
  const need = neededDays();
  let meta;
  try { meta = await fetchJson(PKG); } catch (e) { console.log(`fx: could not read the rate list (${String(e.message).slice(0, 120)}); keeping ${Object.keys(fx.rates).length} days on file`); return 0; }
  const versions = Object.keys(meta.versions || {});
  // a day maps to its snapshot's day; fetch each snapshot once
  const want = new Map();
  for (const d of need) { const p = versionFor(versions, d); if (p && !fx.rates[p[0]]) want.set(p[0], p[1]); }
  let got = 0, failed = 0;
  for (const [day, v] of [...want].sort().reverse().slice(0, MAX_FETCH)) {
    try {
      const tgz = meta.versions[v] && meta.versions[v].dist && meta.versions[v].dist.tarball;
      if (!tgz || !tgz.startsWith("https://registry.npmjs.org/")) throw new Error("no tarball");
      const r = await politeFetch(tgz, { headers: { "user-agent": "cyberview-fx/1.0 (+https://cyberview.tools)" } }, { timeoutMs: 60000 });
      if (!r.ok) throw new Error(`HTTP ${r.status}`);
      const raw = tarFile(gunzipSync(Buffer.from(await r.arrayBuffer())), "package/v1/currencies/usd.json");
      if (!raw) throw new Error("usd.json not in the package");
      const rates = keep(JSON.parse(raw.toString("utf8")).usd);
      if (Object.keys(rates).length < 10) throw new Error("too few rates");
      fx.rates[day] = rates; got++;
    } catch (e) { failed++; console.log(`fx: ${day}: ${String(e.message).slice(0, 120)}`); }
  }
  if (got) {
    fx.source = "currency-api by fawazahmed0 (CC0), daily snapshots read from the npm registry";
    fx.updated_at = nowIso();
    writeJson(file, fx);
  }
  console.log(`fx: ${need.length} days needed, ${got} fetched, ${failed} failed, ${Object.keys(fx.rates).length} on file`);
  return got;
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  if (process.argv[2] === "status") {
    const fx = readJson(FILE(), { rates: {} }), need = neededDays();
    console.log(`fx: ${Object.keys(fx.rates || {}).length} days on file, ${need.length} days needed, latest ${Object.keys(fx.rates || {}).sort().pop() || "none"}`);
  } else await run().catch((e) => { console.log(`fx: ${String((e && e.message) || e).slice(0, 160)}`); });
}
