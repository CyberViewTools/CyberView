// Range sources for My software matching that need no AI model (match schema 4.3 CSAF, 4.4 OSV, 4.5 CISA KEV; design
// section 4). The parsers are in scripts/lib/ranges.mjs; this file fetches and stores. Runs on GitHub Actions in cve.yml
// (the corpus workflow), next to the corpus it extends: the ranges live in the corpus cache, never on the data branch.
// Run: node scripts/ranges.mjs <command>     (behind a proxy: NODE_USE_ENV_PROXY=1)
//   csaf [--max N] [--minutes M]   the CSAF 2.0 documents the PSIRT and ICS collectors list (data/psirt, data/ics): each
//                                  read again when its advisory changed, at most N a run (default 200), one at a time per
//                                  host -> CVE_CORPUS/ranges/csaf.jsonl (one document per line)
//   osv [--force] [--minutes M]    OSV (config/match/osv.json): one bootstrap per ecosystem, then each run only the records
//                                  changed since its checkpoint (modified_id.csv head) -> CVE_CORPUS/ranges/osv/<eco>.jsonl
//   kev                            CISA's catalog against every other source and the product dictionary (data/products)
//                                  -> CVE_CORPUS/ranges/kev.jsonl (run after scripts/products.mjs build)
//   stats                          what is on file
// Every command updates data/ranges/meta.json (counts, sizes, each source's health) and status.json last_ranges_at. A
// failing source keeps its last good ranges, backs off (scripts/lib/backoff.mjs) and, after a day, is a pipeline-alert
// (rangeSourceProblems, read by scripts/pipecheck.mjs); it never stops the other sources or the corpus.
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync, renameSync, rmSync, statSync, openSync, writeSync, closeSync, createReadStream } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, readJson, writeJson, nowIso, readStatus } from "./lib/store.mjs";
import { get } from "./lib/net.mjs";
import { nextHealth, due } from "./lib/backoff.mjs";
import * as R from "./lib/ranges.mjs";
import * as P from "./lib/products.mjs";
import { rangeRecords } from "./lib/cve.mjs";
import { politeFetch, defaultGate } from "./lib/robots.mjs";

export const CORPUS = process.env.CVE_CORPUS || join(ROOT, "cache", "cve");
export const RDIR = join(CORPUS, "ranges");
export const CSAF_FILE = join(RDIR, "csaf.jsonl"), OSV_DIR = join(RDIR, "osv"), KEV_FILE = join(RDIR, "kev.jsonl");
const STATE = join(RDIR, "state.json"), META = join(DATA, "ranges", "meta.json"), KEV_CATALOG = join(CORPUS, "kev-catalog.json");
const arg = (n, d) => { const i = process.argv.indexOf("--" + n); return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--") ? process.argv[i + 1] : d; };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const T0 = Date.now();
const UA = { "user-agent": "cyberview-feeds/1.0 (+https://cyberview.tools)" };

/* ---------- files ---------- */

/** Every JSON object in a .jsonl file, streamed (the OSV files are large). */
export async function* readDocs(file) {
  if (!existsSync(file)) return;
  const rl = createInterface({ input: createReadStream(file, "utf8"), crlfDelay: Infinity });
  for await (const l of rl) { if (!l) continue; try { yield JSON.parse(l); } catch { /* a broken line is skipped; the next write drops it */ } }
}
/** Write objects one per line, to a temporary file first, so a failure leaves the last good file in place. */
function writeDocs(file, docs) {
  mkdirSync(join(file, ".."), { recursive: true });
  const tmp = `${file}.tmp-${process.pid}`, fd = openSync(tmp, "w");
  let n = 0; try { for (const d of docs) { writeSync(fd, JSON.stringify(d) + "\n"); n++; } } finally { closeSync(fd); }
  renameSync(tmp, file);
  return n;
}
export const osvFiles = () => (existsSync(OSV_DIR) ? readdirSync(OSV_DIR).filter((f) => f.endsWith(".jsonl")).sort().map((f) => join(OSV_DIR, f)) : []);
const size = (f) => { try { return statSync(f).size; } catch { return 0; } };
/** The documents the range sources stored, for the product dictionary (scripts/products.mjs gather): CSAF products and OSV
 *  packages, each document once. */
export async function storedIdentities() {
  const csafProducts = [], osvPackages = [], seen = new Set();
  for await (const d of readDocs(CSAF_FILE)) for (const x of d.products || []) csafProducts.push(x);
  for (const f of osvFiles()) for await (const d of readDocs(f)) { if (seen.has(d.doc)) continue; seen.add(d.doc); for (const x of d.packages || []) osvPackages.push(x); }
  return { csafProducts, osvPackages };
}

function readMeta() { return readJson(META, null) || { v: 1, sources: {}, counts: {}, files: {} }; }
function saveMeta(meta, note) {
  meta.v = 1; meta.updated_at = nowIso();
  meta.note = "Range sources for My software matching that need no AI model (match schema 4.3-4.5): counts, file sizes in the corpus cache, and each source's health. The ranges themselves are in the corpus cache (cache/cve/ranges/), not on the data branch.";
  writeJson(META, meta);
  // one note for all three sources (each command refreshes its own counts), then what this run did
  const c = meta.counts || {}, osv = Object.values(c.osv || {}).reduce((a, x) => a + (x.ranges || 0), 0), failing = Object.values(meta.sources || {}).filter((h) => h && h.state === "failing").length;
  const s = readStatus(); s.last_ranges_at = meta.updated_at;
  s.ranges_note = `CSAF ${c.csaf ? c.csaf.ranges : 0} ranges (${c.csaf ? c.csaf.docs : 0} documents), OSV ${osv} ranges, KEV ${c.kev ? c.kev.kev_ranges : 0} all-versions ranges${failing ? `; ${failing} source(s) failing` : ""}; last: ${note}`;
  writeJson(join(DATA, "status.json"), s);
}
const health = (meta, key, r) => { meta.sources[key] = nextHealth(meta.sources[key], r); return meta.sources[key]; };

/* ---------- CSAF ---------- */

const DELAY = { "www.fortiguard.com": 2000, "raw.githubusercontent.com": 700 };
async function csafCmd() {
  const max = Number(arg("max", 200)) || 200, budget = (Number(arg("minutes", 10)) || 10) * 6e4;
  const st = readJson(STATE, {}) || {}; st.csaf ||= { read: {} };
  const meta = readMeta(), docs = new Map();
  for await (const d of readDocs(CSAF_FILE)) if (d && d.url) docs.set(d.url, d);
  const psirt = (readJson(join(DATA, "psirt", "advisories.json"), {}) || {}).advisories || [], ics = (readJson(join(DATA, "ics", "advisories.json"), {}) || {}).advisories || [];
  const targets = R.csafTargets(psirt, ics), todo = targets.filter((t) => !(docs.has(t.url) && st.csaf.read[t.url] === t.updated));
  const hosts = new Map(), next = new Map();
  let read = 0, failed = 0;
  for (const t of todo) {
    if (read + failed >= max || Date.now() - T0 > budget) break;
    const host = new URL(t.url).host, hk = `csaf:${host}`;
    if (hosts.get(host) === "down" || !due(meta.sources[hk])) continue;
    const wait = (next.get(host) || 0) - Date.now(); if (wait > 0) await sleep(wait);
    next.set(host, Date.now() + (DELAY[host] || 400));
    try {
      const doc = await get(t.url, { as: "json", timeoutMs: 60000, retries: 1, key: `ranges-${host}` });
      const out = R.csafRanges(doc, { url: t.url });
      docs.set(t.url, { src: "csaf", doc: out.doc, at: out.at, url: t.url, vendor: t.vendor, from: t.src, read_at: nowIso(), stats: out.stats, products: out.products, lines: out.lines });
      st.csaf.read[t.url] = t.updated; read++;
      if (hosts.get(host) !== "ok") { hosts.set(host, "ok"); health(meta, hk, { ok: true, items: 1 }); } else meta.sources[hk].items++;
    } catch (e) {
      failed++;
      // a document that cannot be read or parsed waits for its next update; a host that fails is marked once and skipped
      // for the rest of the run (its other documents keep their last good ranges)
      if (e && /^http_4(04|10)$/.test(e.code || "")) { st.csaf.read[t.url] = t.updated; continue; }
      if (e && e.code === "robots_wait") continue;   // Crawl-delay: next run, not a failing host
      hosts.set(host, "down"); health(meta, hk, { ok: false, error: String((e && (e.code || e.message)) || "error"), retryAfterMs: e && e.retryAfterMs });
    }
  }
  const all = [...docs.values()].sort((a, b) => (a.url < b.url ? -1 : 1));
  writeDocs(CSAF_FILE, all);
  mkdirSync(RDIR, { recursive: true }); writeJson(STATE, st);
  const lines = all.reduce((a, d) => a + d.lines.length, 0), ranges = all.reduce((a, d) => a + d.lines.reduce((b, l) => b + l.e.reduce((c, e) => c + e.ranges.length, 0), 0), 0);
  const agg = {}; for (const d of all) for (const [k, v] of Object.entries(d.stats || {})) agg[k] = (agg[k] || 0) + v;
  meta.counts.csaf = { listed: targets.length, docs: all.length, docs_with_ranges: all.filter((d) => d.lines.length).length, lines, ranges, cves: new Set(all.flatMap((d) => d.lines.map((l) => l.cve))).size,
    waiting: Math.max(0, todo.length - read - failed), read_this_run: read, failed_this_run: failed, stats: agg };
  (meta.files ||= {}).csaf = size(CSAF_FILE);
  saveMeta(meta, `CSAF: ${all.length} documents, ${ranges} ranges for ${meta.counts.csaf.cves} CVEs`);
  console.log(`RANGES CSAF: ${read} document(s) read, ${failed} failed, ${meta.counts.csaf.waiting} waiting; ${all.length} on file, ${lines} CVE line(s), ${ranges} range(s); ${Math.round(size(CSAF_FILE) / 1024)} KB.`);
}

/* ---------- OSV ---------- */

// Per ecosystem (config/match/osv.json), never a whole export after the first read:
//   bootstrap, once: ecosystems in `bootstrap_zip` (most of their export is CVE records) read all.zip one time; the others
//     (npm: mostly malicious-package reports; Ubuntu: 847 MB) read modified_id.csv and queue every id that can name a CVE
//     (osvWanted), fetched one record at a time over as many runs as it takes (`max_records_per_run`);
//   every run after: only the head of modified_id.csv (byte ranges, newest first) down to the checkpoint, then each changed
//     record that can name a CVE. A record that is now withdrawn or names no CVE leaves the file (the source says so); a
//     record that cannot be read stays queued. Ecosystems in `hold` are not read at all (Ubuntu: see config note).
function* jsonFiles(dir) { for (const f of readdirSync(dir)) { const p = join(dir, f); if (statSync(p).isDirectory()) yield* jsonFiles(p); else if (f.endsWith(".json")) yield p; } }
const ecoFile = (eco) => join(OSV_DIR, `${eco.replace(/[^A-Za-z0-9.-]/g, "_")}.jsonl`);
const err = (code) => Object.assign(new Error(code), { code });
const docOf = (o, eco) => ({ src: "osv", doc: o.doc, at: o.at, url: o.url, eco, packages: o.packages, lines: o.lines });
const addStats = (agg, s) => { for (const [k, v] of Object.entries(s || {})) agg[k] = (agg[k] || 0) + v; };

/** The ids modified since `since`: the head of modified_id.csv read in byte ranges until it reaches `since` (or the whole
 *  list when there is no checkpoint, the server ignores ranges, or the list turns out not to be newest first). */
export async function modifiedSince(url, since, chunk = 512 * 1024, maxBytes = 64e6) {
  const all = [];
  let off = 0, text = "";
  for (;;) {
    const r = await politeFetch(url, { headers: { ...UA, ...(since ? { range: `bytes=${off}-${off + chunk - 1}` } : {}) } }, { timeoutMs: 5 * 6e4 });
    if (r.status === 416) break;
    if (!r.ok) throw err(`http_${r.status}`);
    const body = await r.text(), whole = r.status !== 206;
    text += body; off += Buffer.byteLength(body);
    const cut = whole ? text.length : text.lastIndexOf("\n") + 1;
    const entries = R.parseModifiedIds(text.slice(0, cut)); text = text.slice(cut);
    for (const e of entries) all.push(e);   // never push(...entries): npm's list is longer than a call's argument limit
    if (whole || body.length < chunk) break;
    if (all.length > 1 && R.timeKey(all[0].at) < R.timeKey(all[all.length - 1].at)) return modifiedSince(url, "", chunk, maxBytes);   // not newest first: read it all
    if (R.osvChanged(entries, since).done || off >= maxBytes) break;
  }
  return all;
}

async function fetchRecords(base, eco, ids, { concurrency = 8, deadline }) {
  const got = new Map(), failed = [];
  let i = 0;
  const worker = async () => {
    while (i < ids.length && Date.now() < deadline) {
      const id = ids[i++];
      try { got.set(id, await get(`${base}/${encodeURIComponent(eco)}/${encodeURIComponent(id)}.json`, { as: "json", timeoutMs: 30000, retries: 1, key: `osv-${eco}` })); }
      catch (e) { if (e && e.code === "http_404") got.set(id, null); else failed.push(id); }
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  return { got, failed, left: ids.slice(i) };
}

async function bootstrapZip(base, eco, maxBytes) {
  const tmp = join(RDIR, `.osv-${process.pid}`);
  try {
    const r = await politeFetch(`${base}/${encodeURIComponent(eco)}/all.zip`, { headers: UA }, { timeoutMs: 15 * 6e4 });
    if (!r.ok) throw err(`http_${r.status}`);
    const len = Number(r.headers.get("content-length")) || 0; if (len > maxBytes) throw err(`too_large_${Math.round(len / 1e6)}MB`);
    const buf = Buffer.from(await r.arrayBuffer());
    rmSync(tmp, { recursive: true, force: true }); mkdirSync(join(tmp, "x"), { recursive: true });
    writeFileSync(join(tmp, "all.zip"), buf);
    // OSV's zip is unpacked by the system's unzip into its own empty folder; the files are only ever read as JSON data
    const u = spawnSync("unzip", ["-qq", "-o", join(tmp, "all.zip"), "-d", join(tmp, "x")], { stdio: ["ignore", "ignore", "pipe"], maxBuffer: 1 << 20 });
    if (u.status !== 0) throw err(`unzip_${u.status}`);
    const docs = new Map(), agg = {}; let records = 0;
    for (const p of jsonFiles(join(tmp, "x"))) {
      records++; let doc; try { doc = JSON.parse(readFileSync(p, "utf8")); } catch { agg.bad_json = (agg.bad_json || 0) + 1; continue; }
      const o = R.osvRanges(doc); addStats(agg, o.stats);
      if (o.lines.length) docs.set(o.doc, docOf(o, eco));
    }
    return { docs, agg, records, zip_bytes: buf.length };
  } finally { rmSync(tmp, { recursive: true, force: true }); }
}

async function osvCmd() {
  const cfg = readJson(join(ROOT, "config", "match", "osv.json"), {}) || {}, force = process.argv.includes("--force"), budget = (Number(arg("minutes", 15)) || 15) * 6e4;
  const st = readJson(STATE, {}) || {}; st.osv ||= {};
  const meta = readMeta(); (meta.counts.osv ||= {}); (meta.files ||= {}).osv ||= {};
  const base = String(cfg.base || "https://osv-vulnerabilities.storage.googleapis.com").replace(/\/$/, ""), every = (Number(cfg.every_hours) || 1) * 36e5, maxBytes = (Number(cfg.max_zip_mb) || 100) * 1e6;
  const perRun = Number(cfg.max_records_per_run) || 5000, hold = new Set(Array.isArray(cfg.hold) ? cfg.hold : []), zipFirst = new Set(Array.isArray(cfg.bootstrap_zip) ? cfg.bootstrap_zip : []);
  let read = 0;
  for (const eco of Array.isArray(cfg.ecosystems) ? cfg.ecosystems : []) {
    const hk = `osv:${eco}`, file = ecoFile(eco), s = (st.osv[eco] ||= {});
    if (hold.has(eco)) { meta.counts.osv[eco] = { ...(meta.counts.osv[eco] || {}), held: true }; continue; }
    if (Date.now() - T0 > budget) { console.log(`  ${eco}: time budget spent, next run`); continue; }
    if (!due(meta.sources[hk])) { console.log(`  ${eco}: backing off until ${meta.sources[hk].next_try_at}`); continue; }
    if (!force && s.checkpoint && !(s.queue || []).length && s.checked_at && Date.now() - Date.parse(s.checked_at) < every) continue;
    try {
      const docs = new Map(); for await (const d of readDocs(file)) docs.set(d.doc, d);
      const agg = {}; let fetched = 0, note = "";
      if (!s.checkpoint && zipFirst.has(eco)) {
        // bootstrap by one download; the checkpoint is set before it, so anything changed meanwhile is read next run
        const t0 = nowIso(), z = await bootstrapZip(base, eco, maxBytes);
        docs.clear(); for (const [k, v] of z.docs) docs.set(k, v); addStats(agg, z.agg);
        Object.assign(s, { mode: "zip", checkpoint: t0, queue: [], bootstrapped_at: nowIso(), zip_bytes: z.zip_bytes, records: z.records });
        note = `bootstrap: all.zip ${Math.round(z.zip_bytes / 1e6)} MB, ${z.records} record(s)`;
      } else {
        const list = await modifiedSince(`${base}/${encodeURIComponent(eco)}/modified_id.csv`, s.checkpoint || "");
        const ch = R.osvChanged(list, s.checkpoint || "");
        if (!s.checkpoint) { Object.assign(s, { mode: "records", bootstrapped_at: nowIso(), listed: list.length }); note = `bootstrap: ${list.length} id(s) listed, ${ch.ids.length} can name a CVE`; }
        s.queue = [...new Set([...(s.queue || []), ...ch.ids])]; s.checkpoint = ch.newest || s.checkpoint || nowIso();
        const todo = s.queue.slice(0, perRun), res = await fetchRecords(base, eco, todo, { deadline: T0 + budget });
        for (const [id, doc] of res.got) {
          fetched++;
          const o = doc ? R.osvRanges(doc) : null; if (o) addStats(agg, o.stats);
          if (o && o.lines.length) docs.set(o.doc, docOf(o, eco)); else docs.delete(id);
        }
        s.queue = [...res.failed, ...res.left, ...s.queue.slice(todo.length)];
        if (res.failed.length && !res.got.size) throw err(`records_failed_${res.failed.length}`);
        note = `${note ? note + "; " : ""}${ch.ids.length} changed, ${fetched} fetched, ${s.queue.length} queued`;
      }
      s.checked_at = nowIso();
      const out = [...docs.values()].sort((a, b) => (a.doc < b.doc ? -1 : 1));
      writeDocs(file, out);
      const ranges = out.reduce((a, d) => a + d.lines.reduce((b, l) => b + l.e.reduce((c, e) => c + e.ranges.length, 0), 0), 0);
      meta.counts.osv[eco] = { mode: s.mode, docs: out.length, lines: out.reduce((a, d) => a + d.lines.length, 0), ranges, cves: new Set(out.flatMap((d) => d.lines.map((l) => l.cve))).size,
        queued: (s.queue || []).length, checkpoint: s.checkpoint, ...(s.zip_bytes ? { bootstrap_zip_bytes: s.zip_bytes } : {}), last_run: { fetched, stats: agg } };
      meta.files.osv[eco] = size(file);
      health(meta, hk, { ok: true, items: out.length }); read++;
      console.log(`  ${eco}: ${note}; ${out.length} record(s) with a CVE and a range, ${ranges} range(s), stored ${Math.round(size(file) / 1e5) / 10} MB`);
    } catch (e) {
      health(meta, hk, { ok: false, error: String((e && (e.code || e.message)) || "error") });
      console.log(`  ${eco}: FAILED ${(e && (e.code || e.message)) || e}; the last good ranges are kept`);
    }
  }
  mkdirSync(RDIR, { recursive: true }); writeJson(STATE, st);
  const tot = Object.values(meta.counts.osv).reduce((a, x) => ({ docs: a.docs + (x.docs || 0), ranges: a.ranges + (x.ranges || 0) }), { docs: 0, ranges: 0 });
  saveMeta(meta, `OSV: ${tot.docs} records with a CVE, ${tot.ranges} ranges`);
  console.log(`RANGES OSV: ${read} ecosystem(s) read; ${tot.docs} record(s), ${tot.ranges} range(s) on file.`);
}

/* ---------- KEV ---------- */

/** The product dictionary as written to data/products (scripts/products.mjs build), for looking up ids (also read by
 *  scripts/match-gold.mjs). */
export function loadDictionary(dir = join(DATA, "products")) {
  const d = { products: new Map(), aliases: new Map(), purl: new Map(), vendors: readJson(join(dir, "vendors.json"), {}) || {}, config: { vendors: readJson(join(ROOT, "config", "match", "vendors.json"), null) } };
  for (const f of existsSync(join(dir, "products")) ? readdirSync(join(dir, "products")) : []) for (const p of (readJson(join(dir, "products", f), {}) || {}).products || []) { d.products.set(p.id, p); for (const u of p.purl || []) if (!d.purl.has(u)) d.purl.set(u, p.id); for (const c of p.cpe || []) if (!d.products.has(c)) d.products.set(c, p); }
  for (const f of existsSync(join(dir, "aliases")) ? readdirSync(join(dir, "aliases")) : []) for (const a of (readJson(join(dir, "aliases", f), {}) || {}).aliases || []) d.aliases.set(a.k, a.to);
  return d;
}
/** A range record's product_ref -> {id, strength, via (cpe | package | alias)} in a dictionary loadDictionary read: its CPE id (A), its package URL (A),
 *  else its vendor and name through the alias index (that alias's strength), else null (also ambiguous names). */
export function idForRef(dict, ref) {
  if (!ref) return null;
  for (const c of ref.cpe || []) { const p = dict.products.get(c); if (p) return { id: p.id, strength: "A", via: "cpe" }; }
  const pu = ref.purl ? P.purlBase(ref.purl) : ref.package ? P.purlFromPackage(ref.package, ref.collection) : null; if (pu && dict.purl.has(pu)) return { id: dict.purl.get(pu), strength: "A", via: "package" };
  const name = ref.product || ref.package; if (!name || !dict.aliases.size) return null;
  const x = P.resolveName(dict, ref.vendor || "", name); return x && x.id ? { id: x.id, strength: x.strength || "C", via: "alias" } : null;
}
async function kevCmd() {
  const meta = readMeta(), hk = "kev";
  try {
    // the catalog: CISA's own file cached by scripts/products.mjs fetch, and data/kev for anything it lacks
    const cat = readJson(KEV_CATALOG, null), entries = new Map();
    for (const k of (cat && cat.entries) || []) if (k && k.cve) entries.set(k.cve, { cve: k.cve, vendor: k.vendor || "", product: k.product || "", added: k.added || "", ransom: !!k.ransom });
    for (const f of existsSync(join(DATA, "kev")) ? readdirSync(join(DATA, "kev")).filter((f) => /^CVE-.*\.json$/.test(f)) : []) { const k = readJson(join(DATA, "kev", f), null); const id = (k && k.cve) || f.replace(/\.json$/, ""); if (k && !entries.has(id)) entries.set(id, { cve: id, vendor: k.vendor || "", product: k.product || "", added: String(k.date_added || k.added || "").slice(0, 10), ransom: false }); }
    if (!entries.size) throw Object.assign(new Error("no KEV catalog on file"), { code: "no_catalog" });
    const want = new Set(entries.keys()), recs = new Map();
    const addR = (r) => { if (!want.has(r.cve)) return; if (!recs.has(r.cve)) recs.set(r.cve, []); recs.get(r.cve).push(r); };
    for (const f of existsSync(CORPUS) ? readdirSync(CORPUS).filter((f) => /^\d{4}\.jsonl$/.test(f)) : []) for await (const row of readDocs(join(CORPUS, f))) if (row && want.has(row.id)) for (const r of rangeRecords(row)) addR(r);
    for await (const d of readDocs(CSAF_FILE)) for (const l of d.lines || []) if (want.has(l.cve)) R.expandLine(l).forEach(addR);
    const seen = new Set();
    for (const f of osvFiles()) for await (const d of readDocs(f)) { if (seen.has(d.doc)) continue; seen.add(d.doc); for (const l of d.lines || []) if (want.has(l.cve)) R.expandLine(l).forEach(addR); }
    const dict = loadDictionary(), VT = dict.config.vendors;
    const idFor = (ref) => { const x = idForRef(dict, ref); return x ? x.id : null; };
    const keyFor = (v, p) => `${v ? P.W.normVendor(v, VT, p) : ""}|${P.W.aliasKey(P.W.splitName(p || "", { vendor: v || "", vendors: VT }))}`;
    const lines = R.kevLines([...entries.values()], { rangesFor: (c) => recs.get(c) || [], idFor, keyFor });
    writeDocs(KEV_FILE, lines);
    const c = { entries: lines.length, covered_by_id: lines.filter((l) => l.covered === "id").length, covered_by_name: lines.filter((l) => l.covered === "name").length, kev_ranges: lines.filter((l) => !l.covered).length,
      with_any_range: lines.filter((l) => l.sources.length).length, dictionary_products: dict.products.size, catalog_at: (cat && cat.at) || null };
    meta.counts.kev = c; (meta.files ||= {}).kev = size(KEV_FILE);
    health(meta, hk, { ok: true, items: lines.length });
    saveMeta(meta, `KEV: ${c.entries} entries, ${c.kev_ranges} with no range from any source (all-versions kev range)`);
    console.log(`RANGES KEV: ${c.entries} entries; covered by a range of the same product ${c.covered_by_id} (id) + ${c.covered_by_name} (name); ${c.kev_ranges} given an all-versions kev range.`);
  } catch (e) {
    health(meta, hk, { ok: false, error: String((e && (e.code || e.message)) || "error") });
    saveMeta(meta, `KEV ranges failed: ${(e && (e.code || e.message)) || e}`);
    console.log(`RANGES KEV: FAILED ${(e && (e.code || e.message)) || e}; the last good file is kept`); process.exitCode = 1;
  }
}

function stats() {
  const m = readJson(META, null);
  if (!m) { console.log("no range sources on file yet (data/ranges/meta.json)"); return; }
  console.log(JSON.stringify({ updated_at: m.updated_at, counts: m.counts, files: m.files, failing: Object.entries(m.sources || {}).filter(([, h]) => h && h.ok === false).map(([k, h]) => `${k}: ${h.error} (${h.fails})`) }, null, 2));
}

async function main() {
  defaultGate().setBudget((Number(arg("minutes", 15)) || 15) * 6e4);   // Crawl-delay waits stay inside the run's own budget
  const cmd = process.argv[2];
  if (cmd === "csaf") return csafCmd();
  if (cmd === "osv") return osvCmd();
  if (cmd === "kev") return kevCmd();
  if (cmd === "stats") return stats();
  console.error("usage: ranges.mjs csaf [--max N] [--minutes M] | osv [--force] [--minutes M] | kev | stats"); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
