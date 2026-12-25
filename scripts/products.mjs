// The product dictionary for My software matching (match schema 3, design section 3): one id per product, every name the
// sources use for it, renames, release families, and the names no rule could join. Rules only: no AI model runs here (the alias
// desk's approved joins, made by scripts/match-desk.mjs and checked by a second call, are read in as aliases of strength "AI").
// Run: node scripts/products.mjs <command>
//   fetch [--minutes N]   NVD's product list (Products API 2.0) into the corpus cache (CVE_CORPUS/nvd-products.json), with
//                         the CVE step's paging and pauses: a full read the first time, resumed across runs, then only
//                         NVD's changes; and CISA's known-exploited catalog (vendor and product names, date added and
//                         ransomware use, read by scripts/ranges.mjs kev) next to it
//   build [--out DIR] [--records DIR] [--no-status]
//                         corpus + NVD's list + the Scanner's rules + CISA KEV + CSAF/OSV documents on file and the products
//                         the CSAF and OSV range sources stored (scripts/ranges.mjs, CVE_CORPUS/ranges/) -> data/products/
//                         (or DIR): products/<sha1 2 hex>.json, aliases/<first char>.json, purl.json, cpe.json, vendors.json,
//                         unresolved.json and meta.json (counts, the identity test, sources), with the alias desk's approved
//                         joins (data/match/alias) applied as aliases of strength "AI". --records reads raw CVE JSON 5
//                         records (a cvelistV5 folder) as well as, or instead of, the corpus. Stamps last_products_at.
//   stats | unresolved [--top N] | resolve "<vendor>" "<name>" [--out DIR]
// The corpus is CVE_CORPUS (default cache/cve/), kept in the GitHub Actions cache by cve.yml, which runs fetch and build
// after its NVD step. A failed build leaves the last good files in place (writeDictionary swaps the folder in whole); the
// pipeline check reports a stale last_products_at as a pipeline-alert.
import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, readJson, writeJson, nowIso, readStatus } from "./lib/store.mjs";
import * as P from "./lib/products.mjs";
import { approvedAliases, applyAiAliases } from "./lib/match-desk.mjs";
import { storedIdentities } from "./ranges.mjs";
import { politeFetch, defaultGate } from "./lib/robots.mjs";

const CORPUS = process.env.CVE_CORPUS || join(ROOT, "cache", "cve");
const NVD_FILE = join(CORPUS, "nvd-products.json"), KEV_FILE = join(CORPUS, "kev-catalog.json");
const KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
const OUT = join(DATA, "products");
const arg = (n, d) => { const i = process.argv.indexOf("--" + n); return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--") ? process.argv[i + 1] : d; };
const UA = { "user-agent": "cyberview-feeds/1.0 (+https://cyberview.tools)" };
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function fetchCmd() {
  const store = readJson(NVD_FILE, null) || P.emptyNvdStore(), key = process.env.NVD_API_KEY || "";
  const fetchJson = async (url, headers) => {
    const r = await politeFetch(url, { headers: { ...UA, ...headers } }, { timeoutMs: 120000 });
    if (r.status === 401 || r.status === 403) throw Object.assign(new Error(`HTTP ${r.status} (refused; not retried)`), { final: true });
    return r.ok ? r.json() : null;
  };
  const r = await P.fetchNvdProducts({ store, fetchJson, sleep, key, maxMinutes: Number(arg("minutes", 20)) || 20, log: (s) => console.log(s) });
  writeJson(NVD_FILE, store);
  console.log(`NVD PRODUCTS: ${r.rows} CPE name(s) read in ${r.pages} page(s)${r.full ? " (full read)" : ""}; ${Object.keys(store.products).length} vendor:product pairs on file; ${r.complete ? "up to date" : `resumes at ${store.next ?? "the next window"}`}.`);
  try {
    const j = await fetchJson(KEV_URL, {});
    if (j && Array.isArray(j.vulnerabilities)) { writeJson(KEV_FILE, { at: nowIso(), entries: j.vulnerabilities.map((v) => ({ cve: v.cveID, vendor: v.vendorProject, product: v.product, added: v.dateAdded, ransom: /^known$/i.test(v.knownRansomwareCampaignUse || "") })) }); console.log(`KEV: ${j.vulnerabilities.length} catalog entries kept for their vendor and product names.`); }
  } catch (e) { console.log(`KEV: catalog not fetched (${e.code || e.message}); the last copy and data/kev are used`); }
}

function* corpusRows() {
  if (!existsSync(CORPUS)) return;
  for (const f of readdirSync(CORPUS).filter((f) => /^\d{4}\.jsonl$/.test(f)).sort())
    for (const l of readFileSync(join(CORPUS, f), "utf8").split("\n")) { if (!l) continue; try { yield JSON.parse(l); } catch {} }
}
function* recordFiles(dir) {
  for (const f of readdirSync(dir)) { const p = join(dir, f); if (statSync(p).isDirectory()) yield* recordFiles(p); else if (/^CVE-\d{4}-\d+\.json$/.test(f)) yield p; }
}
const jsonDocs = (dir) => (existsSync(dir) ? readdirSync(dir).filter((f) => f.endsWith(".json")).sort().map((f) => readJson(join(dir, f), null)).filter(Boolean) : []);

export async function gather({ records = "" } = {}) {
  const entries = [], kevAff = new Map(), kev = [], sources = {};
  // KEV names: our data/kev files (with NVD's CPEs for the CVE) and the full catalog cached by fetch
  for (const f of existsSync(join(DATA, "kev")) ? readdirSync(join(DATA, "kev")).filter((f) => /^CVE-.*\.json$/.test(f)).sort() : []) { const k = readJson(join(DATA, "kev", f), null); if (k) kev.push({ cve: k.cve || f.replace(/\.json$/, ""), vendor: k.vendor, product: k.product, affected: k.affected || [] }); }
  const have = new Set(kev.map((k) => k.cve)), cat = readJson(KEV_FILE, null);
  for (const k of (cat && cat.entries) || []) if (k && !have.has(k.cve)) kev.push({ cve: k.cve, vendor: k.vendor, product: k.product, affected: [] });
  const want = new Set(kev.filter((k) => !k.affected.length).map((k) => k.cve));
  let rows = 0;
  for (const row of corpusRows()) {
    rows++; for (const e of P.corpusEntries(row)) entries.push(e);
    if (!want.has(row.id)) continue;
    // NVD's products for a KEV entry: nrng (CORPUS_VERSION 3) or, in an older row, aff
    const nv = row.nrng && Array.isArray(row.nrng.e) ? row.nrng.e.map((e) => ({ vendor: e.vendor, product: e.product, part: e.part })) : Array.isArray(row.aff) ? row.aff : [];
    if (nv.length) kevAff.set(row.id, nv);
  }
  for (const k of kev) if (!k.affected.length && kevAff.has(k.cve)) k.affected = kevAff.get(k.cve);
  let recs = 0;
  if (records) for (const p of recordFiles(records)) { const r = readJson(p, null); const e = P.entriesFromRecord(r); if (r) recs++; entries.push(...e); }
  const nvd = readJson(NVD_FILE, null) || P.emptyNvdStore();
  // the products named by the CSAF and OSV range sources (scripts/ranges.mjs, in the corpus cache)
  const stored = await storedIdentities();
  const psirt = (readJson(join(DATA, "psirt", "advisories.json"), {}) || {}).advisories || [], ics = (readJson(join(DATA, "ics", "advisories.json"), {}) || {}).advisories || [];
  Object.assign(sources, { range_csaf_products: stored.csafProducts.length, range_osv_packages: stored.osvPackages.length, corpus_rows: rows, records: recs, nvd_products: Object.keys(nvd.products).length, nvd_since: nvd.since, nvd_next: nvd.next, kev: kev.length, kev_catalog_at: cat ? cat.at : null });
  return {
    nvd, entries, kev, sources,
    scanner: P.scannerSeeds(await P.loadScannerRules()),
    csaf: jsonDocs(join(DATA, "psirt", "csaf")), osv: jsonDocs(join(DATA, "osv")), csafProducts: stored.csafProducts, osvPackages: stored.osvPackages,
    advisoryVendors: [...psirt, ...ics].map((a) => a && a.vendor).filter(Boolean),
    config: { vendors: readJson(join(ROOT, "config", "match", "vendors.json"), null), renames: readJson(join(ROOT, "config", "match", "renames.json"), null), schemes: readJson(join(ROOT, "config", "match", "schemes.json"), null), names: readJson(join(ROOT, "config", "match", "names.json"), null) },
  };
}

async function build() {
  const out = arg("out", OUT), inp = await gather({ records: arg("records", "") });
  // the alias desk's approved joins (data/match/alias, scripts/match-desk.mjs): aliases of strength "AI", basis ai-reviewed (3.4 step 8)
  const ai = approvedAliases(join(DATA, "match", "alias"));
  const d = P.buildDictionary(inp), applied = applyAiAliases(d, ai), identity = P.identityTest(inp, { extend: (h) => applyAiAliases(h, ai) });
  inp.sources.ai_aliases = applied.applied; inp.sources.ai_aliases_skipped = applied.skipped;
  const meta = P.writeDictionary(out, d, { builtAt: nowIso(), identity, sources: { ...inp.sources, csaf_docs: inp.csaf.length, osv_docs: inp.osv.length, scanner_seeds: inp.scanner.length } });
  if (out === OUT && !process.argv.includes("--no-status")) { const s = readStatus(); s.last_products_at = nowIso(); s.products_note = `${meta.counts.products} products, ${meta.counts.alias_keys} names, ${meta.counts.unresolved} unresolved`; writeJson(join(DATA, "status.json"), s); }
  const c = meta.counts, id = meta.identity;
  console.log(`PRODUCTS: ${c.products} product(s), ${c.alias_keys} name key(s), ${c.purls} package URL(s), ${c.cpes} CPE(s) from ${inp.entries.length} entries; ${c.unresolved} name(s) unresolved behind ${c.unresolved_cves} CVE(s); identity test ${id.correct}/${id.resolved} right of ${id.pairs} pair(s) (${id.none} not found, ${id.ambiguous} ambiguous); written to ${out}.`);
}

function show(cmd) {
  const dir = arg("out", OUT), meta = readJson(join(dir, "meta.json"), null);
  if (!meta) { console.log(`no dictionary in ${dir}: run build first`); process.exitCode = 1; return; }
  if (cmd === "stats") { console.log(JSON.stringify({ built_at: meta.built_at, counts: meta.counts, identity: meta.identity && { pairs: meta.identity.pairs, resolved: meta.identity.resolved, correct: meta.identity.correct, by_strength: meta.identity.by_strength, trusted_b_vendors: meta.identity.trusted_b_vendors }, sources: meta.sources }, null, 2)); return; }
  if (cmd === "unresolved") { const u = readJson(join(dir, "unresolved.json"), { top: [] }); for (const x of u.top.slice(0, Number(arg("top", 40)) || 40)) console.log(`${String(x.cves).padStart(6)}  ${x.vendor || "(no vendor)"} | ${x.product}  -> ${x.id || "(ambiguous)"}  [${x.reason}]`); console.log(`${u.names} name(s) behind ${u.cves_distinct} CVE(s); every name is in ${dir}/unresolved/`); return; }
}

function resolveCmd(vendor, name) {
  const dir = arg("out", OUT), d = { aliases: new Map(), products: new Map(), vendors: readJson(join(dir, "vendors.json"), {}), config: { vendors: readJson(join(ROOT, "config", "match", "vendors.json"), null) } };
  for (const f of existsSync(join(dir, "aliases")) ? readdirSync(join(dir, "aliases")) : []) for (const a of readJson(join(dir, "aliases", f), { aliases: [] }).aliases) d.aliases.set(a.k, a.to);
  console.log(JSON.stringify(P.resolveName(d, vendor || "", name || ""), null, 2));
}

async function main() {
  const [cmd, a, b] = process.argv.slice(2);
  if (cmd === "fetch") { defaultGate().setBudget((Number(arg("minutes", 20)) || 20) * 6e4); return fetchCmd(); }
  if (cmd === "build") return build();
  if (cmd === "stats" || cmd === "unresolved") return show(cmd);
  if (cmd === "resolve") return resolveCmd(a, b);
  console.error('usage: products.mjs fetch [--minutes N] | build [--out DIR] [--records DIR] [--no-status] | stats | unresolved [--top N] | resolve "<vendor>" "<name>"'); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
