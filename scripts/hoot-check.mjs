// The Hoot check (owner, 2026-11-29). No AI model. Run in CI (npm run hoot) and by the Hoot desk.
//   node scripts/hoot-check.mjs lint                       content rules for config/hoot/*.json; exit 1 on any problem
//   node scripts/hoot-check.mjs test [--kb <path>] [--update-baseline] [--show]
//        runs config/hoot/tests.json through the real engine (site/hoot-engine.js) against the pinned fixture
//        tests/fixtures/hoot/kb.json (so a pull request never fails because live data moved); exit 1 when the pass rate is
//        below config/hoot/baseline.json. --update-baseline raises the baseline to today's rate (never lowers it).
import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { NOCODE } from "./lib/validate.mjs";
import { loadEngine, loadBrain } from "./lib/hoot-load.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const PLACEHOLDERS = ["today", "week", "sev3_week", "n", "top_country", "top_actor", "first_title", "first_date", "country", "actor", "cve", "sector", "window", "name", "honesty"];
// official reporting pages and CyberView itself: the only places Hoot links outside a record
export const LINK_HOSTS = /^https:\/\/((www\.)?(antifraudcentre-centreantifraude\.ca|cyber\.gc\.ca|canada\.ca|rcmp\.ca|ic3\.gov|reportfraud\.ftc\.gov|identitytheft\.gov|cisa\.gov|actionfraud\.police\.uk|report\.ncsc\.gov\.uk|ncsc\.gov\.uk|cyber\.gov\.au|scamwatch\.gov\.au|europol\.europa\.eu|enisa\.europa\.eu|cyberview\.tools))(\/|$)/;
const SERIOUS = ["hacked", "refuse_attack", "notes_updating"];

function textsOf(brain) {
  const out = [];
  for (const [k, v] of Object.entries(brain.lines || {})) if (Array.isArray(v)) v.forEach((t, i) => out.push([`lines.${k}[${i}]`, t]));
  for (const it of (brain.intents && brain.intents.intents) || []) for (const f of ["say", "then"]) ((it.answer || {})[f] || []).forEach((t, i) => out.push([`intents.${it.id}.${f}[${i}]`, t]));
  if (brain.persona && brain.persona.honesty) out.push(["persona.honesty", brain.persona.honesty]);
  for (const [i, f] of ((brain.faq && brain.faq.items) || []).entries()) out.push([`faq[${i}].q`, f.q], [`faq[${i}].a`, f.a]);
  return out;
}

/** Content rules. Returns a list of "where: problem" strings (empty when clean). */
export function lint(brain) {
  const p = [], marks = ((brain.persona || {}).pun_markers || []).map((m) => m.toLowerCase());
  for (const [where, t] of textsOf(brain)) {
    if (typeof t !== "string" || !t.trim()) { p.push(`${where}: empty`); continue; }
    if (t.length > 520) p.push(`${where}: longer than 520 characters`);
    if (/[<>]/.test(t)) p.push(`${where}: markup is not allowed in Hoot's lines`);
    if (/https?:\/\/|www\./i.test(t)) p.push(`${where}: no link in a line (links belong in report-to.json or a record)`);
    if (NOCODE.test(t)) p.push(`${where}: looks like an attack command or code`);
    for (const m of t.matchAll(/\{([a-z0-9_]+)\}/g)) if (!PLACEHOLDERS.includes(m[1])) p.push(`${where}: unknown placeholder {${m[1]}}`);
  }
  for (const k of SERIOUS) for (const [i, t] of ((brain.lines || {})[k] || []).entries()) if (marks.some((m) => String(t).toLowerCase().includes(m))) p.push(`lines.${k}[${i}]: a pun in a serious pool`);
  for (const [k, v] of Object.entries(brain.lines || {})) if (/_alert$/.test(k) && Array.isArray(v)) v.forEach((t, i) => { if (marks.some((m) => String(t).toLowerCase().includes(m))) p.push(`lines.${k}[${i}]: a pun in an alert pool`); });
  const ids = new Set();
  for (const it of (brain.intents && brain.intents.intents) || []) {
    if (!it.id || ids.has(it.id)) p.push(`intents: missing or duplicate id ${it.id}`); ids.add(it.id);
    const a = it.answer || {};
    for (const pool of [a.pool, a.empty, ...Object.values(a.pool_by || {})].filter(Boolean)) if (!Array.isArray((brain.lines || {})[pool])) p.push(`intents.${it.id}: pool ${pool} does not exist`);
    for (const l of a.links_static || []) if (!/^(\.\/|[a-z-]+\.html)/.test(l.url || "") && !LINK_HOSTS.test(l.url || "")) p.push(`intents.${it.id}: link ${l.url} is not a CyberView page`);
  }
  const rt = brain.report_to || {};
  for (const [cc, list] of Object.entries(rt.countries || {})) for (const l of list) if (l.url && !LINK_HOSTS.test(l.url)) p.push(`report-to.${cc}: ${l.url} is not an allowlisted official page`);
  for (const l of rt.everywhere || []) if (l.url && !LINK_HOSTS.test(l.url)) p.push(`report-to.everywhere: ${l.url} is not an allowlisted official page`);
  return p;
}

const plain = (x) => JSON.parse(JSON.stringify(x));
/** One case against one reply. Returns null when it passes, else the reason. */
export function judge(c, r, brain) {
  const e = c.expect || {}, texts = r.parts.filter((x) => x.kind === "text").map((x) => x.text), cards = (r.parts.find((x) => x.kind === "cards") || {}).cards || [];
  const links = (r.parts.find((x) => x.kind === "links") || {}).links || [];
  if ("intent" in e && r.intent !== e.intent) return `intent ${r.intent} (wanted ${e.intent})`;
  if (e.not_intent && r.intent === e.not_intent) return `intent ${r.intent} (must not be)`;
  if (e.card_type && !cards.some((x) => x.t === e.card_type)) return `no ${e.card_type} card`;
  if (e.first_card_type && (!cards[0] || cards[0].t !== e.first_card_type)) return `first card ${cards[0] && cards[0].t} (wanted ${e.first_card_type})`;
  if (e.link_contains && ![...cards.map((x) => x.url), ...links.map((x) => x.url)].some((u) => String(u).includes(e.link_contains))) return `no link containing ${e.link_contains}`;
  if (e.no_card_text && cards.some((x) => (x.title + " " + x.meta).toLowerCase().includes(e.no_card_text.toLowerCase()))) return `a card names "${e.no_card_text}"`;
  if (e.text_any && !texts.some((t) => e.text_any.some((w) => t.toLowerCase().includes(w.toLowerCase())))) return `no text with any of ${e.text_any.join(", ")}`;
  for (const n of e.none || []) {
    if (n === "cards" && cards.length) return "has cards";
    if (n === "pun" && texts.some((t) => ((brain.persona || {}).pun_markers || []).some((m) => t.toLowerCase().includes(m)))) return "has a pun";
    if (n === "claimed" && cards.some((x) => /claimed/i.test(x.meta))) return "shows a claimed record";
  }
  if (e.entity) { for (const [k, v] of Object.entries(e.entity)) if (r._ents && r._ents[k] !== v && !(r._ents[k] && r._ents[k].days === v)) return `entity ${k}=${JSON.stringify(r._ents[k])} (wanted ${v})`; }
  return null;
}

export function runTests(H, kb, brain, cases, now) {
  const fails = []; let pass = 0;
  for (const c of cases) {
    const o = { now, hour: c.hour == null ? 14 : c.hour, lang: "en", seen: !!c.seen, page: "index" };
    const k = c.alert ? { ...kb, facts: { ...kb.facts, threat: "alert" } } : kb;
    let why;
    try { const r = plain(H.answer(k, brain, c.q, o)); r._ents = plain(H.entities(c.q, kb, brain)); why = judge(c, r, brain); } catch (err) { why = "threw: " + String(err && err.message || err); }
    if (why) fails.push({ q: c.q, why }); else pass++;
  }
  return { pass, total: cases.length, pct: cases.length ? Math.round((1000 * pass) / cases.length) / 10 : 100, fails };
}

if (import.meta.url === pathToFileURL(process.argv[1] || "").href) {
  const [cmd, ...rest] = process.argv.slice(2), brain = loadBrain();
  if (cmd === "lint") {
    const p = lint(brain);
    p.forEach((x) => console.error(x));
    console.log(p.length ? `hoot lint: ${p.length} problem(s)` : "hoot lint: clean");
    process.exit(p.length ? 1 : 0);
  } else if (cmd === "test") {
    const ki = rest.indexOf("--kb"), kbPath = ki >= 0 ? rest[ki + 1] : join(ROOT, "tests", "fixtures", "hoot", "kb.json");
    const kb = JSON.parse(readFileSync(kbPath, "utf8")), now = Date.parse(kb.pinned_at || kb.built_at) || Date.now();
    const cases = JSON.parse(readFileSync(join(ROOT, "config", "hoot", "tests.json"), "utf8")).cases || [];
    const bp = join(ROOT, "config", "hoot", "baseline.json"), base = JSON.parse(readFileSync(bp, "utf8"));
    const r = runTests(loadEngine(), kb, brain, cases, now);
    if (rest.includes("--show") || r.pct < base.pass_pct) r.fails.forEach((f) => console.error(`  fail: "${f.q}" — ${f.why}`));
    console.log(`hoot tests: ${r.pass}/${r.total} (${r.pct}%), baseline ${base.pass_pct}%`);
    if (rest.includes("--update-baseline") && r.pct > base.pass_pct) { writeFileSync(bp, JSON.stringify({ ...base, pass_pct: r.pct, cases: r.total, updated_at: new Date().toISOString() }, null, 1) + "\n"); console.log(`baseline raised to ${r.pct}%`); }
    process.exit(r.pct < base.pass_pct ? 1 : 0);
  } else { console.error("usage: node scripts/hoot-check.mjs lint | test [--kb <path>] [--update-baseline] [--show]"); process.exit(2); }
}
