// The research backlog, kept at zero by rule and by assignment. No AI model. Run: node scripts/backlog.mjs <command>
// A story the collectors found is "backlog" until it is an event, an update to one, or closed with a reason.
// Left alone, weak stories simply expired unread after 72 hours while the count sat in the hundreds.
//   status [--json]   how many stories are waiting, by kind, and how old the oldest is (the status page and the guard read this)
//   auto              closes what a rule can decide without reading anything: routine bulletins with no sign of exploitation,
//                     commentary, bare database rows, and reports published more than six days ago. Safe to run every collection.
//   plan [--per 40]   splits every remaining story into batches for the backlog triagers (data/backlog-plan.json, working file)
//   apply [--per 2]   after the triagers: closes what they rejected (with their reasons) and writes the researchers' plan
//                     (data/sweep-plan.json, the same file the sweep uses, so job-prompt.mjs researcher --batch N works)
// Nothing here writes or changes an event: it only closes stories with a logged reason, or assigns them.
import { deepReason } from "./lib/routing.mjs";
import { existsSync, readdirSync, readFileSync, appendFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { DATA, ROOT, readJson, writeJson, writeRunLog, nowIso, readStatus, listEventFiles, runDays, dayAgo } from "./lib/store.mjs";
import { onFileSlug } from "./lib/gates.mjs";
import { build, isOpen } from "./fuse.mjs";

// a regulator's breach notice (kind "breach-notice", scripts/breaches.mjs) is NOT a row: it is the official confirmation, read by an agent
const ROWS = ["cve", "breach-db", "status"];
// a crypto-hack archive row (scripts/crypto-hacks.mjs, via "slowmist-hacked") is a database row that records a theft that
// happened, not a bare listing: it is read like a report of exploitation, never closed unread as a row
const READ_ROWS = ["slowmist-hacked"];
const bareRow = (l) => ROWS.includes(l.kind) && !READ_ROWS.includes(l.via);
/** Pure: why a rule can close this story without anyone reading it, or "" when a person or agent has to look. */
export function autoReason(s, now = Date.now()) {
  if (s.claim_only) return "";                                                    // leak-site claims are their own queue
  if (s.out_of_scope) return s.out_of_scope;                                      // owner, 2026-12-10: scripts/lib/scope.mjs
  if (s.kinds.includes("exploited")) return "";                                   // never by rule: exploited flaws
  // database rows only (NVD, OSV, GitHub advisories and their mirrors count as "publishers" but report nothing): closed even
  // when three or more databases list the flaw. Researchers read 41 such stories from 3 to 5 December and skipped every one
  // ("database row, no exploitation"); a flaw that is exploited, or that any report or advisory covers, still goes to a reader.
  if (s.leads.length && s.leads.every(bareRow)) return "a bare database row with no report of exploitation";
  if (s.publishers >= 3) return "";                                                // never by rule: well-reported stories
  const ageH = (now - Date.parse(s.published)) / 36e5;
  if (s.dated && ageH > 6 * 24) return "published more than six days ago: older than the map window";
  if (s.explainer) return "commentary, advice or an explainer, not an event";
  if (s.routine && !s.tiers.includes("gov")) return "a routine vendor bulletin with no sign of exploitation";
  if (s.routine && s.publishers <= 1 && !s.incident) return "a routine advisory repeated by one agency, with no sign of exploitation";
  // the owner's rule (2026-11-19): agents read incidents, exploited flaws, official sources and anything two publishers report;
  // a single news item whose headline reports nothing that happened is closed here, at once, with this reason
  // English headlines only: the word lists cannot judge other languages, and those are where coverage is thinnest
  if (s.publishers <= 1 && !s.eventlike && s.langs.every((l) => !l || l === "en") && !s.tiers.some((t) => t === "gov" || t === "vendor")) return "a single-source item whose headline reports no incident, exploitation or official action";
  return "";
}
/** Pure: "already on file: <event id>" for a story fuse.mjs matched to an event while some of its leads are still unlogged, else "". */
export const onFile = (s) => s.event && s.open > 0 && !s.claim_only ? `already on file: ${s.event}` : "";
/** Pure: closures.jsonl lines -> Map(story id -> { event, urls }) for the stories whose LATEST closure within `hours` hours
 *  was "already on file: <event>" and whose event exists (10 Dec 2026). A story found on file reopens when new pages about the
 *  same incident arrive; the triager keeps stories of three or more publishers by design, so these went back to research
 *  every run (11 of the 16 stories planned at 13:54 UTC on 10 Dec had been closed as on file earlier that day, Greece's tax
 *  portal and Nestle more than once) and the run added 1 event. Their new pages belong to the updater, not a researcher. */
export function reopenedOnFile(lines, eventIds, now = Date.now(), hours = 48) {
  const latest = new Map();
  for (const c of lines || []) {
    const sid = c && c.story, t = Date.parse((c && c.at) || "");
    if (!sid || !(t > 0) || now - t > hours * 36e5) continue;
    const prev = latest.get(sid);
    if (!prev || t >= prev.t) latest.set(sid, { t, event: onFileSlug(c.reason), urls: new Set(Array.isArray(c.urls) ? c.urls : []) });
  }
  const out = new Map();
  for (const [sid, v] of latest) if (v.event && eventIds.has(v.event)) out.set(sid, { event: v.event, urls: v.urls });
  return out;
}
/** Pure: is this open story still the one that was closed on file? Story ids can carry over when leads regroup (on 10 Dec a
 *  story closed as Greece's tax portal later led with US unemployment systems), so it counts only when at least `min` of its
 *  current pages were among the closed ones; anything else may be a new incident and stays with research. */
export function sameAsClosed(s, prior, min = 0.5) {
  const urls = (s && s.urls) || [];
  if (!prior || !urls.length || !prior.urls.size) return false;
  return urls.filter((u) => prior.urls.has(u)).length / urls.length >= min;
}
/** The closures.jsonl lines of the last `days` days (one JSON object per line; unreadable lines are skipped). */
function closureLines(days = 2) {
  const out = [], runs = join(DATA, "runs");
  if (existsSync(runs)) for (const d of runDays(runs, dayAgo(days))) {
    const f = join(runs, d, "closures.jsonl"); if (!existsSync(f)) continue;
    for (const line of readFileSync(f, "utf8").split("\n")) { if (line) try { out.push(JSON.parse(line)); } catch {} }
  }
  return out;
}
/** Pure: a triager's answer -> what apply does with it (2026-12-01). An answer "already on file: <event id>" closes the story
 *  only when that event exists: a model can misremember an id, and a story closed against a missing event would be lost.
 *  -> { act: "close" | "keep", why, event } */
export function triageVerdict(why, s, eventIds) {
  const w = String(why || ""), m = /already on file: ([a-z0-9][a-z0-9-]{2,119})/.exec(w.toLowerCase());
  if (w.length < 8 || (s.kinds || []).includes("exploited") || s.publishers >= 3) return { act: "keep", why: "" };
  if (m && !eventIds.has(m[1])) return { act: "keep", why: `on-file id not found: ${m[1]}` };
  return { act: "close", why: "triage: " + w, event: m ? m[1] : "" };
}
/** Pure: the stories that still need a decision, strongest and newest first, incidents before everything else. */
export function backlog(stories, now = Date.now()) {
  return stories.filter((s) => isOpen(s) && !s.claim_only && !autoReason(s, now))
    .sort((a, b) => (b.incident - a.incident) || b.score - a.score || (a.published < b.published ? 1 : -1));
}
/** Pure: the numbers the status page and the guard show. */
export function summary(stories, now = Date.now()) {
  const open = stories.filter(isOpen), work = backlog(stories, now), ages = work.map((s) => (now - Date.parse(s.waiting_since || s.first_seen)) / 36e5).filter(isFinite);
  return { at: new Date(now).toISOString().replace(/\.\d+Z$/, "Z"), waiting: work.length, incidents: work.filter((s) => s.incident).length, strong: work.filter((s) => s.score >= 12).length,
    closable_by_rule: open.filter((s) => autoReason(s, now)).length, claims: open.filter((s) => s.claim_only).length, oldest_hours: ages.length ? Math.round(Math.max(...ages)) : 0,
    oldest_incident_hours: Math.round(Math.max(0, ...work.filter((s) => s.incident).map((s) => (now - Date.parse(s.waiting_since || s.first_seen)) / 36e5).filter(isFinite))) };
}
/** Pure: the run-log lines that close these stories. Every still-open link is logged (that is what closes it); links that
 *  are already handled add nothing. Until 2026-11-24 this logged the first 40 links of a story, so a story of more than 40
 *  whose first 40 were already handled kept its open links forever and was "closed" again at every collection. */
export function closeLines(items) {
  return items.flatMap(({ s, why }) => (Array.isArray(s.open_urls) ? s.open_urls : s.urls).slice(0, 500)
    .map((u) => ({ title: String(s.title).slice(0, 120), url: u, reason: `story ${s.id}: ${why}`.slice(0, 220) })));
}
const closeAll = (job, items) => items.length ? writeRunLog(job, { started_at: nowIso(), finished_at: nowIso(), model: null, skipped: closeLines(items) }) : null;
const answerFiles = () => existsSync(DATA) ? readdirSync(DATA).filter((f) => /^backlog-triage-\d+\.json$/.test(f)) : [];
const resortFiles = () => existsSync(DATA) ? readdirSync(DATA).filter((f) => /^backlog-triage-r\d+\.json$/.test(f)) : [];
/** Re-sort (owner, 10 Dec 2026: "get through the entire backlog now ... so we are current and stay new"): the sorter kept
 *  96% of what it read (2,816 of 2,920 waiting stories were "kept"), so the backlog only grew. Stories kept more than
 *  `catch_up.resort_after_hours` hours ago are sorted once more with stricter rules (scripts/job-prompt.mjs RESORT), in
 *  their own answers files so an old "keep" cannot outvote the new verdict. data/resorted.json records each story re-sorted
 *  (an object keyed by story id, like sorted.json) so none is sorted a third time. */
export const RESORTED = "resorted.json";
export const resortAfterHours = (pipe) => { const h = Number(((pipe || {}).catch_up || {}).resort_after_hours); return isFinite(h) && h > 0 ? h : 0; };
/** Pure: the kept stories due a re-sort, oldest keep first: kept (sorted.json) more than `hours` ago and never re-sorted. */
export function resortDue(queue, sorted = {}, resorted = {}, hours = 12, now = Date.now()) {
  if (!(hours > 0)) return [];
  return queue.filter((s) => { const t = Date.parse((sorted || {})[s.id] || ""); return t > 0 && now - t > hours * 36e5 && !Object.prototype.hasOwnProperty.call(resorted || {}, s.id); })
    .sort((a, b) => Date.parse(sorted[a.id]) - Date.parse(sorted[b.id]));
}
function resortAnswers() {
  const m = new Map();
  for (const f of resortFiles()) { const r = readJson(join(DATA, f), null); if (!r) continue;
    (r.keep || []).forEach((id) => { const k = String(id && id.id || id); if (!m.has(k)) m.set(k, ""); });
    (r.close || []).forEach((c) => { if (c && c.id) m.set(String(c.id), String(c.reason || "").replace(/\s+/g, " ").trim().slice(0, 160)); }); }
  return m;
}
/** Every triage answer on disk, by story id: "" = keep, otherwise the reason to close. A keep always wins over a close. */
function answers() {
  const m = new Map();
  for (const f of answerFiles()) { const r = readJson(join(DATA, f), null); if (!r) continue;
    (r.close || []).forEach((c) => { if (c && c.id && !m.has(String(c.id))) m.set(String(c.id), String(c.reason || "").replace(/\s+/g, " ").trim().slice(0, 160)); });
    (r.keep || []).forEach((id) => m.set(String(id && id.id || id), "")); }
  return m;
}
// Stories a triager read and kept as worth research (2026-12-05): { "<story id>": "<when>" }, COMMITTED on the data branch
// (backlog-kept.json is a working file and never leaves the machine that wrote it), so a sort on GitHub Actions (job "sort")
// and the launcher share the verdicts: a kept story is never sorted twice, and the research plan takes it at once. An object
// keyed by story id, so two writers merge by key (scripts/lib/conflicts.mjs). Entries go when the story is no longer open or
// after SORTED_DAYS.
export const SORTED = "sorted.json", SORTED_DAYS = 7;
export const readSorted = () => readJson(join(DATA, SORTED), {}) || {};
/** Pure: the sorted record after a sort: `keep` ids added at `at`, closed or old entries dropped (open: Set of open ids). */
export function nextSorted(prev = {}, keep = [], open = new Set(), at = nowIso(), now = Date.now()) {
  const out = {};
  for (const [id, t] of Object.entries(prev || {})) if (open.has(id) && now - Date.parse(t) < SORTED_DAYS * 864e5) out[id] = t;
  for (const id of keep) if (open.has(id)) out[id] = out[id] || at;
  return out;
}
const opt = (name, def) => { const i = process.argv.indexOf("--" + name); return i > 0 ? process.argv[i + 1] : def; };

function main() {
  const cmd = process.argv[2] || "status", d = build();
  if (cmd === "status") {
    const s = summary(d.stories);
    if (process.argv.includes("--json")) { console.log(JSON.stringify(s)); return; }
    console.log(`BACKLOG: ${s.waiting} stories need a decision (${s.incidents} read like incidents, ${s.strong} strong); oldest ${s.oldest_hours} h. ${s.closable_by_rule} more can be closed by rule (run: backlog.mjs auto). ${s.claims} leak-site claims go to the claims desk (claims-desk.mjs).`);
    return;
  }
  if (cmd === "auto") {
    // a story that matched an event on file (same words, same CVE, or a name only that event has, in any language) is
    // closed with that event's id: its new pages still reach an updater through scripts/updates.mjs, which matches the same way
    const items = d.stories.filter(isOpen).map((s) => ({ s, why: autoReason(s) })).filter((x) => x.why)
      .concat(d.stories.filter((s) => onFile(s)).map((s) => ({ s, why: onFile(s) })));
    // reopened on file: closed against the same event again, and closures.jsonl hands its new pages to the updater
    let again = [];
    try {
      const ids = new Set(listEventFiles().map((f) => f.e && f.e.id).filter(Boolean)), done = new Set(items.map((x) => x.s.id));
      const prior = reopenedOnFile(closureLines(2), ids);
      again = d.stories.filter((s) => isOpen(s) && !s.claim_only && !done.has(s.id) && sameAsClosed(s, prior.get(s.id)))
        .map((s) => ({ s, why: `already on file: ${prior.get(s.id).event} (reopened by new reporting; its pages go to the updater)`, event: prior.get(s.id).event }));
      if (again.length) {
        const dir = join(DATA, "runs", nowIso().slice(0, 10)); mkdirSync(dir, { recursive: true });
        appendFileSync(join(dir, "closures.jsonl"), again.map((c) => JSON.stringify({ at: nowIso(), story: c.s.id, title: String(c.s.title).slice(0, 120), reason: c.why, urls: c.s.urls })).join("\n") + "\n");
      }
    } catch (e) { console.log(`BACKLOG AUTO: reopened-on-file check skipped (${e.message})`); }
    items.push(...again);
    closeAll("backlog-auto", items);
    // heartbeat (scripts/lib/stages.mjs "backlog-auto"): the rules ran, also when they closed nothing
    try { const sp = join(DATA, "status.json"), st = readStatus(); st.last_backlog_auto_at = nowIso(); writeJson(sp, st); } catch {}
    const by = {}; items.forEach((x) => { by[x.why] = (by[x.why] || 0) + 1; });
    console.log(`BACKLOG AUTO: closed ${items.length} stories by rule.` + Object.entries(by).map(([k, n]) => `\n  ${n}  ${k}`).join(""));
    return;
  }
  if (cmd === "plan") {
    // stories an earlier triage already answered or kept are not sorted twice
    const kept = new Set([...(readJson(join(DATA, "backlog-kept.json"), { ids: [] }).ids || []), ...Object.keys(readSorted())]), answered = new Set(answers().keys());
    const per = Math.max(10, Math.min(60, Number(opt("per", 40)))), max = Number(opt("max", 0)) || Infinity, all = backlog(d.stories);
    const ready = all.filter((s) => kept.has(s.id) || answered.has(s.id)), work = all.filter((s) => !kept.has(s.id) && !answered.has(s.id)).slice(0, max * per), batches = [];
    const row = (s) => ({ id: s.id, title: String(s.title).slice(0, 160), score: s.score, publishers: s.publishers,
      sources: [...new Set(s.leads.map((l) => l.source))].slice(0, 4), tiers: s.tiers, kinds: s.kinds, langs: s.langs, published: s.published, dated: s.dated, incident: s.incident });
    for (let i = 0; i < work.length; i += per) batches.push(work.slice(i, i + per).map(row));
    // spare triager capacity re-sorts stories kept long ago, with stricter rules; batches from resort_from on are re-sorts
    let pipe = {}; try { pipe = readJson(join(ROOT, "config", "pipeline.json"), {}) || {}; } catch {}
    const resort_from = batches.length + 1, room = Math.max(0, (isFinite(max) ? max * per : 0) - work.length);
    const due = room ? resortDue(all, readSorted(), readJson(join(DATA, RESORTED), {}) || {}, resortAfterHours(pipe)).filter((s) => !s.claim_only).slice(0, Math.floor(room / per) * per) : [];
    for (let i = 0; i < due.length; i += per) batches.push(due.slice(i, i + per).map(row));
    writeJson(join(DATA, "backlog-plan.json"), { planned_at: nowIso(), batches, resort_from });
    console.log(`BACKLOG PLAN: ${all.length} waiting; ${ready.length} already sorted by an earlier triage; ${work.length} to sort in ${Math.ceil(work.length / per)} triage batch(es) of up to ${per}${due.length ? `; ${due.length} kept earlier to re-sort in ${Math.ceil(due.length / per)} batch(es)` : ""}.`);
    return;
  }
  if (cmd === "apply") {
    // answers are matched by story id from every answers file, so a re-plan or a late triager can never lose or misplace one
    const per = Math.max(1, Math.min(12, Number(opt("per", 2)))), maxB = process.argv.includes("--hold") ? 0 : (Number(opt("max", 0)) || Infinity);
    const ans = answers(), re = resortAnswers(), close = [], keep = [], open = backlog(d.stories), eventIds = new Set(listEventFiles().map((f) => f.e && f.e.id).filter(Boolean));
    const resorted = readJson(join(DATA, RESORTED), {}) || {}, at = nowIso(); let reN = 0;
    open.forEach((s) => {
      if (re.has(s.id)) {                                                            // a re-sort's verdict outranks an earlier keep
        if (!Object.prototype.hasOwnProperty.call(resorted, s.id)) { resorted[s.id] = at; reN++; }
        const v = triageVerdict(re.get(s.id), s, eventIds);
        if (v.act === "close") { close.push({ s, why: v.why.replace(/^triage: /, "re-sort: "), event: v.event }); return; }
      }
      if (!ans.has(s.id)) return;                               // nobody has looked at it yet: it stays in the queue
      const v = triageVerdict(ans.get(s.id), s, eventIds);
      if (v.act === "close") close.push({ s, why: v.why, event: v.event }); else keep.push(s); });
    if (reN) { const live = new Set(open.map((s) => s.id)); for (const k of Object.keys(resorted)) if (!live.has(k)) delete resorted[k]; writeJson(join(DATA, RESORTED), resorted); }
    closeAll("backlog-triage", close);
    // a story the triager found on file is new reporting on that event: closures.jsonl records it, so the updater gets its
    // pages (scripts/updates.mjs onFileLinks) and adds any new fact, instead of a researcher reading it and skipping it
    const onf = close.filter((c) => c.event);
    if (onf.length) { const day = nowIso().slice(0, 10), dir = join(DATA, "runs", day); mkdirSync(dir, { recursive: true });
      appendFileSync(join(dir, "closures.jsonl"), onf.map((c) => JSON.stringify({ at: nowIso(), story: c.s.id, title: String(c.s.title).slice(0, 120), reason: `already on file: ${c.event} (triage)`, urls: c.s.urls })).join("\n") + "\n"); }
    const byId = new Map(d.stories.map((s) => [s.id, s]));
    const openIds = new Set(d.stories.filter(isOpen).map((s) => s.id)), sorted = nextSorted(readSorted(), keep.map((s) => s.id), openIds);
    writeJson(join(DATA, SORTED), sorted);
    const prev = [...new Set([...(readJson(join(DATA, "backlog-kept.json"), { ids: [] }).ids || []), ...Object.keys(sorted)])].map((id) => byId.get(id)).filter((s) => s && isOpen(s) && !keep.includes(s) && !autoReason(s));
    const queue = prev.concat(keep).sort((a, b) => (b.incident - a.incident) || b.score - a.score), now = queue.slice(0, maxB * per), later = queue.slice(maxB * per);
    const stories = now.map((s, i) => ({ id: s.id, title: s.title, score: s.score, batch: Math.floor(i / per) + 1, urls: s.urls, ...(deepReason(s) ? { deep: deepReason(s) } : {}) })), nb = Math.ceil(now.length / per);
    if (maxB) writeJson(join(DATA, "sweep-plan.json"), { planned_at: nowIso(), backlog: true, stories });
    writeJson(join(DATA, "backlog-kept.json"), { at: nowIso(), ids: later.map((s) => s.id) });
    for (const f of answerFiles()) writeJson(join(DATA, f), { keep: [], close: [], applied_at: nowIso() });   // used: never applied twice
    const untouched = open.length - close.length - keep.length;
    console.log(`BACKLOG APPLY: ${close.length} closed on the triagers' reasons (${close.filter((c) => c.event).length} already on file, handed to the updater); ${queue.length} worth research, ${now.length} assigned now in ${nb} researcher batch(es) of up to ${per}${later.length ? `, ${later.length} held for the next step` : ""}; ${untouched} not sorted yet.`);
    console.log(`RESEARCHER BATCHES: ${nb ? Array.from({ length: nb }, (_, i) => i + 1).join(" ") : "none"}`);
    return;
  }
  console.error("usage: backlog.mjs status [--json] | auto | plan [--per 40] | apply [--per 8]"); process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
