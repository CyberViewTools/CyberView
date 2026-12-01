// The bot pull request guard (security pressure test, 2026-11-30). Jobs propose their config/ and docs/ changes as pull
// requests on bot/<job>-<time> branches that merge by themselves once CI passes (scripts/propose.mjs): the owner approves
// nothing. Because the jobs read untrusted text, this check decides, with no AI model, whether a bot pull request stays
// inside what a job may change; a pull request that does not is left open for the owner instead of merging. It runs from
// main's copy of this file (.github/workflows/bot-guard.yml, pull_request_target), never from the pull request's code.
import { checkChange, BOUNDS } from "../improve.mjs";

/** Files a bot pull request may touch, and how. */
export const BOT_FILES = [
  { re: /^config\/models\.json$/, kind: "models" },
  { re: /^config\/pipeline\.json$/, kind: "pipeline" },
  { re: /^config\/feeds\.json$/, kind: "urls" },
  { re: /^config\/feeds\.d\/[a-z0-9_-]+\.json$/, kind: "urls" },
  { re: /^config\/queries\.json$/, kind: "urls" },
  { re: /^docs\/jobs\.md$/, kind: "jobs-doc" },
  { re: /^swarm\/REQUESTS\.md$/, kind: "append-only" },
];
/** Sections of docs/jobs.md no job may edit (the improver's own rule, now enforced). */
export const PROTECTED_SECTIONS = /^## (Shared preamble|Moderator|Review desk|Guardian|Security review)\b/;

export const isBotBranch = (ref) => /^bot\//.test(String(ref || ""));

/** Pure: every leaf path that differs between two JSON values ("a.b.c"), arrays compared whole. */
export function changedPaths(a, b, pre = "") {
  if (a === b) return [];
  const obj = (x) => x && typeof x === "object" && !Array.isArray(x);
  if (!obj(a) || !obj(b)) return JSON.stringify(a) === JSON.stringify(b) ? [] : [pre || "(root)"];
  const out = [];
  for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) out.push(...changedPaths(a[k], b[k], pre ? `${pre}.${k}` : k));
  return out;
}
const getPath = (o, p) => p.split(".").reduce((x, k) => (x == null ? x : x[k]), o);
const NOTE = /(^|\.)_note[a-z_]*$/;

function modelsProblems(base, head, pipeline) {
  const out = [];
  for (const p of changedPaths(base, head)) {
    if (NOTE.test(p)) continue;
    const m = p.match(/^roles\.([a-z0-9-]+)\.(model|max_turns)$/);
    if (!m) { out.push(`config/models.json: ${p} is not a key a job may change (only roles.<role>.model and max_turns)`); continue; }
    const why = checkChange({ key: `models.${p}`, to: getPath(head, p), reason: "checked by the bot guard" }, pipeline, base, { blocked: false });
    if (why) out.push(`config/models.json: ${why}`);
  }
  return out;
}
function pipelineProblems(base, head) {
  const out = [];
  for (const p of changedPaths(base, head)) {
    if (NOTE.test(p)) continue;
    if (!BOUNDS[`pipeline.${p}`]) { out.push(`config/pipeline.json: ${p} is not a key a job may change`); continue; }
    const why = checkChange({ key: `pipeline.${p}`, to: getPath(head, p), reason: "checked by the bot guard" }, base, {}, { blocked: false });
    if (why) out.push(`config/pipeline.json: ${why}`);
  }
  return out;
}

const PRIVATE_HOST = /^(localhost|.*\.local|.*\.internal|\d+\.\d+\.\d+\.\d+|\[.*\]|0x[0-9a-f]+|\d+)$/i;
/** Pure: why one URL a job added is refused, or null. Public https only, no credentials, no IP addresses. */
export function urlProblem(u) {
  let x; try { x = new URL(u); } catch { return `${String(u).slice(0, 80)} is not a URL`; }
  if (x.protocol !== "https:") return `${u} is not https`;
  if (x.username || x.password) return `${u} carries credentials`;
  if (PRIVATE_HOST.test(x.hostname)) return `${u} is an IP address or a private host`;
  return null;
}
const urlsIn = (v, out = new Set()) => { if (typeof v === "string") { if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) out.add(v); } else if (v && typeof v === "object") for (const x of Object.values(v)) urlsIn(x, out); return out; };
function urlsProblems(file, base, head) {
  const old = urlsIn(base || {}), out = [];
  for (const u of urlsIn(head)) if (!old.has(u)) { const why = urlProblem(u); if (why) out.push(`${file}: ${why}`); }
  return out;
}

/** Pure: a line diff as {removed, added} multisets of lines (order-free; enough for "only additions" rules). */
function lineDiff(a, b) {
  const count = (t) => { const m = new Map(); for (const l of String(t || "").split("\n")) m.set(l, (m.get(l) || 0) + 1); return m; };
  const A = count(a), B = count(b), removed = [], added = [];
  for (const [l, n] of A) for (let i = (B.get(l) || 0); i < n; i++) removed.push(l);
  for (const [l, n] of B) for (let i = (A.get(l) || 0); i < n; i++) added.push(l);
  return { removed, added };
}
function sectionOf(text, line) {
  let cur = ""; for (const l of String(text).split("\n")) { if (/^## /.test(l)) cur = l; if (l === line) return cur; }
  return cur;
}
function jobsDocProblems(base, head) {
  const { removed, added } = lineDiff(base, head), out = [];
  for (const r of removed.filter((l) => l.trim())) {
    if (!added.some((a) => a.includes(r.trim()))) out.push(`docs/jobs.md: a line was removed or reworded (a job may only add sentences): "${r.slice(0, 80)}"`);
  }
  for (const a of added) {
    const sec = sectionOf(head, a);
    if (PROTECTED_SECTIONS.test(sec)) out.push(`docs/jobs.md: the section "${sec.slice(3, 60)}" is not a job's to edit`);
    if (/^#/.test(a)) out.push("docs/jobs.md: a job may not add or rename sections");
  }
  const words = added.join(" ").split(/\s+/).filter(Boolean).length - removed.join(" ").split(/\s+/).filter(Boolean).length;
  if (words > 150) out.push(`docs/jobs.md: ${words} words added (a job adds at most a few sentences)`);
  return out;
}
function appendOnlyProblems(file, base, head) {
  return String(head || "").startsWith(String(base || "").replace(/\n+$/, "")) ? [] : [`${file}: a job may only add to the end`];
}

/** Pure: the problems with one bot pull request. files: [{filename, status, base, head}] with base/head the text (null
 *  when absent). Returns [] when it may merge by itself. */
export function botPrProblems(files) {
  const out = [];
  if (!files.length) return ["no files"];
  const pipeBase = (() => { const f = files.find((x) => x.filename === "config/pipeline.json"); try { return f ? JSON.parse(f.base) : null; } catch { return null; } })();
  for (const f of files) {
    const rule = BOT_FILES.find((r) => r.re.test(f.filename));
    if (!rule) { out.push(`${f.filename}: outside what a job may change (config/ dials, feeds, docs/jobs.md, swarm/REQUESTS.md)`); continue; }
    if (f.status === "removed" || f.status === "renamed") { out.push(`${f.filename}: a job never removes or renames files`); continue; }
    if (f.status === "added" && rule.kind !== "urls") { out.push(`${f.filename}: a job may add only feed files`); continue; }
    try {
      if (rule.kind === "models") out.push(...modelsProblems(JSON.parse(f.base), JSON.parse(f.head), f.pipelineBase || pipeBase || {}));
      else if (rule.kind === "pipeline") out.push(...pipelineProblems(JSON.parse(f.base), JSON.parse(f.head)));
      else if (rule.kind === "urls") out.push(...urlsProblems(f.filename, f.base == null ? null : JSON.parse(f.base), JSON.parse(f.head)));
      else if (rule.kind === "jobs-doc") out.push(...jobsDocProblems(f.base, f.head));
      else out.push(...appendOnlyProblems(f.filename, f.base, f.head));
    } catch (e) { out.push(`${f.filename}: could not be read as ${rule.kind} (${String(e.message).slice(0, 80)})`); }
  }
  return out;
}
