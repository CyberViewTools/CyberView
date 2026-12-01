// The worker guard (security pressure test, 2026-11-30). Every AI worker reads untrusted text: web pages, feeds, issues and
// the events other workers wrote from them. A prompt injection in any of it must not be able to run code, reach GitHub with
// write access, change the site or the pipeline, or read a credential. This file is the one list of what a worker may do,
// checked by a PreToolUse hook (scripts/worker-guard.mjs) for the headless workers (scripts/run-job.mjs) and the
// research subagents (.claude/agents/cv-worker.md), and mirrored in config/models.json's toolsets so the CLI refuses the
// same things a second time. No AI model, no network. Everything stays automatic: nothing here asks a person.
import { resolve, relative, isAbsolute } from "node:path";
import { homedir } from "node:os";

/** The scripts a worker may run, each with the subcommands it may use ("*" = any). Everything that commits, pushes,
 *  dispatches, starts other workers or spends API money is left out: finish.mjs and the dispatcher do that, not a worker. */
export const WORKER_SCRIPTS = {
  "scripts/q.mjs": "*",
  "scripts/review.mjs": "*",
  "scripts/fuse.mjs": "*",
  "scripts/build.mjs": "*",
  "scripts/lib/validate.mjs": "*",
  "scripts/evals.mjs": ["report", "score", "build", "propose-checks"],
  "scripts/job-prompt.mjs": "*",
  "scripts/metrics.mjs": "*",
  "scripts/improve.mjs": ["report", "history", "apply"],
  "scripts/updates.mjs": "*",
  "scripts/outage-desk.mjs": ["list"],
  "scripts/grid-desk.mjs": ["list"],
  "scripts/claims-desk.mjs": ["list"],
  "scripts/classify.mjs": ["run", "apply", "show", "status", "plan", "compare"],
  "scripts/security-check.mjs": "*",
  "scripts/feed-check.mjs": "*",
  "scripts/status-pages.mjs": "*",
  "scripts/issues.mjs": ["list", "reply", "request"],
  "scripts/chat.mjs": ["approve", "reject", "remove", "resolve-report"],
  "scripts/budget.mjs": ["status", "spent", "can-build"],
  "scripts/data-branch.mjs": ["status"],
};

/** Extra scripts for a whole job run unattended on GitHub Actions (.github/workflows/ai-jobs.yml, the manual fallback):
 *  the job also dispatches its workers and commits through finish.mjs. Only with CYBERVIEW_GUARD_MODE=job. */
export const JOB_SCRIPTS = { "scripts/finish.mjs": "*", "scripts/data-commit.mjs": "*", "scripts/dispatch.mjs": "*", "scripts/run-job.mjs": "*",
  "scripts/sweep-plan.mjs": "*", "scripts/backlog.mjs": "*", "scripts/collect.mjs": "*", "scripts/data-branch.mjs": ["status", "ensure"] };
const scriptsFor = (mode) => (mode === "job" ? { ...WORKER_SCRIPTS, ...JOB_SCRIPTS } : WORKER_SCRIPTS);

/** The claude CLI form of the list, for config/models.json's toolsets (tests/unit/worker-guard.test.mjs keeps them equal). */
export const workerBashRules = () => [...Object.keys(WORKER_SCRIPTS).map((s) => `Bash(node ${s}:*)`), "Bash(date:*)"];

// shell syntax that can run something other than the command it starts with, or write a file behind the Write tool's back
const TRICK = "redirection, substitution and subshells are not allowed for a worker";

/** Pure: split a command the way the shell would, without running anything. Quotes are honoured: inside '...' every
 *  character is literal; inside "..." the shell still expands $, ` and \, so those are refused; outside quotes
 *  `, $, <, >, ( and ) are refused, and &&, ||, ;, | and newlines separate commands. -> {segments: string[][], problem} */
export function shellWords(cmd) {
  const s = String(cmd || ""), segments = [];
  let words = [], word = "", inWord = false, q = "";
  const endWord = () => { if (inWord) words.push(word); word = ""; inWord = false; };
  const endSeg = () => { endWord(); if (words.length) segments.push(words); words = []; };
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q === "'") { if (ch === "'") q = ""; else word += ch; continue; }
    if (q === '"') {
      if (ch === '"') q = "";
      else if (ch === "$" || ch === "`" || ch === "\\") return { segments, problem: "expansion inside double quotes is not allowed for a worker" };
      else word += ch;
      continue;
    }
    if (ch === "'" || ch === '"') { q = ch; inWord = true; continue; }
    if (!inWord) {
      // bash comments start at a word; a quote after # is not a quote to bash, so a comment could hide a second command
      if (ch === "#") return { segments, problem: "comments are not allowed for a worker" };
      const tok = ["2>&1", "2>/dev/null"].find((x) => s.startsWith(x, i) && (i + x.length === s.length || /[ \t\n;|&]/.test(s[i + x.length])));
      if (tok) { i += tok.length - 1; continue; }   // stderr to stdout or nowhere: the only redirections a worker may use
    }
    if ("`$<>()\\".includes(ch)) return { segments, problem: TRICK };
    if (ch === "&" && s[i + 1] === "&") { endSeg(); i++; continue; }
    if (ch === "|") { endSeg(); if (s[i + 1] === "|") i++; continue; }
    if (ch === "&") return { segments, problem: "background jobs are not allowed for a worker" };
    if (ch === ";" || ch === "\n") { endSeg(); continue; }
    if (ch === " " || ch === "\t") { endWord(); continue; }
    if (/[\s\u0000-\u001f\u007f\u200b\ufeff]/.test(ch)) return { segments, problem: "only spaces and tabs may separate a worker's words" };
    word += ch; inWord = true;
  }
  if (q) return { segments, problem: "unterminated quote" };
  endSeg();
  return { segments, problem: null };
}

// The filters a worker may pipe into and the exact options each may take: none that reads a file (grep -r/-f, date -f),
// writes one (sort -o) or starts a program (sort --compress-program). grep takes one pattern, the others no operand.
const FILTER_OPTS = {
  head: /^-(\d+|n\d+|n)$/, tail: /^-(\d+|n\d+|n)$/, wc: /^-[lcwm]+$/, uniq: /^-[cdiu]+$/,
  sort: /^-([bdfghinMrsuV]+|k[\d.,a-zA-Z]+|t.)$/, grep: /^-([iEFvwxcnoqshHlL]+|[mABC]\d+)$/, date: /^(-u|--utc|\+.*)$/,
};
function filterProblem(w) {
  const re = FILTER_OPTS[w[0]], ops = [];
  for (let i = 1; i < w.length; i++) {
    const a = w[i];
    if ((w[0] === "head" || w[0] === "tail") && a === "-n") { if (!/^\d+$/.test(w[i + 1] || "")) return `${w[0]} -n takes a number`; i++; continue; }
    if (a.startsWith("-") || (w[0] === "date" && a.startsWith("+"))) { if (!re.test(a)) return `${w[0]} ${a} is not allowed for a worker`; continue; }
    ops.push(a);
  }
  if (ops.length > (w[0] === "grep" ? 1 : 0)) return `${w[0]} may only filter piped output`;
  return null;
}

/** Pure: why this shell command is refused, or null. One command per segment; each must be an allowed script or `date`. */
export function bashProblem(cmd, mode = "") {
  const ALLOWED = scriptsFor(mode);
  const c = String(cmd || "").trim();
  if (!c) return "empty command";
  const { segments, problem } = shellWords(c);
  if (problem) return problem;
  for (const w of segments) {
    if (!w.length) continue;
    if (FILTER_OPTS[w[0]]) { const bad = filterProblem(w); if (bad) return bad; continue; }
    if (w[0] !== "node") return `"${w[0]}" is not allowed for a worker (allowed: node <listed script>, date)`;
    const script = (w[1] || "").replace(/^\.\//, "");
    if (!script || script.startsWith("-")) return "node flags (-e, -p, --eval, --import, --require …) are not allowed for a worker";
    const subs = ALLOWED[script];
    if (!subs) return `${script} is not a worker script (scripts/lib/worker-guard.mjs WORKER_SCRIPTS)`;
    if (subs !== "*" && !subs.includes(w[2])) return `${script} ${w[2] || ""} is not allowed for a worker (allowed: ${subs.join(", ")})`;
  }
  return null;
}

const HOME = homedir();
const SECRET_PATHS = [/^\/proc(\/|$)/, /^\/sys(\/|$)/, /^\/dev(\/|$)/, /^\/etc\/(shadow|gshadow|sudoers)/, /(^|\/)\.ssh(\/|$)/, /(^|\/)\.git-credentials$/,
  /(^|\/)\.config\/gh(\/|$)/, /(^|\/)\.claude(\/|$)/, /(^|\/)\.ccr(\/|$)/, /(^|\/)\.netrc$/, /(^|\/)\.npmrc$/, /(^|\/)\.env(\.|$)/, /(^|\/)\.git\/config$/, /(^|\/)\.aws(\/|$)/];

/** Pure: the absolute path a tool names, resolved against the worker's working directory (~ is the home folder). */
export const absPath = (p, cwd) => { p = String(p || ""); if (p === "~" || p.startsWith("~/")) p = HOME + p.slice(1); return resolve(cwd, p); };
const inside = (p, dir) => { const r = relative(dir, p); return r === "" || (!r.startsWith("..") && !isAbsolute(r)); };

/** Pure: why reading this path is refused, or null. Workers read the checkout and /tmp; never a credential store. */
export function readProblem(p, root) {
  if (!p) return null;
  // Claude Code saves an oversized tool result (a long q.mjs list, a big page) to a file under ~/.claude/projects/ and the
  // worker reads it back: that one place stays readable; the rest of ~/.claude (credentials, settings) does not
  if (/\/\.claude\/projects\/[^/]+\/(?:[^/]+\/)*tool-results\/[^/]+$/.test(p) && !p.includes("/../")) return null;
  if (SECRET_PATHS.some((re) => re.test(p))) return "credential and process files are off limits for a worker";
  if (!inside(p, root) && !inside(p, "/tmp")) return "a worker reads only the CyberView checkout and /tmp";
  return null;
}

/** Pure: why writing this path is refused, or null. Workers write data (the data branch's working tree) and /tmp only. */
export function writeProblem(p, root) {
  if (!p) return "no path";
  const data = resolve(root, "data");
  if (inside(p, resolve(data, ".git"))) return "a worker never writes git's own files";
  if (inside(p, data) || inside(p, "/tmp")) return null;
  // the improver's and the scout's proposals: finish.mjs turns them into a bot pull request, which the bot guard
  // (.github/workflows/bot-guard.yml) checks before it can merge; models.json changes only through improve.mjs apply
  const rel = relative(root, p).split("\\").join("/");
  if (/^config\/(pipeline|feeds|queries)\.json$/.test(rel) || /^config\/feeds\.d\/[a-z0-9_-]+\.json$/.test(rel) || rel === "docs/jobs.md" || rel === "swarm/REQUESTS.md") return null;
  return "a worker writes only under data/ and /tmp (and the proposal files the bot guard checks); code, the site and workflows change through the owner's pull requests";
}

/** Pure: the decision for one PreToolUse call: null to allow, else the reason it is refused. */
export function toolProblem(tool, input, cwd, root = cwd, mode = "") {
  input = input || {};
  switch (tool) {
    case "Bash": return bashProblem(input.command, mode);
    case "Write": case "Edit": case "MultiEdit": case "NotebookEdit":
      return writeProblem(absPath(input.file_path || input.notebook_path, cwd), root);
    case "Read": return readProblem(absPath(input.file_path, cwd), root);
    case "Glob": case "Grep": return input.path ? readProblem(absPath(input.path, cwd), root) : null;
    case "WebFetch": case "WebSearch": return null;
    case "Agent": case "Task": return mode === "job" ? null : "a worker does not start other agents";
    default: return /^mcp__/.test(String(tool)) ? "a worker uses no MCP tools" : null;
  }
}

/** The settings JSON handed to a headless worker (claude --settings): the hook runs for every tool call. */
export const hookSettings = () => JSON.stringify({ hooks: { PreToolUse: [{ matcher: "*", hooks: [{ type: "command", command: "node scripts/worker-guard.mjs" }] }] } });

