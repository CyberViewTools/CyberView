// The bot pull request guard's runner (.github/workflows/bot-guard.yml). Reads the pull request's changed files at the base
// and head commits through the GitHub API as data (no code from the pull request is checked out or run) and fails when a
// bot/* pull request goes beyond what a job may change (scripts/lib/bot-guard.mjs). Other pull requests pass.
//   PR=<number> node scripts/bot-guard.mjs
import { execFileSync } from "node:child_process";
import { appendFileSync } from "node:fs";
import { botPrProblems, isBotBranch } from "./lib/bot-guard.mjs";

const REPO = process.env.GITHUB_REPOSITORY || "CyberViewTools/CyberView";
const gh = (path) => JSON.parse(execFileSync("gh", ["api", path], { encoding: "utf8", maxBuffer: 5e7 }));
const ghAll = (path) => JSON.parse(execFileSync("gh", ["api", "--paginate", "--slurp", path], { encoding: "utf8", maxBuffer: 5e7 })).flat();
const at = (file, ref) => { try { const c = gh(`repos/${REPO}/contents/${encodeURI(file)}?ref=${ref}`); return Buffer.from(c.content || "", "base64").toString("utf8"); } catch { return null; } };
const summary = (t) => { if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, t + "\n"); };

const pr = gh(`repos/${REPO}/pulls/${Number(process.env.PR)}`);
const ref = pr.head && pr.head.ref, sameRepo = pr.head && pr.head.repo && pr.head.repo.full_name === REPO;
if (!isBotBranch(ref)) { console.log(`bot-guard: ${ref} is not a bot branch; nothing to check`); process.exit(0); }
if (!sameRepo) { console.log("bot-guard: a bot/ branch from a fork is never a job's"); summary("A `bot/` branch from a fork is never a job's."); process.exit(1); }
const files = ghAll(`repos/${REPO}/pulls/${pr.number}/files?per_page=100`).map((f) => ({
  filename: f.filename, status: f.status, base: f.status === "added" ? null : at(f.previous_filename || f.filename, pr.base.sha), head: f.status === "removed" ? null : at(f.filename, pr.head.sha),
}));
const problems = botPrProblems(files);
if (!problems.length) { console.log(`bot-guard: ${files.length} file(s) within what a job may change`); process.exit(0); }
console.log("bot-guard: this bot pull request goes beyond what a job may change; it stays open for the owner:");
for (const p of problems) console.log("  - " + p);
summary(["### Bot guard: left for the owner", ...problems.map((p) => `- ${p}`)].join("\n"));
process.exit(1);
