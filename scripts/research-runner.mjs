// The always-on research runner (owner, 2026-11-28). No AI model of its own; it keeps the research loop
// (scripts/run-job.mjs flow) running on a machine that stays on, such as a home computer or a small server.
//
// Why: a launcher session runs the loop in ONE shell call capped at 10 minutes, so its span is about 7 minutes and
// researchers (about 2.5 minutes a story) were stopped before they wrote anything. Here the loop has no hard stop: each run
// lasts flow.minutes (100) and starts again, with researchers, reviewers, updaters and every other desk in the loop.
// While it runs it holds the research leader lease (scripts/lib/lease.mjs), so the launchers' sweep schedules stand by;
// when it stops, the lease runs out and the launchers take over again by themselves.
//
// Needs: Node 22+, git with push access to the repository, bash (Linux, macOS, or WSL on Windows), and the claude CLI
// signed in to the Max plan (`claude auth login`). Setup and service files: docs/always-on-runner.md.
// Run: node scripts/research-runner.mjs            (runs until stopped: Ctrl+C, a service stop, or the stop file)
//      node scripts/research-runner.mjs --once     (one loop run, then exit; to try it out)
//      node scripts/research-runner.mjs --check    (only check the requirements and exit)
// Stop it cleanly from anywhere: create the file .research-runner-stop in the checkout; it exits after the current run.
import { spawn, spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { join } from "node:path";
import { ROOT, readJson } from "./lib/store.mjs";
import { runnerDelayMs } from "./lib/research-mode.mjs";

const ONCE = process.argv.includes("--once"), CHECK = process.argv.includes("--check");
const STOP_FILE = join(ROOT, ".research-runner-stop");
const say = (s) => console.log(`${new Date().toISOString().replace(/\.\d+Z$/, "Z")} research-runner: ${s}`);
const run = (cmd, args, ms = 300000) => spawnSync(cmd, args, { cwd: ROOT, encoding: "utf8", timeout: ms });

/** The requirements, each "ok" or what is missing. */
function check() {
  const out = [];
  const node = Number(process.versions.node.split(".")[0]); out.push(node >= 22 ? "ok node " + process.versions.node : `missing: Node 22 or newer (this is ${process.versions.node})`);
  out.push(run("git", ["--version"]).status === 0 ? "ok git" : "missing: git");
  out.push(run("bash", ["-c", "true"]).status === 0 ? "ok bash" : "missing: bash (use Linux, macOS or WSL on Windows)");
  const a = run("claude", ["auth", "status"], 60000), signed = /"loggedIn"\s*:\s*true/.test(`${a.stdout || ""}`);
  out.push(signed ? "ok claude CLI signed in" : "missing: the claude CLI signed in to the Max plan (run: claude auth login)");
  const push = run("git", ["ls-remote", "--heads", "origin", "data"], 120000);
  out.push(push.status === 0 ? "ok GitHub reachable (origin)" : "missing: GitHub access to origin (git credentials)");
  return out;
}

/** Bring the code up to date the way the launchers do (local changes are stashed, never lost), then mount ./data. */
function update() {
  run("git", ["rebase", "--abort"]);
  if (run("git", ["diff", "--quiet", "HEAD"]).status !== 0) run("git", ["stash", "push", "-q", "-m", "research-runner-keep"]);
  const f = run("git", ["fetch", "-q", "origin", "main"]);
  if (f.status === 0) run("git", ["checkout", "-q", "--detach", "FETCH_HEAD"]);
  else say("could not fetch main; running the code already here");
  run("node", [join(ROOT, "scripts", "data-branch.mjs"), "ensure"]);
}

let child = null, stopping = false;
const stop = (sig) => { stopping = true; say(`${sig}: stopping after the loop's current step`); if (child) child.kill("SIGTERM"); };
process.on("SIGINT", () => stop("SIGINT")); process.on("SIGTERM", () => stop("SIGTERM"));

/** One run of the research loop with no hard stop. Resolves with { code, ms }. */
function loopOnce() {
  const minutes = Math.max(10, Math.min(240, Number(((readJson(join(ROOT, "config", "pipeline.json"), {}).flow) || {}).minutes) || 100));
  const env = { ...process.env, FLOW_MINUTES: String(minutes) };
  delete env.FLOW_HARD_AT; delete env.FLOW_RESEARCH;     // no hard stop, researchers in the loop
  const t = Date.now();
  return new Promise((resolve) => {
    child = spawn("node", [join(ROOT, "scripts", "run-job.mjs"), "flow"], { cwd: ROOT, env, stdio: "inherit" });
    child.on("exit", (code) => { child = null; resolve({ code: code ?? 1, ms: Date.now() - t }); });
    child.on("error", (e) => { child = null; say(`could not start the loop: ${e.message}`); resolve({ code: 1, ms: Date.now() - t }); });
  });
}

async function main() {
  const c = check(); c.forEach((l) => say(l));
  if (CHECK) process.exit(c.every((l) => l.startsWith("ok")) ? 0 : 1);
  if (!c.every((l) => l.startsWith("ok"))) { say("requirements missing (above); see docs/always-on-runner.md"); process.exit(1); }
  let failures = 0;
  while (!stopping) {
    if (existsSync(STOP_FILE)) { say(`stop file found (${STOP_FILE}); exiting`); break; }
    update();
    say("starting the research loop");
    const r = await loopOnce();
    say(`the loop ended (exit ${r.code}) after ${Math.round(r.ms / 60000)} min`);
    if (ONCE || stopping) break;
    failures = r.code === 0 && r.ms > 60000 ? 0 : failures + 1;
    const wait = runnerDelayMs(r.ms, r.code, failures - 1);
    say(`starting again in ${Math.round(wait / 1000)} s`);
    await new Promise((res) => setTimeout(res, wait));
  }
  process.exit(0);
}
main();
