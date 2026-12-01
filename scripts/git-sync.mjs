// Push the commit just made, merging the files every job writes instead of failing on them. No AI model.
// Run after `git commit`: node scripts/git-sync.mjs
// Several jobs (lead collection, feeds, research, review) commit to main within minutes of each other, and they all touch
// data/status.json; a plain `pull --rebase` then stops on a conflict and the job fails, losing its run. Here:
//   - data/status.json and other JSON objects: a three-way merge by key (keys this commit changed win; every other key
//     comes from what is already on main), so two jobs' timestamps both survive
//   - data/leads/*.jsonl, data/runs-style line files: the union of both sides' lines
//   - any other conflict: the rebase is aborted and the script exits 1, so nothing is ever merged blindly
// Up to 5 attempts with backoff. Exit 0 = pushed.
import { spawnSync } from "node:child_process";
import { writeFileSync, rmSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import "./lib/repo.mjs";   // sets the cyberview-bot commit identity in a cloud session

import { existsSync } from "node:fs";
// Code and data live on separate branches (scripts/lib/repo.mjs). In a checkout whose ./data is the data branch, this
// syncs that checkout with origin/data and then starts the deploy at once (the push itself starts nothing: see
// dispatchDeploy). Otherwise it syncs the current checkout with origin/main, as before.
const CWD = process.cwd();
const dataCheckout = (() => {
  const d = join(CWD, "data");
  if (!existsSync(join(d, ".git"))) return false;
  const r = (a) => spawnSync("git", a, { cwd: d, encoding: "utf8" }).stdout.trim();
  return r(["rev-parse", "--abbrev-ref", "HEAD"]) === "data" && r(["rev-parse", "--show-toplevel"]) === d;
})();
const ROOT = dataCheckout ? join(CWD, "data") : CWD, BR = dataCheckout ? "data" : "main";
const git = (...a) => spawnSync("git", a, { cwd: ROOT, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
async function deployAfterPush(before) {
  if (!dataCheckout) return;                                       // a push to main starts pages.yml by itself
  const changed = git("diff", "--name-only", `${before}..HEAD`).stdout.split("\n").filter(Boolean);
  const { NO_DEPLOY, dispatchDeploy } = await import("./lib/repo.mjs");
  if (!changed.length || changed.every(NO_DEPLOY)) return;
  if (dispatchDeploy(CWD)) console.log("git-sync: deploy requested");
}
const show = (stage, f) => { const r = git("show", `:${stage}:${f}`); return r.status === 0 ? r.stdout : null; };
const sleep = (s) => spawnSync("sleep", [String(s)]);

export { mergeJson, mergeLines } from "./lib/merge.mjs";
import { mergeJson, mergeLines, mergeKeyed } from "./lib/merge.mjs";
// grid line files merge by key, not by whole line (two writers can each write a line for the same slot or incident)
const GRID_KEYED = /(^|\/)grid\/(series|history)\/[^/]+\.jsonl$/;
import { heal, markedInOutgoing } from "./lib/conflicts.mjs";

async function gridDedupe(f) {
  const g = await import("./grid.mjs");
  return /\/series\//.test(f) ? g.dedupeSeries : g.dedupeHistory;
}

async function resolve(merging = false) {
  const files = git("diff", "--name-only", "--diff-filter=U").stdout.split("\n").filter(Boolean);
  for (const f of files) {
    // during a rebase, stage 2 is main (the side being rebased onto) and stage 3 is this commit; during a merge it is the other way round
    const base = show(1, f), up = show(merging ? 3 : 2, f), mine = show(merging ? 2 : 3, f);
    let merged = null;
    if (GRID_KEYED.test(f)) { try { merged = mergeKeyed(up, mine, await gridDedupe(f)); } catch { merged = mergeLines(up, mine); } }
    else if (/\.jsonl$/.test(f)) merged = mergeLines(up, mine);
    else if (/\.json$/.test(f)) {
      try {
        const u = JSON.parse(up || "{}"), m = JSON.parse(mine || "{}"), b = base ? JSON.parse(base) : {};
        if ([u, m, b].every((x) => x && typeof x === "object" && !Array.isArray(x))) merged = JSON.stringify(mergeJson(b, u, m, { keepKeys: /(^|\/)status\.json$/.test(f) }), null, 1) + "\n";
      } catch { merged = null; }
    }
    if (merged === null) { console.error(`git-sync: cannot merge ${f} automatically`); return false; }
    writeFileSync(join(ROOT, f), merged); git("add", f);
  }
  return true;
}

/** A job killed mid-rebase (a SIGTERM at its time limit) leaves .git/.../rebase-merge behind; in a worktree the launcher's
 *  own `git rebase --abort` runs in the code checkout and never reaches it, so every later `pull --rebase` refused to start
 *  and no data was pushed from 15:00 to 18:30 on 2026-11-30. Clear that state before syncing. */
export function clearStaleRebase(run = git) {
  const gd = run("rev-parse", "--absolute-git-dir").stdout.trim();
  if (!gd) return false;
  const dir = ["rebase-merge", "rebase-apply"].find((d) => existsSync(join(gd, d)));
  if (!dir) return false;
  // a job that ran after the interruption may have committed on top of the half-done rebase: its commits sit between the
  // rebase's `onto` and HEAD, next to the replayed ones. `rebase --abort` resets to the old branch tip and would drop them,
  // so remember them and put them back on the restored branch (review of 2026-11-30)
  let onto = ""; try { onto = readFileSync(join(gd, dir, "onto"), "utf8").trim(); } catch {}
  const head = run("rev-parse", "HEAD").stdout.trim();
  if (run("rebase", "--abort").status !== 0) for (const d of ["rebase-merge", "rebase-apply"]) rmSync(join(gd, d), { recursive: true, force: true });
  console.error("git-sync: cleared a rebase left behind by an interrupted job");
  if (run("symbolic-ref", "-q", "HEAD").status !== 0) throw new Error(`git-sync: still on a detached HEAD after clearing a rebase (was ${head}); fix by hand`);
  if (onto && head) {
    // "+" lines: commits after onto with no equivalent on the restored branch (the replays of its own commits have one)
    const keep = run("cherry", "HEAD", head, onto).stdout.split("\n").filter((l) => l.startsWith("+ ")).map((l) => l.slice(2).trim());
    for (const c of keep) {
      if (run("cherry-pick", "--allow-empty", c).status !== 0) { run("cherry-pick", "--abort"); throw new Error(`git-sync: could not restore commit ${c} made on top of an interrupted rebase (still in the reflog); fix by hand`); }
    }
    if (keep.length) console.error(`git-sync: restored ${keep.length} commit(s) made on top of it`);
  }
  return true;
}

async function main() {
  clearStaleRebase();
  for (let i = 1, max = Number(process.env.GIT_SYNC_TRIES) || 5; i <= max; i++) {
    // a branch that already holds merge commits (an orchestrator merging builders' branches) is merged, not rebased:
    // a rebase would replay every builder commit one by one and stop on their conflicts (seen 2026-11-19 and -20)
    git("fetch", "-q", "origin", `+refs/heads/${BR}:refs/remotes/origin/${BR}`);
    if (git("rev-list", "--merges", "--count", `origin/${BR}..HEAD`).stdout.trim() !== "0") {
      git("merge", "-q", "--no-edit", `origin/${BR}`);
      if (git("diff", "--name-only", "--diff-filter=U").stdout.trim()) {
        if (!(await resolve(true)) || git("-c", "core.editor=true", "commit", "-q", "--no-edit").status !== 0) { git("merge", "--abort"); console.error(`git-sync: attempt ${i}: merge could not be resolved`); sleep(i * 10); continue; }
      }
      heal(ROOT);
      const bad0 = markedInOutgoing(ROOT, `origin/${BR}`);
      if (bad0.length) { console.error(`git-sync: refusing to push, conflict markers in ${bad0.join(", ")}`); process.exit(1); }
      const before0 = git("rev-parse", `origin/${BR}`).stdout.trim(), r0 = git("push", "-q", "origin", `HEAD:${BR}`);
      if (r0.status === 0) { console.log(`git-sync: pushed (attempt ${i}, merged)`); await deployAfterPush(before0); process.exit(0); }
      console.error(`git-sync: push attempt ${i} failed: ${(r0.stderr || "").trim().split("\n").pop()}`); sleep(i * 10); continue;
    }
    const p = git("pull", "--rebase", "--autostash", "-q", "origin", BR);
    if (p.status !== 0) {
      let ok = true;
      for (let n = 0; n < 50 && ok; n++) {                                         // one round per commit being replayed
        if (!git("diff", "--name-only", "--diff-filter=U").stdout.trim()) break;
        ok = await resolve();
        if (ok) { const c = spawnSync("git", ["-c", "core.editor=true", "rebase", "--continue"], { cwd: ROOT, encoding: "utf8", env: { ...process.env, GIT_EDITOR: "true" } }); if (c.status === 0) break; }
      }
      if (!ok || git("status").stdout.includes("rebase in progress")) { git("rebase", "--abort"); console.error(`git-sync: attempt ${i}: ${(p.stderr || "").trim().split("\n")[0]}`); sleep(Number(process.env.GIT_SYNC_TRIES) ? 0 : i * 10); continue; }
    }
    heal(ROOT);
    const bad = markedInOutgoing(ROOT, `origin/${BR}`);
    if (bad.length) { console.error(`git-sync: refusing to push, conflict markers in ${bad.join(", ")}`); process.exit(1); }
    const before = git("rev-parse", `origin/${BR}`).stdout.trim(), r = git("push", "-q", "origin", `HEAD:${BR}`);
    if (r.status === 0) { console.log(`git-sync: pushed (attempt ${i})`); await deployAfterPush(before); process.exit(0); }
    console.error(`git-sync: push attempt ${i} failed: ${(r.stderr || "").trim().split("\n").pop()}`); sleep(i * 10);
  }
  console.error("git-sync: could not push after 5 attempts"); process.exit(1);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) await main();
