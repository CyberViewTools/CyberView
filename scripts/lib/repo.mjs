// Where data lives in git, and how it is committed, pushed and deployed. No AI model.
// Code and data are on separate branches (owner, 2026-11-20): `main` holds code and is changed through pull requests;
// `data` holds everything that used to be under data/ (the branch root is the data folder), and every automated job
// commits there. In a checkout, the data branch is mounted at ./data (a git worktree locally, a second checkout in
// GitHub Actions) and main's own copy of data/ is excluded with a sparse checkout, so every script still reads and
// writes data/... exactly as before; only committing and pushing differ.
//   dataMode()     "branch" once ./data is the data branch, else "main" (the old layout, still supported so a checkout
//                  that has not switched yet keeps working; scripts/data-branch.mjs switches it)
//   commitData()   commit the given data/ paths in whichever layout, then push (git-sync) and ask for a deploy
//   dispatchDeploy() start the deploy workflow at once (pushes made with the workflow token start nothing by design)
import { spawnSync } from "node:child_process";
import { existsSync, readFileSync, renameSync, rmSync } from "node:fs";
import { join, resolve } from "node:path";
import { ROOT } from "./store.mjs";

export const DATA_BRANCH = "data";
export const DATA_DIR = join(ROOT, "data");
/** Fetch a branch AND update its origin/<branch> ref. A plain `git fetch origin <b>` only updates origin/<b> when the
 *  clone's fetch refspec covers it, and many clones (cloud sessions, single-branch clones) fetch main only. */
export const fetchRef = (b) => `+refs/heads/${b}:refs/remotes/origin/${b}`;
/** Make sure this clone's fetch settings cover the data branch, so every later fetch keeps origin/data current. */
export function trackDataBranch(root = ROOT) {
  const cur = run(root, ["config", "--get-all", "remote.origin.fetch"]).stdout.split("\n").map((l) => l.trim()).filter(Boolean);
  const covered = cur.some((r) => r === fetchRef(DATA_BRANCH) || /^\+?refs\/heads\/\*:refs\/remotes\/origin\/\*$/.test(r));
  if (!covered) run(root, ["config", "--add", "remote.origin.fetch", fetchRef(DATA_BRANCH)]);
  return !covered;
}
const run = (cwd, args, ms = 120000) => spawnSync("git", args, { cwd, encoding: "utf8", timeout: ms, maxBuffer: 64 * 1024 * 1024 });

/** Automated commits are made as cyberview-bot, never as the AI assistant a cloud session is signed in as (owner,
 *  2026-11-28: the code is his; no commit, patch or pull request is credited to Claude). When this checkout's own git
 *  identity is unset or is an anthropic.com address, the bot identity is set for this process and every git it starts.
 *  A person's own identity (any other address) is left alone. Returns true when it set the bot identity. */
export const BOT = Object.freeze({ name: "cyberview-bot", email: "cyberview-bot@users.noreply.github.com" });
export function isAssistantEmail(email) { return !String(email || "").trim() || /@anthropic\.com$/i.test(String(email).trim()); }
export function useBotIdentity(cwd = ROOT, env = process.env) {
  const email = (run(cwd, ["config", "user.email"]).stdout || "").trim();
  if (!isAssistantEmail(email)) return false;
  for (const k of ["AUTHOR", "COMMITTER"]) { env[`GIT_${k}_NAME`] = BOT.name; env[`GIT_${k}_EMAIL`] = BOT.email; }
  return true;
}
useBotIdentity();

/** "branch" when ROOT/data is its own git checkout of the data branch, else "main". */
export function dataMode(root = ROOT) {
  const d = join(root, "data");
  if (!existsSync(join(d, ".git"))) return "main";                       // a worktree or a clone has a .git entry at its root
  const top = run(d, ["rev-parse", "--show-toplevel"]).stdout.trim(), br = run(d, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.trim();
  return resolve(top) === resolve(d) && br === DATA_BRANCH ? "branch" : "main";
}
/** git in the data checkout (branch mode) or in the repo root (main mode). */
export const dataGitDir = (root = ROOT) => (dataMode(root) === "branch" ? join(root, "data") : root);
/** A data/ path as the data checkout sees it ("data/leads/x.jsonl" -> "leads/x.jsonl" in branch mode). */
export const dataRel = (p, root = ROOT) => (dataMode(root) === "branch" ? String(p).replace(/^data\/?/, "") || "." : p);

/** The repository's canonical owner/repo. Not read from the origin remote: a checkout made before the repository moved
 *  (xanderhutch/CyberView -> CyberViewTools/CyberView, 26 Nov 2026) still names the old address there, git follows the
 *  move but API calls to the old name (the deploy request, issues, pull requests) do not, and no deploy was requested
 *  for 12 hours. GitHub Actions sets GITHUB_REPOSITORY; CYBERVIEW_REPO overrides it for a fork. */
export const REPO = "CyberViewTools/CyberView";
export function repoSlug(_root = ROOT, env = process.env) {
  return env.GITHUB_REPOSITORY || env.CYBERVIEW_REPO || REPO;
}

/** Files that never need a deploy (the old pages.yml paths-ignore). */
export const NO_DEPLOY = (f) => /^(data\/)?(leases\.json|usage\/)/.test(f);

/** Start pages.yml on main now. Returns true when GitHub accepted it. Uses gh (REST), which works in GitHub Actions
 *  (GH_TOKEN) and in the Claude sessions. Never throws: the guard notices a deploy that did not happen. */
export function dispatchDeploy(root = ROOT) {
  if (process.env.CYBERVIEW_NO_DEPLOY === "1") return false;                // tests and rehearsals
  const r = spawnSync("gh", ["api", "-X", "POST", `repos/${repoSlug(root)}/actions/workflows/pages.yml/dispatches`, "-f", "ref=main"], { cwd: root, encoding: "utf8", timeout: 30000 });
  if (r.status === 0) return true;
  // printed to stdout as well as stderr: the launcher shows only the tail of a job's combined output, and a failed request
  // must be visible there (it went unseen for 12 hours on 26 Nov 2026)
  const why = ((r.stderr || r.error && r.error.message) || "").trim().split("\n").pop();
  console.error(`deploy request failed: ${why}`);
  console.log(`DEPLOY REQUEST FAILED (${repoSlug(root)}): ${why}`);
  return false;
}

/** Commit the given repo-relative data/ paths (or all data changes when none are given) with `msg`, then push with
 *  git-sync, which asks for a deploy in branch mode. Returns { committed, pushed }. */
export function commitData(msg, paths = [], root = ROOT) {
  const cwd = dataGitDir(root), branch = dataMode(root) === "branch";
  const rel = paths.length ? paths.map((p) => dataRel(p, root)) : [branch ? "." : "data"];
  // a data checkout made by actions/checkout has no identity; borrow the main repo's
  if (branch && !run(cwd, ["config", "user.email"]).stdout.trim()) {
    for (const k of ["user.name", "user.email"]) { const v = run(root, ["config", k]).stdout.trim(); if (v) run(cwd, ["config", k, v]); }
  }
  run(cwd, ["add", "-A", "--", ...rel]);
  if (protectDeletes(cwd, branch ? "" : "data/")) run(cwd, ["add", "-A", "--", ...rel]);
  if (run(cwd, ["diff", "--cached", "--quiet"]).status === 0) return { committed: false, pushed: true };
  const c = run(cwd, ["commit", "-q", "-m", msg]);
  if (c.status !== 0) { console.error(`commit failed: ${(c.stderr || c.stdout).trim().split("\n")[0]}`); return { committed: false, pushed: false }; }
  const s = spawnSync("node", [join(root, "scripts", "git-sync.mjs")], { cwd: root, encoding: "utf8", timeout: 300000, stdio: ["ignore", "pipe", "pipe"] });
  process.stdout.write(s.stdout || ""); process.stderr.write(s.stderr || "");
  return { committed: true, pushed: s.status === 0 };
}

/** Files that are never deleted by design (CLAUDE.md: never delete event files). A staged deletion of any of them means
 *  something went wrong (a wiped ./data, a bad merge): every staged deletion is put back from HEAD before committing. */
export const NEVER_DELETED = /^(events|kev|corrections|guides|analyses)\/|^status\.json$|^orkl\/(cards|stories|corrections)\/|^orkl\/pilot\.json$|^match\/(alias|range|gold|review)\//;
/** Pure: which staged deletions to put back. `deleted` are paths relative to the data root; `kept` are the event files that
 *  stay. An event whose date moved it to another month is written to the new folder and its old copy removed (saveEvent):
 *  that is a move, not a deletion. Putting the old copy back left the id "stored twice" and both copies quarantined. */
export function deletionsToRestore(deleted, kept = []) {
  const name = (f) => f.split("/").pop(), stays = new Set(kept.map(name));
  const gone = deleted.filter((f) => !(/^events\/\d{4}-\d{2}\//.test(f) && stays.has(name(f))));
  return gone.some((f) => NEVER_DELETED.test(f)) ? gone : [];
}
/** Run after `git add` and before `git commit` in the data checkout (cwd); prefix "data/" in the old layout. Returns
 *  how many deletions were undone. */
export function protectDeletes(cwd, prefix = "") {
  const del = run(cwd, ["diff", "--cached", "--name-only", "--no-renames", "--diff-filter=D", "--", prefix || "."]).stdout.split("\n").filter(Boolean);
  if (!del.length) return 0;
  const kept = run(cwd, ["-c", "core.quotepath=off", "ls-files", "--", `${prefix}events`]).stdout.split("\n").filter(Boolean);   // the index: what this commit will hold
  const back = deletionsToRestore(del.map((f) => f.slice(prefix.length)), kept.map((f) => f.slice(prefix.length)));
  if (!back.length) return 0;
  const paths = back.map((f) => prefix + f);
  for (let i = 0; i < paths.length; i += 500) run(cwd, ["checkout", "HEAD", "--", ...paths.slice(i, i + 500)]);
  console.error(`DATA PROTECTED: this commit would have deleted ${back.length} file(s) including records that are never deleted; put them back from the last commit (${back.slice(0, 3).join(", ")}${back.length > 3 ? ", ..." : ""})`);
  return back.length;
}

/** Pure: is a checkout whose HEAD tree is `headTree` an older copy of `remoteTrees` (newest first, the trees of origin/main's
 *  recent commits)? True when that exact tree is on origin/main: the checkout holds no work of its own. */
export function sameCodeOnMain(headTree, remoteTrees) {
  return /^[0-9a-f]{40,64}$/.test(String(headTree || "")) && remoteTrees.includes(headTree);
}
/** After main's history is rewritten (owner, 2026-11-28: commits re-authored), a fast-forward pull fails in every older
 *  checkout. When this checkout's code is exactly a commit on origin/main (same tree, different id), move it to
 *  origin/main; `reset --keep` keeps uncommitted changes and refuses rather than lose them. Any other failure is left as
 *  it was. Returns true when it moved the checkout. */
export function catchUpRewritten(root = ROOT) {
  const headTree = run(root, ["rev-parse", "HEAD^{tree}"]).stdout.trim();
  const trees = run(root, ["log", "-n", "500", "--format=%T", "origin/main"]).stdout.split("\n").map((l) => l.trim()).filter(Boolean);
  if (!sameCodeOnMain(headTree, trees)) return false;
  const r = run(root, ["reset", "-q", "--keep", "origin/main"]);
  if (r.status !== 0) { console.error(`pullAll: main was rewritten; could not move to origin/main: ${(r.stderr || "").trim().split("\n").pop()}`); return false; }
  console.error("pullAll: main was rewritten upstream; this checkout held the same code and now follows origin/main");
  return true;
}

/** Bring code (main, fast-forward only) and data (data branch) up to date. Never throws. */
export function pullAll(root = ROOT) {
  if (dataMode(root) === "branch") {
    // main dropping its old copy of data/ (stage B) makes git delete those paths on disk, which here are the data
    // branch's files: move ./data aside for that one pull (a rename; nothing is copied)
    run(root, ["fetch", "-q", "origin", fetchRef("main")]);
    const drops = run(root, ["cat-file", "-e", "HEAD:data"]).status === 0 && run(root, ["cat-file", "-e", "origin/main:data"]).status !== 0;
    const d = join(root, "data"), aside = join(root, ".data-pull");
    if (drops) { try { renameSync(d, aside); } catch { return; } }
    try { if (run(root, ["pull", "-q", "--ff-only", "origin", "main"]).status !== 0) catchUpRewritten(root); }
    finally { if (drops) { try { rmSync(d, { recursive: true, force: true }); renameSync(aside, d); } catch (e) { console.error(`pullAll: could not put ./data back from .data-pull: ${e.message}`); } } }
    // main may still carry its old copy of data/ (until it is removed there): keep git from comparing it with ./data
    run(root, ["config", "sparse.expectFilesOutsideOfPatterns", "true"]);
    run(root, ["sparse-checkout", "reapply"]);
    run(join(root, "data"), ["pull", "-q", "--rebase", "--autostash", "origin", DATA_BRANCH]);
  } else run(root, ["pull", "-q", "--rebase", "--autostash", "origin", "main"]);
}

export const readText = (p) => { try { return readFileSync(p, "utf8"); } catch { return ""; } };
