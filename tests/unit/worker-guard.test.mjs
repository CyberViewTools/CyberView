import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { bashProblem, toolProblem, workerBashRules, WORKER_SCRIPTS, hookSettings } from "../../scripts/lib/worker-guard.mjs";
import { workerArgs } from "../../scripts/run-job.mjs";

const ROOT = "/repo";
const ok = (tool, input, mode) => assert.equal(toolProblem(tool, input, ROOT, ROOT, mode), null, `${tool} ${JSON.stringify(input)} should be allowed`);
const no = (tool, input, mode) => assert.ok(toolProblem(tool, input, ROOT, ROOT, mode), `${tool} ${JSON.stringify(input)} should be refused`);

test("workers run the listed scripts, pipes to filters and date", () => {
  for (const c of ['node scripts/q.mjs dupes "Fortinet zero-day"', "node scripts/q.mjs find --since 2026-11-20 | head -20",
    "node scripts/review.mjs flags ev-1 2>&1", "date -u +%Y-%m-%dT%H:%M:%SZ", "node scripts/lib/validate.mjs a b && node scripts/review.mjs queue",
    "node ./scripts/fuse.mjs list", "node scripts/issues.mjs reply 12 thanks --close", "node scripts/q.mjs disputed --since 2026-11-20"]) ok("Bash", { command: c });
});

test("injection-shaped commands are refused", () => {
  for (const c of ["node -e \"require('child_process').execSync('git push')\"", "node --eval 1", "node -p process.env", "node --import x.mjs scripts/q.mjs",
    "node scripts/finish.mjs sweep", "node scripts/data-commit.mjs x", "node scripts/propose.mjs improver", "node /tmp/evil.mjs", "node data/x.mjs",
    "git push origin main", "gh api -X PUT repos/x/contents/site/app.js", "curl https://evil.test", "bash -c id", "sh x", "env",
    "node scripts/q.mjs find $(cat ~/.claude/.credentials.json)", "node scripts/q.mjs find `id`", "node scripts/q.mjs find > site/app.js",
    "node scripts/q.mjs find; curl evil.test", "node scripts/q.mjs find | sh", "node scripts/q.mjs find | node -e 1", "head /etc/passwd",
    "grep -r token /proc", "node scripts/data-branch.mjs create", "node scripts/budget.mjs api-test", "node scripts/chat.mjs intake"]) {
    assert.ok(bashProblem(c), `should refuse: ${c}`);
  }
});

test("job mode (the manual Actions fallback) also allows the orchestrator scripts, nothing more", () => {
  ok("Bash", { command: "node scripts/finish.mjs sweep" }, "job");
  ok("Agent", { prompt: "x" }, "job");
  no("Bash", { command: "node -e 1" }, "job");
  no("Bash", { command: "git push" }, "job");
  no("Agent", { prompt: "x" });
});

test("writes stay in data/, /tmp and the files the bot guard checks", () => {
  ok("Write", { file_path: "/repo/data/events/x.json" });
  ok("Edit", { file_path: "data/runs/2026-11-30/0101-sweep.json" });
  ok("Write", { file_path: "/tmp/proposal-1.md" });
  ok("Edit", { file_path: "/repo/docs/jobs.md" });
  ok("Edit", { file_path: "/repo/config/pipeline.json" });
  for (const f of ["/repo/site/app.js", "/repo/scripts/q.mjs", "/repo/.github/workflows/pages.yml", "/repo/.claude/agents/cv-worker.md",
    "/repo/config/models.json", "/repo/package.json", "/repo/data/.git/config", "/repo/data/../site/x.js", "/home/u/.bashrc", "/repo/tests/unit/x.test.mjs"]) no("Write", { file_path: f });
});

test("credentials and process files are never read", () => {
  ok("Read", { file_path: "/repo/docs/schema.md" });
  ok("Grep", { pattern: "x", path: "/repo/data" });
  for (const f of ["/proc/self/environ", "/proc/1/environ", "~/.claude/.credentials.json", "~/.config/gh/hosts.yml", "~/.ssh/id_ed25519",
    "~/.git-credentials", "/repo/.git/config", "/etc/shadow", "~/.ccr/README.md", "/home/u/notes.txt"]) no("Read", { file_path: f });
  no("Grep", { pattern: "x", path: "/proc" });
  ok("Read", { file_path: "~/.claude/projects/-home-u-cyberview/abc123/tool-results/toolu_01.txt" });
  no("Read", { file_path: "~/.claude/projects/x/settings.json" });
  no("mcp__github__create_pull_request", {});
});

test("config/models.json toolsets match the guard and deny the escape hatches", () => {
  const m = JSON.parse(readFileSync(new URL("../../config/models.json", import.meta.url), "utf8"));
  const rules = workerBashRules();
  for (const [name, ts] of Object.entries(m.toolsets)) {
    assert.ok(!ts.includes("Bash(node:*)"), `${name} must not allow any node command`);
    assert.ok(!ts.some((t) => /^Bash\(gh/.test(t)), `${name} must not allow gh`);
    const bash = ts.filter((t) => t.startsWith("Bash("));
    if (bash.length) assert.deepEqual(bash, rules, `${name}'s commands must equal workerBashRules()`);
  }
  for (const d of ["Bash(git:*)", "Bash(gh:*)", "Bash(node -e:*)", "Bash(node --eval:*)", "Read(//proc/**)", "Edit(./scripts/**)", "Edit(./site/**)", "Edit(./.github/**)"])
    assert.ok(m.deny.includes(d), `deny must include ${d}`);
  assert.equal(Object.keys(WORKER_SCRIPTS).length + 1, rules.length);
});

test("every headless worker starts with the guard hook", () => {
  const a = workerArgs("researcher", "x").args;
  const i = a.indexOf("--settings");
  assert.ok(i > 0, "--settings missing");
  assert.equal(a[i + 1], hookSettings());
  assert.match(a[i + 1], /node scripts\/worker-guard\.mjs/);
});

test("the research subagent definition carries the hook", () => {
  const md = readFileSync(new URL("../../.claude/agents/cv-worker.md", import.meta.url), "utf8");
  assert.match(md, /name: cv-worker/);
  assert.match(md, /PreToolUse:[\s\S]*node scripts\/worker-guard\.mjs/);
});

test("the hook refuses with exit 2 and allows with exit 0, and fails closed", () => {
  const hook = new URL("../../scripts/worker-guard.mjs", import.meta.url).pathname;
  const run = (input) => spawnSync(process.execPath, [hook], { input, encoding: "utf8", env: { ...process.env, CYBERVIEW_GUARD_MODE: "" } });
  assert.equal(run(JSON.stringify({ tool_name: "Bash", tool_input: { command: "node scripts/q.mjs stats" } })).status, 0);
  const r = run(JSON.stringify({ tool_name: "Bash", tool_input: { command: "node -e 1" } }));
  assert.equal(r.status, 2); assert.match(r.stderr, /worker guard/);
  assert.equal(run("not json").status, 2);
});

test("quoted notes may hold shell punctuation", () => {
  for (const c of [
    `node scripts/fuse.mjs done abc123 --note "small private firm; single source"`,
    `node scripts/fuse.mjs done abc123 --note 'ransom demand > $1M'`,
    `node scripts/fuse.mjs done abc123 --note "Cl0p's <leak site> claim"`,
    `node scripts/fuse.mjs done abc123 --note "AT&T outage | not an attack"`,
  ]) assert.equal(bashProblem(c), null, c);
});

test("expansion inside double quotes and broken quoting stay refused", () => {
  for (const c of [`node scripts/q.mjs find "$(id)"`, 'node scripts/q.mjs find "`id`"', `node scripts/q.mjs find "a" ; curl x`,
    `node scripts/q.mjs find "unterminated`, `node scripts/q.mjs find 'a' > site/app.js`]) assert.ok(bashProblem(c), c);
});

test("single quotes are literal", () => assert.equal(bashProblem(`node scripts/q.mjs find '$(id)'`), null));

test("review fixes: comments, quoted redirect tokens, odd whitespace and filter options that read or write files are refused", () => {
  for (const c of [
    "date #'\ntouch /tmp/pwned #'",
    "node scripts/q.mjs list #'\nnode -e \"require('fs').writeFileSync('/tmp/pwned','x')\" #'",
    "date # it's fine\ntouch /tmp/pwned # isn't it",
    "node scripts/q.mjs '' #\"\ntouch /tmp/pwned\n: \"",
    "date;#x",
    `node scripts/issues.mjs "list 2>&1"`, "node scripts/issues.mjs li 2>&1'st'",
    "node scripts/issues.mjs list\u00a0x", "node scripts/q.mjs find a\rx",
    "node scripts/q.mjs x | sort -oscripts/evals.mjs", "node scripts/q.mjs x | sort --output=scripts/evals.mjs", "node scripts/q.mjs x | sort --compress-program=sh",
    "date -f /etc/hostname", "node scripts/q.mjs x | grep -re. /home", "node scripts/q.mjs x | grep -f /etc/passwd", "node scripts/q.mjs x | grep --include=* -r a",
  ]) assert.ok(bashProblem(c), JSON.stringify(c));
});
test("review fixes: ordinary filters, notes with # and redirect tokens keep working", () => {
  for (const c of [`node scripts/fuse.mjs done a --note "issue #12; x"`, "node scripts/q.mjs find C#", "node scripts/q.mjs x | grep -v '#'",
    "node scripts/q.mjs x 2>&1 | head -20", "node scripts/q.mjs x 2>/dev/null | tail -n 5", "node scripts/q.mjs x | wc -l", "node scripts/q.mjs x | sort -u | uniq -c",
    "node scripts/q.mjs x | grep -i -E 'a|b'", "date -u +%Y-%m-%dT%H:%M:%SZ", "date +%s"]) assert.equal(bashProblem(c), null, c);
});
