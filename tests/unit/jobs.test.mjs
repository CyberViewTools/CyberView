// Unit tests for the AI routines registry (routines.json), the job instructions (docs/jobs.md) and scripts/job-prompt.mjs:
// every active AI routine has instructions in the standard format, every retired one says why and where its duties went
// and prints only a retired notice, and the gap researchers' focus follows the owner's coverage priorities.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const REG = JSON.parse(readFileSync(join(ROOT, "routines.json"), "utf8")).routines;
const AI = REG.filter((r) => r.tier === "ai");
const MD = readFileSync(join(ROOT, "docs", "jobs.md"), "utf8");
const prompt = (args, env = {}) => spawnSync("node", [join(ROOT, "scripts", "job-prompt.mjs"), ...args], { cwd: ROOT, encoding: "utf8", timeout: 60000, env: { ...process.env, NO_HOUSEKEEPING: "1", ...env } });

test("routines: the 29 AI routines are all still listed, active, retired or off (the outage desk joined on 2026-11-20, the claims desk on 2026-11-21, the Library reports desk on 2026-11-26, the two matching desks on 2026-11-28, the gold set on 2026-11-29, the sorting desk on 2026-12-05)", () => {
  const keys = AI.map((r) => r.key).sort();
  assert.deepEqual(keys, ["advisory", "analysis", "analyst", "backlog", "brief", "claims", "deep-sweep", "editor", "followup", "guardian", "improver", "library", "match-alias", "match-gold", "match-range", "moderator", "outage", "regional", "report-review", "review", "scout", "security-review", "sort", "steward", "sweep", "tabletop", "triage", "verify", "watchdog"]);
});
// The matching desks and the gold set ship off until the lead has reviewed them; "active": true in routines.json switches each on.
const SHIPS_OFF = new Set(["match-alias", "match-range", "match-gold"]);

const RETIRED = AI.filter((x) => x.active === false && x.retired);
test("routines: every AI routine that is off is retired (the Library reports desk was switched on by the owner, 2026-11-26)", () => {
  assert.deepEqual(AI.filter((x) => x.active === false && !x.retired && !SHIPS_OFF.has(x.key)).map((x) => x.key), []);
  const lib = AI.find((x) => x.key === "library");
  assert.notEqual(lib.active, false); assert.match(lib.active_since, /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
});

test("routines: a retired routine says why, with evidence, and names an active routine that took its duties", () => {
  const active = new Set(AI.filter((r) => r.active !== false).map((r) => r.key));
  for (const r of RETIRED) {
    assert.match(String(r.retired || ""), /^\d{4}-\d{2}-\d{2}: .{60,}/, `${r.key}: retired needs the date and the evidence`);
    const to = String(r.merged_into || "").split(/,\s*/).filter(Boolean);
    assert.ok(to.length, `${r.key}: merged_into is empty`);
    for (const k of to) assert.ok(active.has(k), `${r.key}: merged_into "${k}" is not an active AI routine`);
    assert.ok(MD.includes("## Retired routines") && new RegExp(`\\| ${r.name.replace(/[()]/g, "\\$&")} \\(`).test(MD), `${r.key}: no row in docs/jobs.md Retired routines`);
  }
});

test("routines: the guardian, second review, moderator and the hourly research restart stay active", () => {
  const on = (k) => AI.find((r) => r.key === k).active !== false;
  for (const k of ["guardian", "review", "moderator", "sweep", "verify"]) assert.ok(on(k), `${k} must stay active`);
  // owner, 2026-12-06: every 15 minutes on GitHub Actions (job-sweep.yml). Before: owner, 2026-12-05 (was hourly from 2026-12-01): hourly in the busiest hours, 08-17 UTC, when news and government reports
  // peak, and every 2 hours otherwise, so no lead waits more than about 2 hours and the launcher wakes 17 times a day, not 24
  const sw = AI.find((r) => r.key === "sweep").cron.split(/\s+/);
  const hours = sw[1] === "*" ? new Set(Array.from({ length: 24 }, (_, i) => i)) : new Set(sw[1].split(",").flatMap((h) => { const [a, b] = h.split("-").map(Number); return Array.from({ length: (b ?? a) - a + 1 }, (_, i) => a + i); }));
  for (let h = 8; h <= 17; h++) assert.ok(hours.has(h), `research runs every hour from 08 to 17 UTC (missing ${h})`);
  for (let h = 0; h < 24; h++) assert.ok(hours.has(h) || hours.has((h + 23) % 24), `no gap of more than 2 hours (at ${h})`);
});

test("jobs.md: every active scheduled AI routine has a section in the standard format that prints", () => {
  for (const r of AI.filter((x) => x.active !== false)) {
    if (r.key === "library") continue;   // the Library desk runs scripts/library-desk.mjs; it has no job-prompt section
    if (SHIPS_OFF.has(r.key)) continue;   // the matching desks run scripts/match-desk.mjs; no job-prompt section either
    if (r.key === "backlog" || r.key === "sort") { assert.equal(prompt(["backlog-triager", "--batch", "1"]).status, 0, `the ${r.key} desk's triager section`); continue; }   // planned by scripts, no section of its own
    const p = prompt([r.key, "--worker"]);
    assert.equal(p.status, 0, `${r.key}: job-prompt failed: ${p.stderr}`);
    assert.doesNotMatch(p.stdout, /^RETIRED/, `${r.key} is active but prints a retired notice`);
    assert.match(p.stdout, new RegExp(`JOB: ${r.key === "report-review" ? "report review" : r.key === "security-review" ? "security review" : r.key === "analyst" ? "exploit analyst" : r.key}\\b`), `${r.key}: no JOB line`);
    if (["analyst", "guardian"].includes(r.key)) continue;   // a worker section, and the guardian's own short format
    for (const part of ["GOAL:", "STEPS", "RULES:", "LIMITS:", "DONE WHEN:"]) assert.ok(p.stdout.includes(part), `${r.key}: section lacks ${part}`);
    if (r.status_key && r.key !== "sweep") assert.match(p.stdout, new RegExp(`TIMESTAMP:[^\\n]*${r.status_key}`), `${r.key}: TIMESTAMP does not name ${r.status_key}`);
  }
});

test("job-prompt: a retired routine and the workers only it starts print a retired notice and nothing else", () => {
  for (const r of RETIRED) {
    const p = prompt([r.key]);
    assert.equal(p.status, 0);
    assert.match(p.stdout, /^RETIRED: /);
    assert.match(p.stdout, new RegExp(`End with exactly: "CyberView ${r.key}: retired, duties moved to ${r.merged_into}"`));
    assert.doesNotMatch(p.stdout, /FINISH|data-commit|THE EVENT CHECKLIST/, `${r.key}: a retired notice must not carry instructions`);
  }
  if (AI.find((r) => r.key === "deep-sweep").active === false) assert.match(prompt(["regional-researcher", "--batch", "a"]).stdout, /^RETIRED: the CyberView "deep-sweep" routine/);
  assert.equal(prompt(["no-such-job"]).status, 1, "an unknown job still fails");
});

test("job-prompt: without lead data the gap rotation follows the coverage priorities and still reaches every region", () => {
  let thin = 0, ci = 0, n = 0;
  for (let slot = 0; slot < 26; slot++) for (const b of ["1", "2"]) {
    const out = prompt(["gap", "--batch", b], { CYBERVIEW_GAP_SLOT: String(slot), CYBERVIEW_GAP_DATA: "0" }).stdout;
    const region = (/Region in depth: (.+?)\. At least half/.exec(out) || [])[1], sector = (/Sector for the headline pass: (.+?) \(plus/.exec(out) || [])[1];
    assert.ok(region && sector, "no region or sector in the assignment");
    n++;
    if (/Africa|Middle East|Turkey|Latin America|Brazil/.test(region)) thin++;
    if (/energy|hospitals|telecoms|airports/.test(sector)) ci++;
  }
  assert.ok(thin / n >= 0.4, `thin regions get ${Math.round((100 * thin) / n)}% of gap focus, want at least 40%`);
  assert.ok(ci / n >= 0.45, `critical infrastructure gets ${Math.round((100 * ci) / n)}% of sectors, want at least 45%`);
  const all = new Set();
  for (let slot = 0; slot < 13; slot++) all.add((/Region in depth: (.+?)\. At least half/.exec(prompt(["gap", "--batch", "1"], { CYBERVIEW_GAP_SLOT: String(slot), CYBERVIEW_GAP_DATA: "0" }).stdout) || [])[1]);
  assert.equal(all.size, 13, "every focus region comes round within 13 slots");
});

test("job-prompt: with lead data the gap region is chosen from it, says why, and turns over between runs", () => {
  const outs = [0, 1, 2].map((slot) => prompt(["gap", "--batch", "1"], { CYBERVIEW_GAP_SLOT: String(slot) }).stdout);
  const regions = outs.map((o) => (/Region in depth: (.+?)\. At least half/.exec(o) || [])[1]);
  for (const r of regions) assert.ok(r, "no region in the assignment");
  if (!outs.some((o) => /chosen from the data: \d+ lead/.test(o))) return;   // no leads in this checkout: the rotation decides (test above)
  assert.ok(outs.every((o) => /chosen from the data: \d+ lead\(s\) from its region in 3 days, \d+ event\(s\) on the map/.test(o)));
  assert.ok(new Set(regions).size >= 2, "three runs in a row searched the same region");
});

// 170 of the build's 361 hygiene warnings were invented tags: the preamble named 3 of the 23 allowed ones, so writers
// guessed the rest. The list is only useful if it cannot drift from the validator again.
test("jobs.md: the writer preamble lists every allowed tag, and no tag the validator would drop", async () => {
  const { TAGS } = await import("../../scripts/lib/validate.mjs");
  const line = MD.split("\n").find((l) => l.includes("Tags come ONLY from this fixed list"));
  assert.ok(line, "the preamble must name the fixed tag list");
  for (const tag of TAGS) assert.ok(new RegExp("\\b" + tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&") + "\\b").test(line), `the preamble is missing the allowed tag "${tag}"`);
  const named = line.split(/[:.]/).flatMap((s) => s.split(",")).map((s) => s.trim()).filter((s) => /^[a-z][a-z-]+$/.test(s) && s.includes("-") === s.includes("-"));
  for (const s of named) if (/^(ransomware|data-breach|supply-chain|zero-day|ddos|espionage|critical-infrastructure|ai-enabled|third-party|phishing|insider|hacktivism|ot-ics|cloud|identity|fraud|takedown|regulation|funding|acquisition|malware|rce|poc-public)$/.test(s)) assert.ok(TAGS.includes(s), `the preamble names "${s}", which the validator would drop`);
});

test("job-prompt: researchers search for a second source, and every web reader gets the CVE record rule (2026-12-12)", () => {
  const r = prompt(["researcher", "--batch", "1"]).stdout;
  assert.match(r, /3b\. SECOND SOURCE/);
  assert.match(r, /two WebSearch calls for that story, sent in one turn/);
  assert.match(r, /Never more than two searches and one extra page a story/);
  for (const job of ["researcher", "reviewer", "updater"]) assert.match(prompt([job, "--batch", "1"]).stdout, /CVE RECORDS: .*cveawg\.mitre\.org\/api\/cve\//, job);
  // a triager opens no web page, so it does not carry the rule
  assert.doesNotMatch(prompt(["backlog-triager", "--batch", "1"]).stdout, /CVE RECORDS/);
});
