// PreToolUse hook for every AI worker (headless workers via scripts/run-job.mjs --settings, research subagents via
// .claude/agents/cv-worker.md). Reads the hook's JSON on stdin; exit 0 allows the call, exit 2 refuses it and tells the
// worker why on stderr. The rules are in scripts/lib/worker-guard.mjs. No AI model, no network. Fails closed: input it
// cannot read is refused.
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { toolProblem } from "./lib/worker-guard.mjs";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
let ev;
try { ev = JSON.parse(readFileSync(0, "utf8") || "{}"); } catch { process.stderr.write("worker guard: unreadable hook input; refused\n"); process.exit(2); }
const why = toolProblem(ev.tool_name, ev.tool_input, ev.cwd || ROOT, ROOT, process.env.CYBERVIEW_GUARD_MODE === "job" ? "job" : "");
if (why) { process.stderr.write(`Refused by the CyberView worker guard: ${why}.\n`); process.exit(2); }
process.exit(0);
