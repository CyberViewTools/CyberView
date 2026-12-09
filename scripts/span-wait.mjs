// The launcher's wait on a long research span (scripts/dispatch.mjs, config/pipeline.json flow.launcher_span_minutes).
// Run: node scripts/span-wait.mjs
// A launcher's shell call is capped at 10 minutes, and a researcher takes 6 to 10 minutes, so researchers run in a span
// started detached by dispatch.mjs and the launcher waits on it in several foreground calls of the same turn (a
// backgrounded process is reaped only a few minutes after the turn ends). Each call waits at most WAIT_MS, then prints
// either "WAIT: ..." (run this again) or the span's last lines, ending with its "CyberView sweep:" line. No AI model.
import { readFileSync, existsSync } from "node:fs";

export const SPAN_FILE = "/tmp/cyberview-span.json", SPAN_LOG = "/tmp/cyberview-span.log", WAIT_MS = 540000;
const alive = (p) => { try { process.kill(p, 0); return true; } catch { return false; } };

/** Pure: what the waiter prints once the span has ended, from the span log's text. */
export function spanTail(text, status = "") {
  const lines = String(text || "").split("\n").filter((l) => l.trim());
  const end = lines.filter((l) => l.startsWith("CyberView sweep:")).pop();
  const tail = lines.filter((l) => /HEADLESS UNAVAILABLE/.test(l)).slice(-1);
  return [...tail, end || `CyberView sweep: research span ended${status ? ` (${status})` : ""}`];
}

async function main() {
  const span = existsSync(SPAN_FILE) ? JSON.parse(readFileSync(SPAN_FILE, "utf8")) : null;
  if (!span || !span.pid) { console.log("CyberView sweep: no research span running"); return; }
  const t0 = Date.now();
  while (alive(span.pid) && Date.now() - t0 < WAIT_MS) await new Promise((r) => setTimeout(r, 10000));
  if (alive(span.pid)) {
    console.log(`WAIT: the research span (started ${span.started}, ends by ${span.until}) is still running. Run \`node scripts/span-wait.mjs\` again in the FOREGROUND (run_in_background false, timeout 600000).`);
    return;
  }
  const log = existsSync(SPAN_LOG) ? readFileSync(SPAN_LOG, "utf8") : "";
  console.log(spanTail(log).join("\n"));
}
if (import.meta.url === `file://${process.argv[1]}`) await main();
