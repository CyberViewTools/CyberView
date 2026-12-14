// The launcher's wait on a long research span (scripts/dispatch.mjs, config/pipeline.json flow.launcher_span_minutes).
// Run: node scripts/span-wait.mjs
// A launcher's shell call is capped at 10 minutes, and a researcher takes 6 to 10 minutes, so researchers run in a span
// started detached by dispatch.mjs and the launcher waits on it in several foreground calls of the same turn (a
// backgrounded process is reaped only a few minutes after the turn ends). Each call waits at most WAIT_MS, then prints
// either "WAIT: ..." (run this again) or the span's last lines, ending with its "CyberView sweep:" line. No AI model.
import { readFileSync, existsSync, writeFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { ROOT } from "./lib/store.mjs";

export const SPAN_FILE = "/tmp/cyberview-span.json", SPAN_LOG = "/tmp/cyberview-span.log", WAIT_MS = 540000;
const alive = (p) => { try { process.kill(p, 0); return true; } catch { return false; } };

/** Pure: whole minutes from `now` (ms) to the next launcher wake, given the wake minutes past each hour (UTC). */
export function minutesToNextWake(now, wakes = [5, 50]) {
  const m = new Date(now).getUTCMinutes() + new Date(now).getUTCSeconds() / 60, ws = (wakes || []).map(Number).filter((x) => x >= 0 && x < 60);
  if (!ws.length) return Infinity;
  return Math.min(...ws.map((w) => ((w - m) % 60 + 60) % 60));
}
/** Pure: chain another span? (owner, 2026-12-10: "get it all done, be continuous"). A span lasts about 30 minutes and a
 *  research wake that fires while a span runs finds it running and is spent (on 10 Dec the 22:05 wake came during the
 *  21:50 span and nothing ran from 22:24 to 22:35). So when a span ends the waiter starts the next one itself unless a
 *  wake is due within `chain_min_gap_minutes`, and chained spans chain again until `chain_max_minutes` after the first
 *  span of this turn started, so the launcher's turn stays bounded and its other jobs get their turn. */
export function shouldChain(span, now, flow = {}) {
  if (!flow.chain_spans || !span) return false;
  const first = Date.parse(span.chain_from || span.started || ""), max = Number(flow.chain_max_minutes ?? 120);
  if (first > 0 && now - first > max * 6e4) return false;
  return minutesToNextWake(now, flow.launcher_wakes || [5, 35, 50]) > Number(flow.chain_min_gap_minutes ?? 3);
}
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
  let flow = {}; try { flow = JSON.parse(readFileSync(join(ROOT, "config", "pipeline.json"), "utf8")).flow || {}; } catch {}
  if (shouldChain(span, Date.now(), flow)) {
    // the normal dispatch starts it (lease, usage and standby checks included) and rewrites SPAN_FILE when it does
    spawnSync("node", [join(ROOT, "scripts", "dispatch.mjs"), "sweep", "--exec"], { cwd: ROOT, encoding: "utf8", timeout: 300000 });
    let next = null; try { next = JSON.parse(readFileSync(SPAN_FILE, "utf8")); } catch {}
    if (next && next.pid && next.pid !== span.pid && alive(next.pid)) {
      writeFileSync(SPAN_FILE, JSON.stringify({ ...next, chained: true, chain_from: span.chain_from || span.started }));
      console.log(`WAIT: the research span ended and a new one was chained (started ${next.started}, ends by ${next.until}) so research stays continuous until the next wake. Run \`node scripts/span-wait.mjs\` again in the FOREGROUND (run_in_background false, timeout 600000).`);
      console.log(spanTail(log).join("\n"));
      return;
    }
  }
  console.log(spanTail(log).join("\n"));
}
if (import.meta.url === `file://${process.argv[1]}`) await main();
