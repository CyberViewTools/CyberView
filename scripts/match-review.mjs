// The owner's review packet of the gold set (match schema 12.4; owner, 2026-11-27: he checks these himself). No AI model.
// Run (normally in .github/workflows/match-desk.yml, job match-gold):
//   node scripts/match-review.mjs write [--date YYYY-MM-DD] [--again]
//        the cases waiting for the owner (disagreements, then the fixed 5% sample of agreed cases), at most 50 ->
//        data/match/review/<date>.csv (exactly the columns of 12.4) and <date>.md (the same, readable on a phone);
//        --again also takes cases sent in an earlier packet that is still unanswered
//   node scripts/match-review.mjs apply <file.csv>...      answers from filled packets
//   node scripts/match-review.mjs apply --files            every packet in data/match/review/ with answers in it
//   node scripts/match-review.mjs apply --issues           open issues labelled match-review, opened by the repository's
//                                                          owner, a member or a collaborator; each applied issue gets a
//                                                          comment and is closed (needs gh and GH_TOKEN)
//   node scripts/match-review.mjs status                   packets on file and answers still missing
// owner_answer: affected | not_affected | cant_tell | source_wrong. source_wrong sets the case aside with the advisory
// recorded as the reason (scripts/lib/match-review.mjs applyAnswers). Nothing in a packet comes from a client.
import { existsSync, readdirSync, readFileSync, writeFileSync, mkdirSync } from "node:fs";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { ROOT, DATA, nowIso, readJson } from "./lib/store.mjs";
import * as G from "./lib/match-gold.mjs";
import * as RV from "./lib/match-review.mjs";

export const REVIEW_DIR = join(DATA, "match", "review"), GOLD_DIR = join(DATA, "match", "gold");
const arg = (k, d = null) => { const i = process.argv.indexOf("--" + k); return i > 0 && process.argv[i + 1] && !process.argv[i + 1].startsWith("--") ? process.argv[i + 1] : d; };

/** Write the packet for `date` into `dir` from the store's cases; marks each case with the packet's date. -> rows written. */
export function writePacket(store, { date, dir = REVIEW_DIR, again = false } = {}) {
  // a packet the owner has started answering is never written over; new cases wait for the next day's packet
  const file = join(dir, `${date}.csv`);
  if (existsSync(file) && RV.readAnswers(readFileSync(file, "utf8")).answers.length) return 0;
  const cases = RV.packetCases(store.items.values(), { date, again });
  if (!cases.length) return 0;
  const rows = cases.map(RV.packetRow);
  mkdirSync(dir, { recursive: true });
  writeFileSync(join(dir, `${date}.csv`), RV.toCsv(rows));
  writeFileSync(join(dir, `${date}.md`), RV.toMarkdown(rows, { date }));
  for (const c of cases) if (c.packet !== date) store.put(c.case_id, { ...c, packet: date });
  return rows.length;
}
/** Apply answers from text to the store. -> applyAnswers' result plus the reader's errors. */
export function applyText(store, text, { via, at = nowIso() }) {
  const { answers, errors } = RV.readAnswers(text);
  const r = RV.applyAnswers(store.items, answers, { via, at });
  for (const id of r.changed) store.put(id, store.items.get(id));
  return { ...r, errors };
}

function issuesApply(store) {
  const gh = (args, input) => spawnSync("gh", args, { encoding: "utf8", input, timeout: 60000 });
  const r = gh(["api", "-X", "GET", "repos/{owner}/{repo}/issues", "-f", "labels=match-review", "-f", "state=open", "-f", "per_page=50"]);
  let list = []; try { list = JSON.parse(r.stdout || "[]"); } catch {}
  let n = 0;
  for (const is of list) {
    if (is.pull_request) continue;
    if (!RV.issueAllowed(is)) { console.log(`match-review: issue #${is.number} not read (opened by ${String(is.author_association || "none").toLowerCase()}, not the owner, a member or a collaborator)`); continue; }
    const res = applyText(store, is.body || "", { via: `issue #${is.number}` });
    n += res.applied;
    const body = `Applied ${res.applied} answer(s) to the gold set (${res.unchanged} unchanged${res.unknown.length ? `, ${res.unknown.length} unknown case id(s): ${res.unknown.slice(0, 10).join(", ")}` : ""}).${res.errors.length ? `\n\nNot read:\n${res.errors.slice(0, 20).map((e) => `- ${e}`).join("\n")}` : ""}`;
    // an issue with answers is answered and closed; one with nothing readable is told once (not every hour)
    if (res.applied || res.unchanged) { gh(["issue", "comment", String(is.number), "--body-file", "-"], body); gh(["issue", "close", String(is.number)]); }
    else if (!is.comments) gh(["issue", "comment", String(is.number), "--body-file", "-"], body);
    console.log(`match-review: issue #${is.number}: ${res.applied} applied, ${res.unchanged} unchanged, ${res.unknown.length} unknown, ${res.errors.length} not read`);
  }
  return n;
}

function main() {
  const cmd = process.argv[2], g = ((readJson(join(ROOT, "config", "pipeline.json"), {}) || {}).match || {}).gold || {}, store = G.openCaseStore(GOLD_DIR, "gold", { minChecked: g.min_checked || 20, precision: g.precision || 0.99 });
  if (cmd === "write") {
    const date = arg("date", nowIso().slice(0, 10));
    if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) { console.error("match-review: --date YYYY-MM-DD"); process.exit(1); }
    const n = writePacket(store, { date, again: process.argv.includes("--again") }); store.save();
    console.log(n ? `match-review: ${n} case(s) in data/match/review/${date}.csv and .md` : "match-review: no case waits for the owner");
    return;
  }
  if (cmd === "apply") {
    let total = 0;
    const files = process.argv.slice(3).filter((x) => !x.startsWith("--"));
    if (process.argv.includes("--files") && existsSync(REVIEW_DIR)) files.push(...readdirSync(REVIEW_DIR).filter((f) => /^\d{4}-\d{2}-\d{2}\.csv$/.test(f)).sort().map((f) => join(REVIEW_DIR, f)));
    for (const f of files) {
      const res = applyText(store, readFileSync(f, "utf8"), { via: `file ${f.replace(/^.*\/(match\/review\/)/, "$1")}` });
      total += res.applied;
      if (res.applied || res.unknown.length || res.errors.length) console.log(`match-review: ${f}: ${res.applied} applied, ${res.unchanged} unchanged, ${res.unknown.length} unknown${res.errors.length ? `; not read: ${res.errors.slice(0, 5).join("; ")}` : ""}`);
    }
    if (process.argv.includes("--issues")) total += issuesApply(store);
    store.save();
    console.log(`match-review: ${total} answer(s) applied`);
    return;
  }
  if (cmd === "status") {
    const packets = existsSync(REVIEW_DIR) ? readdirSync(REVIEW_DIR).filter((f) => f.endsWith(".csv")).sort() : [], waiting = [...store.items.values()].filter(G.needsOwner);
    console.log(`match-review: ${packets.length} packet(s) on file (${packets.slice(-3).join(", ") || "none"}); ${waiting.length} case(s) wait for the owner (${waiting.filter((c) => c.packet).length} already in a packet)`);
    return;
  }
  console.error("usage: match-review.mjs write [--date YYYY-MM-DD] [--again] | apply <file.csv>... [--files] [--issues] | status"); process.exit(1);
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
