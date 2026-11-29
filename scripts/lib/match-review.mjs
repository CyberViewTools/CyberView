// The owner's review packet of the gold set (match schema 12.4; owner, 2026-11-27: he checks these himself). Pure: no file,
// network or model here (scripts/match-review.mjs writes and reads the files and the GitHub issues).
// A packet is data/match/review/<YYYY-MM-DD>.csv and a matching .md readable on a phone: one row per case to check, with
// everything needed to decide without opening anything else in CyberView, at most 50 cases, disagreements first. The owner
// fills owner_answer (affected / not_affected / cant_tell / source_wrong) and owner_note, and returns it by committing the
// filled file or by pasting it (or one "<case id> <answer> <note>" line per case) into a GitHub issue labelled match-review.
// Nothing in a packet comes from a client: only public CVE records, vendor advisories and the labellers' answers.
import { needsOwner } from "./match-gold.mjs";

export const COLUMNS = ["case_id", "cve", "vendor", "product", "product_id", "version", "advisory", "labeller_1_answer", "labeller_1_quote", "labeller_2_answer", "labeller_2_quote", "why", "owner_answer", "owner_note"];
export const OWNER_ANSWERS = ["affected", "not_affected", "cant_tell", "source_wrong"];
export const MAX_CASES = 50, NOTE_MAX = 500;
export const CASE_RE = /^CVE-\d{4}-\d{4,}\/[0-9a-f]{10}$/;
// the people whose issue answers are read: the repository's owner, members and collaborators (an issue anyone can open on a
// public repository must never change a gold label)
export const TRUSTED = new Set(["OWNER", "MEMBER", "COLLABORATOR"]);
const SAY = { affected: "affected", not_affected: "not affected", cant_tell: "can't tell" };
const WHY = { disagreement: "disagreement", sample: "5% sample" };
const txt = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);

/** Pure: the cases for a packet: those waiting for the owner (needsOwner) not already in a packet (or in this date's packet,
 *  which is written again with them), disagreements first, then the 5% sample, each by case id; at most `max`. `again`
 *  also takes cases sent in an earlier packet that is still unanswered. */
export function packetCases(cases, { max = MAX_CASES, date, again = false } = {}) {
  const list = [...cases].filter((c) => needsOwner(c) && (!c.packet || c.packet === date || again));
  list.sort((a, b) => (a.status === "disputed" ? 0 : 1) - (b.status === "disputed" ? 0 : 1) || (a.case_id < b.case_id ? -1 : 1));
  return list.slice(0, Math.max(0, Math.min(MAX_CASES, max)));
}
const label = (c, n) => (Array.isArray(c.labels) ? c.labels : []).find((l) => l.n === n) || {};
/** Pure: one packet row (the columns of 12.4), owner columns empty. */
export function packetRow(c) {
  const a = label(c, 1), b = label(c, 2);
  return { case_id: c.case_id, cve: c.cve, vendor: txt(c.vendor, 80), product: txt(c.product, 120), product_id: c.product_id, version: txt(c.version, 64), advisory: txt(c.advisory, 500),
    labeller_1_answer: SAY[a.answer] || "", labeller_1_quote: txt(a.quote, 200), labeller_2_answer: SAY[b.answer] || "", labeller_2_quote: txt(b.quote, 200),
    why: WHY[c.why] || (c.status === "disputed" ? WHY.disagreement : WHY.sample), owner_answer: "", owner_note: "" };
}

/* ---------- CSV (RFC 4180) ---------- */
// a cell a spreadsheet would run as a formula is prefixed with ' (quotes come from vendor pages)
const cell = (v, k) => { let s = String(v == null ? "" : v); if (k !== "owner_answer" && k !== "owner_note" && /^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s; };
/** Pure: rows -> CSV text with the header line, CRLF line ends. */
export function toCsv(rows) { return [COLUMNS.join(","), ...rows.map((r) => COLUMNS.map((k) => cell(r[k], k)).join(","))].join("\r\n") + "\r\n"; }
/** Pure: CSV text -> array of string arrays (quoted cells, doubled quotes, line breaks inside quotes, CRLF or LF). */
export function parseCsv(text) {
  const rows = []; let row = [], f = "", q = false, i = 0; const s = String(text == null ? "" : text).replace(/^﻿/, "");
  for (; i < s.length; i++) {
    const ch = s[i];
    if (q) { if (ch === '"') { if (s[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += ch; continue; }
    if (ch === '"' && f === "") q = true;
    else if (ch === ",") { row.push(f); f = ""; }
    else if (ch === "\n" || ch === "\r") { if (ch === "\r" && s[i + 1] === "\n") i++; row.push(f); rows.push(row); row = []; f = ""; }
    else f += ch;
  }
  if (f !== "" || row.length) { row.push(f); rows.push(row); }
  return rows.filter((r) => r.some((x) => x.trim() !== ""));
}

/* ---------- the phone-readable copy ---------- */
// the packet's text is shown as text: Markdown's link, emphasis, code and HTML marks are escaped
const md = (s) => String(s == null ? "" : s).replace(/[\\`*_[\]<>#|]/g, (m) => "\\" + m);
/** Pure: the .md beside the .csv: one short block per case, in the CSV's order and with the same case ids. */
export function toMarkdown(rows, { date } = {}) {
  const out = [`# Match review packet ${md(date || "")}`, "",
    `${rows.length} case${rows.length === 1 ? "" : "s"} to check, disagreements first. For each: open the advisory, find the line about this product and version, and answer **affected**, **not_affected**, **cant_tell** or **source_wrong** (the advisory itself is wrong; the case is set aside with the advisory as the reason).`, "",
    `Answer in the .csv beside this file (owner_answer, owner_note) and commit it, or open a GitHub issue labelled match-review with the filled CSV or one line per case: \`<case id> <answer> <note>\`.`, "",
    "The two answers below are from CyberView Tools AI labellers (labeller 1 on Sonnet, labeller 2 on Opus), each reading the vendor's advisory on its own; neither was shown CyberView's verdict, and neither is shown here. The quotes are the advisory's own words, checked word for word by a script.", ""];
  rows.forEach((r, i) => {
    out.push(`## ${i + 1}. ${md(r.cve)}: ${md(r.vendor)} ${md(r.product)} ${md(r.version)}`, "",
      `- Case: \`${r.case_id}\``, `- Product id: ${md(r.product_id)}`, `- Version under test: ${md(r.version)}`, `- Advisory: ${md(r.advisory)}`, `- In the packet for: ${md(r.why)}`,
      `- Labeller 1: ${md(r.labeller_1_answer)}${r.labeller_1_quote ? ` (quote: "${md(r.labeller_1_quote)}")` : ""}`,
      `- Labeller 2: ${md(r.labeller_2_answer)}${r.labeller_2_quote ? ` (quote: "${md(r.labeller_2_quote)}")` : ""}`,
      "- Your answer: affected / not_affected / cant_tell / source_wrong", "");
  });
  return out.join("\n");
}

/* ---------- reading answers ---------- */
const LINE = /^\s*[-*]?\s*`?(CVE-\d{4}-\d{4,}\/[0-9a-f]{10})`?\s*[,;:|]?\s*(affected|not_affected|not affected|cant_tell|can't tell|source_wrong)\b[\s,;:|-]*(.*)$/i;
const normAnswer = (s) => String(s || "").trim().toLowerCase().replace(/[’']/g, "").replace(/[\s-]+/g, "_");   // "not affected" -> not_affected, "can't tell" -> cant_tell
/** Pure: the owner's answers in a filled packet or an issue body: a CSV with the packet's header (anywhere in the text, also
 *  inside a ``` fence), else lines "<case id> <answer> <note>". Rows with an empty owner_answer are skipped.
 *  -> { answers: [{case_id, answer, note}], errors: [text] } */
export function readAnswers(text) {
  const s = String(text == null ? "" : text), answers = [], errors = [];
  const start = s.search(/^\s*"?case_id"?\s*,/m);
  if (start >= 0) {
    const body = s.slice(start).split(/^```/m)[0], rows = parseCsv(body), head = rows[0].map((h) => h.trim().replace(/^"|"$/g, ""));
    const ix = (k) => head.indexOf(k), ci = ix("case_id"), ai = ix("owner_answer"), ni = ix("owner_note");
    if (ci < 0 || ai < 0) return { answers, errors: ["the CSV has no case_id or owner_answer column"] };
    for (const r of rows.slice(1)) {
      const id = String(r[ci] || "").trim(), raw = String(r[ai] || "").trim();
      if (!raw) continue;
      const answer = normAnswer(raw);
      if (!CASE_RE.test(id)) { errors.push(`not a case id: ${txt(id, 60)}`); continue; }
      if (!OWNER_ANSWERS.includes(answer)) { errors.push(`${id}: "${txt(raw, 40)}" is not one of ${OWNER_ANSWERS.join(", ")}`); continue; }
      answers.push({ case_id: id, answer, note: txt(ni >= 0 ? r[ni] : "", NOTE_MAX) });
    }
    return { answers, errors };
  }
  for (const l of s.split(/\r?\n/)) { const m = LINE.exec(l); if (m) answers.push({ case_id: m[1], answer: normAnswer(m[2]), note: txt(m[3], NOTE_MAX) }); }
  if (!answers.length) errors.push("no answers found: paste the filled CSV, or one line per case: <case id> <answer> <note>");
  return { answers, errors };
}
/** Pure: is an issue one whose answers are read? Labelled match-review and opened by the repository's owner, a member or a
 *  collaborator (the REST API's author_association). */
export function issueAllowed(issue) {
  const labels = (issue && Array.isArray(issue.labels) ? issue.labels : []).map((l) => (typeof l === "string" ? l : l && l.name));
  return !!issue && labels.includes("match-review") && TRUSTED.has(String(issue.author_association || "").toUpperCase());
}
/** Pure: apply the owner's answers to the gold cases (Map case_id -> case; changed in place). affected / not_affected: the
 *  case is "checked" with the owner's label, which always counts as gold and measures the labellers; cant_tell: set aside;
 *  source_wrong: set aside with the advisory recorded as the reason (`source_page`). A later answer replaces an earlier one
 *  (the earlier is kept in `owner.prev`). -> { applied, unchanged, unknown: [ids], changed: [ids] } */
export function applyAnswers(items, answers, { via = "", at = "" } = {}) {
  const r = { applied: 0, unchanged: 0, unknown: [], changed: [] };
  for (const a of answers || []) {
    const c = items.get(a.case_id);
    if (!c) { r.unknown.push(a.case_id); continue; }
    if (c.owner && c.owner.answer === a.answer && (c.owner.note || "") === (a.note || "")) { r.unchanged++; continue; }
    const was = c.owner ? c.owner.was : c.status;
    const owner = { answer: a.answer, note: txt(a.note, NOTE_MAX), at, via: txt(via, 120), was, ...(c.owner ? { prev: { answer: c.owner.answer, at: c.owner.at } } : {}) };
    const set = a.answer === "affected" || a.answer === "not_affected";
    const next = { ...c, owner, status: set ? "checked" : "set-aside", verdict_expected: set ? a.answer : null,
      set_aside: set ? null : a.answer === "source_wrong" ? "source-wrong" : "owner-cant-tell", source_page: a.answer === "source_wrong" ? c.advisory || null : null };
    items.set(a.case_id, next); r.applied++; r.changed.push(a.case_id);
  }
  return r;
}

/* ---------- the owner's report ---------- */
const pc = (x) => (x == null ? "n/a" : `${Number(x).toFixed(1)}%`);
const num = (x) => (x == null ? "n/a" : Number(x).toLocaleString("en-US"));
/** Pure: the owner's short report, readable on a phone (Markdown): from the match build's data/match/meta.json (coverage, the
 *  ground-truth test, proven strata, the false-clear bar, the gates) and the gold desk's proof.json (the labellers, the cases
 *  waiting for him), and the packets on file. Figures only; nothing here is computed again. */
export function ownerReport({ meta = null, proof = null, packets = [], date = "" } = {}) {
  const out = [`# My software matching: where the proof stands (${md(date)})`, ""];
  if (!meta) out.push("The match build has not run yet (data/match/meta.json is missing): there are no coverage figures or proven strata to report.", "");
  else {
    const cv = meta.coverage || {}, gt = meta.ground_truth || {}, fc = meta.false_clear || {}, strata = meta.strata || {}, keys = Object.keys(strata), pr = keys.filter((k) => strata[k].proven);
    out.push(`Match build ${md(meta.built_at || "")}: ${meta.ok ? "passed its gates" : "REFUSED by a gate (the last good lookup is kept)"}.`, "",
      "## Coverage", `- CVEs with a range from any source: ${num(cv.cves_with_ranges)}`,
      `- By source: ${Object.entries(cv.by_source_pct || {}).map(([k, v]) => `${md(k.replace(/_pct$/, ""))} ${pc(v)}`).join(", ") || "n/a"}`,
      `- Ranges joined to a product: ${pc(cv.ranges_resolved_pct)}`,
      `- Products in the dictionary: ${num(cv.names && cv.names.products)}; names not resolved: ${num(cv.names && cv.names.unresolved)}`,
      `- Measured cases decisive before the gates: ${pc(cv.cases && cv.cases.raw_decisive_pct)}; as published: ${pc(cv.cases && cv.cases.published_decisive_pct)}`, "",
      "## Ground truth (the other sources against NVD)", `- ${num(gt.cves)} CVEs, ${num(gt.compared)} versions compared; agree ${gt.agree_pct == null ? "n/a" : pc(gt.agree_pct * 100)}`,
      `- False "not affected": ${num(gt.false_not_affected)} (target 0); false "affected": ${num(gt.false_affected)}; check: ${gt.check_pct == null ? "n/a" : pc(gt.check_pct * 100)}`, "",
      "## Proven (99% at 95% confidence)", `- ${pr.length} of ${keys.length} strata proven.`);
    // stratum keys are CyberView's own (verdict|scheme|strength|source): shown as code, never as Markdown
    const key = (k) => `\`${String(k).replace(/`/g, "")}\``;
    for (const k of pr.slice(0, 20)) out.push(`- proven: ${key(k)}: ${pc(strata[k].precision * 100)} on ${num(strata[k].gold_n)} checked cases`);
    const un = keys.filter((k) => !strata[k].proven).sort((a, b) => (strata[a].need || 0) - (strata[b].need || 0));
    for (const k of un.slice(0, 10)) out.push(`- not yet: ${key(k)}: ${num(strata[k].gold_n)} checked, ${num(strata[k].gold_errors)} wrong, ${num(strata[k].need)} more needed`);
    if (un.length > 10) out.push(`- and ${un.length - 10} more strata not yet proven`);
    out.push("", "## False clears (at most 0.1%)", `- ${num(fc.n)} not-affected cases counted (gold and three-source silver), ${num(fc.errors)} wrong: ${fc.proven ? "PROVEN, not-affected answers may be shown" : `not proven, ${num(fc.need)} more needed; every not-affected answer is shown as check`}`);
    const gates = (meta.gates || []).filter((g) => !g.ok); if (gates.length) { out.push("", "## Gates that failed"); for (const g of gates) out.push(`- ${g.gate}: ${md(g.name)} (${num(g.count)})`); }
    out.push("");
  }
  const lab = (proof && proof.labellers) || null, gold = (proof && proof.gold) || {};
  out.push("## Labellers and your checks");
  if (!proof) out.push("- The gold desk has not written its figures yet (data/match/proof.json).");
  else out.push(`- Gold cases: ${num(gold.cases)}; waiting for your answer: ${num(gold.waiting_for_owner)}`, `- AI labels ${lab && lab.ai_ok ? "count as gold" : "do not count as gold yet"}: ${md(lab ? lab.why : "")}`,
    `- Your 5% sample: ${num(lab && lab.sample.checked)} checked, agreed AI label right in ${lab && lab.sample.accuracy != null ? pc(lab.sample.accuracy * 100) : "n/a"}`);
  out.push(`- Review packets on file: ${packets.length}${packets.length ? ` (latest ${md(String(packets[packets.length - 1]).replace(/\.csv$/, ""))}, in data/match/review/)` : ""}`, "",
    "Figures from CyberView's match build and gold desk; the labellers are CyberView Tools AI. No visitor's software list is used anywhere in this.");
  return out.join("\n") + "\n";
}
