// The verdict engine of My software matching for Node (match schema 8, 12.4): site/workbench-lib.js run through node:vm,
// exactly as the product dictionary build loads it, so the back end and the browser run the same function and cannot
// disagree. Pure: no file is written and nothing is sent anywhere.
//   matchVerdict(item, cveId, ranges, ctx)   W.matchVerdict: the explanation object of 8.5
//   stratumOf(verdict, item, ranges)         the 12.4 stratum key "verdict|scheme|strength|source" of a decisive verdict
//                                            (its raw verdict when a gate turned it into "check"), or null for "check"
import { readFileSync } from "node:fs";
import { join } from "node:path";
import vm from "node:vm";

const ROOT = join(import.meta.dirname, "..", "..");
/** A fresh copy of site/workbench-lib.js (the same file the page loads). */
export function loadWorkbench(file = join(ROOT, "site", "workbench-lib.js")) {
  const sb = { window: {} };
  vm.runInNewContext(readFileSync(file, "utf8"), sb);
  return sb.window.CVWorkbench;
}
export const W = loadWorkbench();
// results cross the vm boundary as plain objects (the sandbox's arrays fail deepStrictEqual against this realm's)
const plain = (x) => (x == null ? x : JSON.parse(JSON.stringify(x)));
export const REASONS = plain(W.REASONS);
export const STATES = ["affected", "not_affected", "fixed_in_build", "check"];
export const DECISIVE = ["affected", "not_affected", "fixed_in_build"];

export function matchVerdict(item, cveId, ranges, ctx) { return plain(W.matchVerdict(item, cveId, ranges, ctx)); }

/** 12.4 stratum: verdict x scheme x identity strength x source, e.g. "not_affected|openssh|A|nvd". The item and ranges are
 *  accepted for the contract; the key is read from the verdict's own deciding steps, so it is the same wherever computed. */
export function stratumOf(verdict, item, ranges) { void item; void ranges; return W.stratumKey(verdict); }

/** A stratum key -> its parts. */
export function stratumParts(key) {
  const [verdict, scheme, strength, source] = String(key || "").split("|");
  return { verdict, scheme, strength, source };
}
