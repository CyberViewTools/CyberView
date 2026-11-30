// Load Hoot's browser engine (site/hoot-engine.js, a plain script) and his brain (config/hoot/*.json) in Node, for the
// unit tests and scripts/hoot-check.mjs. The engine runs exactly as in the browser's worker: no DOM, no network.
import { readFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import vm from "node:vm";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..", "..");
const FILES = ["persona", "lines", "intents", "synonyms", "faq", "report-to"];

export function loadEngine(root = ROOT) {
  const self = {};
  vm.runInNewContext(readFileSync(join(root, "site", "hoot-engine.js"), "utf8"), { self, console }, { filename: "hoot-engine.js" });
  return self.HootEngine;
}

export function loadBrain(root = ROOT) {
  const b = {};
  for (const f of FILES) b[f.replace("-", "_")] = JSON.parse(readFileSync(join(root, "config", "hoot", f + ".json"), "utf8"));
  return b;
}
