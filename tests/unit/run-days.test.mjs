// Readers of data/runs list day folders only (runDays in scripts/lib/store.mjs): a stray file there must not stop
// collect, feeds or the deploy, as data/runs/fix-r1.mjs did on 2026-11-28.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runDays } from "../../scripts/lib/store.mjs";

test("run days: only YYYY-MM-DD folders, oldest first; stray files and other folders are skipped", () => {
  const dir = mkdtempSync(join(tmpdir(), "runs-"));
  for (const d of ["2026-11-27", "2026-11-25", "2026-11-28"]) mkdirSync(join(dir, d));
  writeFileSync(join(dir, "fix-r1.mjs"), "// stray");
  writeFileSync(join(dir, "2026-11-29"), "a file named like a day");
  mkdirSync(join(dir, "notes"));
  assert.deepEqual(runDays(dir), ["2026-11-25", "2026-11-27", "2026-11-28"]);
  assert.deepEqual(runDays(dir, "2026-11-27"), ["2026-11-27", "2026-11-28"], "since a day");
  assert.deepEqual(runDays(join(dir, "missing")), [], "no folder");
});
