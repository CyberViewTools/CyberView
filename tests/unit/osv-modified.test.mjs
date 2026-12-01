// The OSV change list (modified_id.csv) is read into one array; npm's list has more rows than a spread call can take.
import { test } from "node:test";
import assert from "node:assert/strict";
import { modifiedSince } from "../../scripts/ranges.mjs";

test("an OSV change list served whole with 200 000 rows is read in full", async () => {
  const body = Array.from({ length: 200000 }, (_, i) => `2026-11-29T00:00:${String(59 - (i % 60)).padStart(2, "0")}Z,npm/GHSA-${i}`).join("\n") + "\n";
  const real = globalThis.fetch;
  globalThis.fetch = async () => new Response(body, { status: 200 });
  try {
    const all = await modifiedSince("https://osv.test/npm/modified_id.csv", "");
    assert.equal(all.length, 200000);
    assert.equal(all[0].id, "GHSA-0");
  } finally { globalThis.fetch = real; }
});
