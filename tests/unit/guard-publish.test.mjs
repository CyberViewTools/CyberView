// The guard when the live site cannot be read from where it runs: GitHub's record of publishing decides (2026-12-28).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { publishState, assessUnread } from "../../scripts/guard.mjs";

const now = Date.parse("2026-12-28T19:00:00Z");
const ok = (t) => ({ created_at: t, steps: [{ name: "Run actions/deploy-pages@v4", conclusion: "success", completed_at: t }, { name: "Fail when the live site refuses GitHub's runners (Cloudflare HTTP 403)", conclusion: "failure" }] });
const stopped = (t) => ({ created_at: t, steps: [{ name: "Security check", conclusion: "failure", completed_at: t }, { name: "Run actions/deploy-pages@v4", conclusion: "skipped" }] });

test("a published run counts although Cloudflare refused the confirmation", () => {
  const r = assessUnread(publishState([ok("2026-12-28T18:40:00Z")]), now);
  assert.deepEqual(r.fails, []); assert.match(r.warns[0], /last published it 20 minutes ago/);
});
test("deploys that stop before publishing fail, naming the step", () => {
  const r = assessUnread(publishState([stopped("2026-12-28T18:42:00Z"), stopped("2026-12-28T15:32:00Z"), ok("2026-12-28T15:24:00Z")]), now);
  assert.match(r.fails[0], /nothing has been published for 216 minutes.*"Security check"/); assert.deepEqual(r.heal, ["deploy"]);
  assert.match(assessUnread(publishState([stopped("2026-12-28T17:00:00Z")]), now).fails[0], /more than 120 minutes/);
});
test("no evidence at all is still a failure", () => { assert.equal(assessUnread(publishState([]), now).fails.length, 1); });
test("a stopped deploy has an alert label of its own", () => {
  const y = readFileSync(new URL("../../.github/workflows/pages.yml", import.meta.url), "utf8");
  assert.match(y, /alert\.sh publish-stopped "The site is not publishing" stopped\.md failing/);
  assert.match(y, /alert\.sh publish-stopped "The site is not publishing" stopped\.md healthy/);
});
