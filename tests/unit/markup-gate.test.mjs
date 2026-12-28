// One record whose text holds markup or a script URL is quarantined by the build and never stops the deploy (2026-12-28: a
// summary that spelled out a "javascript" link failed the security check of every deploy and feeds run for 3.5 hours).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { markupProblems, quarantinedPaths } from "../../scripts/lib/validate.mjs";

test("markup: script URLs and tags in any shown text field are named, plain wording passes", () => {
  assert.deepEqual(markupProblems({ title: "Stored XSS in a forum", summary: "A visitor can post a JavaScript link." }), []);
  assert.match(markupProblems({ summary: "can post a javascript: link" })[0], /"summary" contains markup or a script URL/);
  assert.match(markupProblems({ plain: "a <script> tag" })[0], /"plain"/);
  assert.equal(markupProblems({ report: { url: "javascript:x" } }).length, 1);
  assert.equal(markupProblems({ sources: [{ url: "javascript:x" }] }).length, 1);
});
test("quarantined paths: only event files named by the build's own report", () => {
  const s = quarantinedPaths({ quarantined: ["events/2026-12/a.json: field \"summary\" contains markup", "kev/b.json: x", "events: id \"c\" is stored twice (events/2026-11/c.json and events/2026-12/c.json)"] });
  assert.deepEqual([...s], ["events/2026-12/a.json"]);
  assert.equal(quarantinedPaths(null).size, 0);
});
test("the build and the security check use the same rule", () => {
  for (const f of ["build.mjs", "security-check.mjs"]) assert.match(readFileSync(new URL(`../../scripts/${f}`, import.meta.url), "utf8"), /markupProblems\(e\)/, f);
});
