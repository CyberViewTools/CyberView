import { test } from "node:test";
import assert from "node:assert/strict";
import { sameFiles } from "../../scripts/propose.mjs";

test("an open pull request with the same file content counts as already proposed", () => {
  assert.equal(sameFiles(["config/feeds.d/a.json"], { "config/feeds.d/a.json": "abc" }, { "config/feeds.d/a.json": "abc" }), true);
});

test("a changed file, a missing file or no files is a new proposal", () => {
  assert.equal(sameFiles(["a"], { a: "abc" }, { a: "def" }), false);
  assert.equal(sameFiles(["a", "b"], { a: "abc", b: "x" }, { a: "abc", b: "" }), false);
  assert.equal(sameFiles([], {}, {}), false);
});
