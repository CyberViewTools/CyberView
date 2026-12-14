// The deploy and CI workflows build main's code against the data branch, and one data commit starts one deploy.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const WF = join(import.meta.dirname, "..", "..", ".github", "workflows");
const read = (f) => readFileSync(join(WF, f), "utf8");
const triggers = (y) => /\non:\n([\s\S]*?)\n(?=\S)/.exec(y)[1];
const SPARSE = /sparse-checkout: \|\n\s+\/\*\n\s+!\/data\/\n\s+sparse-checkout-cone-mode: false/;

test("pages.yml: code pushes and dispatches only (data commits dispatch; nothing deploys twice)", () => {
  const y = read("pages.yml"), on = triggers(y);
  assert.match(on, /push:\n\s+branches: \[main\]\n\s+paths-ignore: \["data\/\*\*"\]/);
  assert.match(on, /workflow_dispatch:/);
  assert.doesNotMatch(on, /workflow_run|schedule|pull_request/);
  assert.match(y, /ref: main\n\s+sparse-checkout/);
  assert.match(y, SPARSE);
  assert.match(y, /uses: \.\/\.github\/actions\/data/);
  // a deploy in progress must finish: cancelling it for each newer request starved the site for hours (6 Dec 2026)
  assert.match(y, /group: pages\n\s+cancel-in-progress: false/);
  assert.match(y, /verify-build\.mjs --against-live/);
  assert.match(y, /verify-build\.mjs --live/);
});

test("build.yml: pull requests and pushes to main, against the data branch", () => {
  const y = read("build.yml"), on = triggers(y);
  assert.match(on, /pull_request:\n\s+branches: \[main\]/);
  assert.match(on, /push:\n\s+branches: \[main\]/);
  assert.match(y, SPARSE);
  assert.ok((y.match(/uses: \.\/\.github\/actions\/data/g) || []).length >= 2, "validate and browser jobs mount the data");
});

test("collect, feeds and the pipeline check never share a concurrency group (a pending run would cancel another)", () => {
  const groups = ["collect.yml", "feeds.yml", "pipecheck.yml"].map((f) => /concurrency:[\s\S]*?group: (\S+)/.exec(read(f))[1]);
  assert.equal(new Set(groups).size, 3, `groups: ${groups.join(", ")}`);
  assert.ok(!groups.includes("data-writes"));
});

test("pages.yml: a live check Cloudflare blocks (HTTP 403) fails the run without a pointless second deploy", () => {
  const y = read("pages.yml");
  assert.match(y, /name: Deploy again when the live site did not take the build\n\s+if: steps\.live1\.outcome == 'failure' && steps\.live1\.outputs\.blocked != 'true'/);
  assert.match(y, /if: steps\.live1\.outputs\.blocked == 'true'\n\s+run: \|\n[^\n]*\n\s+exit 1/);
  const v = readFileSync(join(import.meta.dirname, "..", "..", "scripts", "verify-build.mjs"), "utf8");
  assert.match(v, /refused >= 3/);
  assert.match(v, /blocked=true/);
});
