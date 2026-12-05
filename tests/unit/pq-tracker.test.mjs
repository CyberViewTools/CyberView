// Unit tests for the post-quantum readiness tracker (scripts/pq-tracker.mjs): the config is cleaned, a run is due weekly,
// a failed host keeps its last good answer, and the published copy holds only what the page shows. node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { loadGroups, due, merge, forSite } from "../../scripts/pq-tracker.mjs";

test("the committed config is clean: every group has a key and name, every host is public and named", () => {
  const cfg = JSON.parse(readFileSync(new URL("../../config/pq-tracker.json", import.meta.url), "utf8"));
  const { groups, problems } = loadGroups(cfg);
  assert.deepEqual(problems, []);
  assert.ok(groups.length >= 5 && groups.every((g) => g.hosts.length >= 2));
  const hosts = groups.flatMap((g) => g.hosts.map((h) => h.host));
  assert.equal(new Set(hosts).size, hosts.length, "a host is listed twice");
});

test("loadGroups drops bad entries and says why", () => {
  const { groups, problems } = loadGroups({ groups: [{ key: "ok", name: "OK", hosts: [{ name: "A", host: "a.example.com" }, { name: "B", host: "10.0.0.1" }, { host: "c.example.com" }] }, { key: "Bad Key", name: "x" }] });
  assert.deepEqual(groups, [{ key: "ok", name: "OK", hosts: [{ name: "A", host: "a.example.com" }] }]);
  assert.equal(problems.length, 3);
});

test("due: never run, or a week old (with an hour of slack)", () => {
  const now = Date.parse("2026-12-13T12:00:00Z");
  assert.equal(due(null, 7, now), true);
  assert.equal(due({ updated_at: "2026-12-06T12:30:00Z" }, 7, now), true);
  assert.equal(due({ updated_at: "2026-12-07T12:00:00Z" }, 7, now), false);
});

test("merge keeps a failed host's last good answer, marked stale, and adds one history point per day", () => {
  const groups = [{ key: "g", name: "G", hosts: [{ name: "A", host: "a.example.com" }, { name: "B", host: "b.example.com" }, { name: "C", host: "c.example.com" }] }];
  const prev = { results: { "b.example.com": { pq: true, kex: "X25519MLKEM768", issues: [], checked_at: "2026-12-01T00:00:00Z" } }, history: [{ day: "2026-12-01", pq: 1, tested: 1 }] };
  const out = merge(prev, { "a.example.com": { pq: false, kex: "X25519", issues: [], checked_at: "t" }, "b.example.com": { error: "unreachable" }, "c.example.com": { error: "unreachable" } }, groups, "2026-12-08T00:00:00Z");
  assert.equal(out.results["a.example.com"].pq, false);
  assert.equal(out.results["b.example.com"].stale, true);
  assert.equal(out.results["c.example.com"].error, "unreachable");
  assert.deepEqual(out.history, [{ day: "2026-12-01", pq: 1, tested: 1 }, { day: "2026-12-08", pq: 1, tested: 2 }]);
  assert.equal(merge(out, {}, groups, "2026-12-08T05:00:00Z").history.length, 2, "a second run the same day replaces that day's point");
});

test("forSite keeps only public hosts, known issue codes and short fields", () => {
  const site = forSite({ updated_at: "2026-12-08T00:00:00Z", source: "x", groups: [{ key: "g", name: "G", hosts: [{ name: "A", host: "a.example.com" }, { name: "Bad", host: "localhost" }] }],
    results: { "a.example.com": { pq: true, kex: "X25519MLKEM768", issues: ["splitClientHello", "<script>"], checked_at: "t", extra: 1 }, localhost: { pq: true } },
    history: [{ day: "2026-12-08", pq: "3", tested: 4 }] });
  assert.deepEqual(site.groups[0].hosts, [{ name: "A", host: "a.example.com" }]);
  assert.deepEqual(Object.keys(site.results), ["a.example.com"]);
  assert.deepEqual(site.results["a.example.com"], { pq: true, kex: "X25519MLKEM768", issues: ["splitClientHello"], checked_at: "t", stale: false });
  assert.deepEqual(site.history, [{ day: "2026-12-08", pq: 3, tested: 4 }]);
  assert.equal(forSite(null), null);
});
