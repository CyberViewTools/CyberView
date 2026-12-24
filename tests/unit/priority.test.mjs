// High priority, routine and the same incident filed twice (scripts/lib/priority.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { highReasons, highPriority, routineReason, sameIncident, publishers } from "../../scripts/lib/priority.mjs";

const NOW = Date.parse("2026-12-22T12:00:00Z"), kev = new Map([["CVE-2026-1111", "2026-12-20"], ["CVE-2020-2222", "2021-01-01"]]);
const ev = (x) => ({ id: "x", category: "incident", severity: 2, status: "confirmed", date: "2026-12-20", title: "T", summary: "", cves: [], sources: [{ url: "https://a.example/1" }], ...x });

test("a medium incident or flaw is not high priority by itself", () => { assert.deepEqual(highReasons(ev({}), kev, NOW), []); assert.deepEqual(highReasons(ev({ category: "vuln", cves: ["CVE-2026-9999"] }), kev, NOW), []); });
test("a flaw attackers are using now is; an old one named in passing is not", () => {
  assert.match(highReasons(ev({ category: "vuln", cves: ["CVE-2026-1111"] }), kev, NOW)[0], /Attackers are using/);
  assert.deepEqual(highReasons(ev({ category: "vuln", cves: ["CVE-2020-2222"] }), kev, NOW), []);
  assert.deepEqual(highReasons(ev({ category: "report", cves: ["CVE-2026-1111"] }), kev, NOW), []);
});
test("top severity counts for incidents, outages and flaws, never for write-ups", () => {
  for (const c of ["incident", "outage", "vuln"]) assert.equal(highReasons(ev({ category: c, severity: 3 }), kev, NOW).length, 1);
  for (const c of ["report", "policy", "enforcement"]) assert.equal(highReasons(ev({ category: c, severity: 3 }), kev, NOW).length, 0);
});
test("never a claim, a disputed event or one the second review flagged", () => {
  for (const x of [{ status: "claimed" }, { validation: { state: "disputed" } }, { review: { state: "flagged" } }]) assert.deepEqual(highReasons(ev({ severity: 3, ...x }), kev, NOW), []);
});
test("one flaw is one alert, and a roundup does not use up the flaws it lists", () => {
  const a = ev({ id: "a", category: "vuln", severity: 3, cves: ["CVE-2026-1111"], source_tier: "primary" }), b = ev({ id: "b", category: "vuln", severity: 3, cves: ["CVE-2026-1111"] });
  assert.deepEqual([...highPriority([b, a], kev, NOW).keys()], ["a"]);
  const many = ["CVE-2026-1111", 1, 2, 3, 4, 5].map((x) => (typeof x === "string" ? x : `CVE-2026-300${x}`));
  assert.equal(highPriority([ev({ id: "r", category: "vuln", severity: 3, cves: many }), b], kev, NOW).size, 2);
});
test("routine: what is hidden until asked for, and what never is", () => {
  assert.ok(routineReason(ev({ category: "outage", title: "Provider reports elevated errors" })));
  assert.ok(routineReason(ev({ category: "outage", title: "IT outage halts airport; no evidence of a cyberattack" })));
  assert.ok(routineReason(ev({ category: "policy", severity: 1 })));
  assert.equal(routineReason(ev({ category: "outage", title: "Bank takes services offline as a precaution amid cyberattacks" })), "");
  assert.equal(routineReason(ev({ severity: 1 })), "", "a small incident is still an incident");
  assert.equal(routineReason(ev({ category: "vuln", severity: 1, cve_meta: [{ id: "CVE-2026-1111", kev: true }] })), "");
  assert.equal(routineReason(ev({ category: "policy", severity: 1 }), true), "");
  assert.equal(routineReason(ev({ category: "report", severity: 3 })), "");
});
test("the same incident filed twice shows once; two different ones stay two", () => {
  const a = ev({ id: "a", org: "Acme Ltd", country: "Canada", title: "Acme says hackers took customer files", sources: [{ url: "https://a.example/1" }, { url: "https://b.example/2" }] });
  assert.deepEqual([...sameIncident([a, ev({ id: "b", org: "Acme", country: "Canada", title: "Acme hit by hackers" })])], [["b", "a"]]);
  assert.equal(sameIncident([{ ...a, title: "Acme leak hits 150,268 members" }, ev({ id: "b", org: "Acme", country: "Canada", title: "Acme leak hits 13,336 users" })]).size, 0);
  assert.equal(sameIncident([a, ev({ id: "b", org: "Acme", country: "Canada", date: "2026-12-01", title: "Acme says hackers took customer files" })]).size, 0);
  assert.equal(sameIncident([a, ev({ id: "b", org: "Other", country: "Canada" })]).size, 0);
});
test("two pages of one site are one publisher", () => { assert.equal(publishers({ sources: [{ url: "https://www.a.example/1" }, { url: "https://a.example/2" }, { url: "https://b.example/" }, { url: "bad" }] }), 2); });
