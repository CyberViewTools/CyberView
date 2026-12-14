// scripts/lib/kev.mjs: which CISA catalog entries scripts/feeds.mjs writes to data/kev/. Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { kevToImport } from "../../scripts/lib/kev.mjs";

const v = (cveID, dateAdded) => ({ cveID, dateAdded, vendorProject: "V", product: "P" });
const catalog = [
  v("CVE-2026-125350", "2026-11-17"),   // recent, 6-digit sequence
  v("CVE-2026-84869", "2026-09-11"),    // older than 45 days; an event on file names it (the reported gap)
  v("CVE-2021-44228", "2021-12-10"),    // old, named by an event
  v("CVE-2020-0001", "2020-01-01"),     // old, not named: stays out
  v("not-a-cve", "2026-11-18"),
  null,
];

test("every catalog entry is imported, whatever its age (owner, 2026-11-30)", () => {
  const ids = kevToImport(catalog).map((x) => x.cveID);
  assert.deepEqual(ids, ["CVE-2026-125350", "CVE-2026-84869", "CVE-2021-44228", "CVE-2020-0001"]);
});

test("bad input is ignored", () => {
  assert.deepEqual(kevToImport(undefined), []);
  assert.deepEqual(kevToImport([null, { cveID: "CVE-24-1" }, {}]), []);
});

test("the newer copy of the catalog wins: CISA's feed or its GitHub mirror", async () => {
  const { newerCatalog } = await import("../../scripts/lib/kev.mjs");
  const cisa = { dateReleased: "2026-11-30T15:00:00Z", vulnerabilities: [v("CVE-2026-1", "2026-11-30"), v("CVE-2026-2", "2026-11-28")] };
  const mirror = { dateReleased: "2026-11-27T18:03:12Z", vulnerabilities: [v("CVE-2026-2", "2026-11-28")] };
  assert.equal(newerCatalog(cisa, mirror), cisa);
  assert.equal(newerCatalog(mirror, cisa), cisa);
  assert.equal(newerCatalog(null, mirror), mirror, "CISA's site unreachable: the mirror");
  assert.equal(newerCatalog({ vulnerabilities: [] }, null), null);
  const sameDay = { ...cisa, vulnerabilities: [...cisa.vulnerabilities, v("CVE-2026-3", "2026-11-30")] };
  assert.equal(newerCatalog(cisa, sameDay), sameDay, "same release time: more entries");
});
