import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { extraFeeds } from "../../scripts/collect.mjs";
import { MAX_QUERIES } from "../../scripts/osint.mjs";
import { story } from "../../scripts/fuse.mjs";
import { autoReason } from "../../scripts/backlog.mjs";

const json = (p) => JSON.parse(readFileSync(new URL(`../../${p}`, import.meta.url), "utf8"));

test("canada: every standing search is asked, and English and French ask the Canadian edition", () => {
  const all = json("config/queries.json").queries;
  assert.ok(all.length <= MAX_QUERIES, `${all.length} searches, ${MAX_QUERIES} asked`);
  assert.ok(all.every((q) => q.q.length <= 120 && /^[\w-]{2,8}$/.test(q.hl) && /^[A-Z]{2}$/.test(q.gl) && q.region));
  assert.equal(new Set(all.map((q) => `${q.q}|${q.hl}|${q.gl}`)).size, all.length, "no search twice");
  const ca = all.filter((q) => q.gl === "CA");
  for (const hl of ["en-CA", "fr-CA"]) assert.ok(ca.some((q) => q.hl === hl), `no ${hl} search`);
  for (const word of ["cyberattaque", "rançongiciel", "fuite de données", "atteinte à la protection des données", "Ontario", "Alberta", "British Columbia", "Nova Scotia"]) {
    assert.ok(ca.some((q) => q.q.includes(word)), `no search for ${word}`);
  }
});

test("canada: the government feeds added 2026-12-25 are accepted by the collector", () => {
  const names = extraFeeds(json("config/feeds.d/canada-gov.json")).map((f) => f.name);
  for (const n of ["RCMP news releases (Canada)", "Saskatchewan government news (Canada)"]) assert.ok(names.includes(n), n);
});

test("canada: a town's own 'cybersecurity incident' headline reaches a reader, not the single-source rule", () => {
  const now = Date.parse("2026-12-25T12:00:00Z");
  for (const title of ["Mayor Comments On Cybersecurity Incident", "Town investigating cyber incident", "LCBO online sales unavailable after security incident"]) {
    const s = story([{ title, url: "https://example.ca/a", source: "Coast Radio", tier: "news", lang: "en", published: "2026-12-25T10:00:00Z", seen_at: "2026-12-25T10:05:00Z", _open: true }], [], now);
    assert.equal(s.incident, true, title);
    assert.equal(autoReason(s, now), "", title);
  }
});
