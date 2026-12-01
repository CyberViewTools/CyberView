// The research pipeline must not throw away real stories by its own rules (audit of 2026-12-01). Run: node --test tests/unit/
import { test } from "node:test";
import assert from "node:assert/strict";
import { cluster, story, unrelated } from "../../scripts/fuse.mjs";
import { NOT_EVENT } from "../../scripts/triage.mjs";
import { isCyber } from "../../scripts/collect.mjs";
import { rotation, PER_RUN } from "../../scripts/osint.mjs";

const NOW = Date.parse("2026-11-30T12:00:00Z");
let n = 0;
const L = (title, source, o = {}) => ({ title, source, tier: "news", via: "rss", url: "https://x.example/" + (++n), seen_at: "2026-11-30T10:00:00Z", published: "2026-11-30T09:00:00Z", lang: "en", _open: true, ...o });
const ev = (id, title, o = {}) => ({ id, title, date: "2026-11-29", category: "incident", org: "", cves: [], ...o });

test("clustering: one source's templated headlines never join on words alone", () => {
  const g = cluster([L("CVE-2026-102657: added to VulnCheck KEV (2026-11-24)", "VulnCheck KEV"), L("CVE-2026-133555: added to VulnCheck KEV (2026-11-24)", "VulnCheck KEV"),
    L("CVE-2026-130318 — W3 Total Cache <= 2.11.0 - Unauthenticated Stored Cross-Site Scripting", "Wordfence"), L("CVE-2026-135675 - RSS Aggregator by Feedzy <= 5.2.17 - Unauthenticated Stored Cross-Site Scripting", "Wordfence")]);
  assert.deepEqual(g.map((x) => x.length).sort(), [1, 1, 1, 1]);
});

test("clustering: a chain of weak links does not glue two different stories together", () => {
  // DWP's cyberattack and College Board's breach share only generic words through a bridging headline
  const g = cluster([L("Hackers trigger password resets in College Board breach", "A"), L("College Board breach: hackers trigger password resets for students", "B"),
    L("Password resets after breach at UK pensions department, hackers suspected", "C"),
    L("UK pensions department confirms cyberattack on its systems", "D"), L("UK pensions department says cyberattack hit services", "E")]);
  const withCb = g.find((x) => x.some((l) => /College Board/.test(l.title)));
  assert.ok(!withCb.some((l) => /confirms cyberattack on its systems/.test(l.title)), withCb.map((l) => l.title).join(" | "));
});

test("clustering: the same story from several publishers still joins", () => {
  const g = cluster([L("SAP investigates suspected attack impacting source code", "BleepingComputer"), L("SAP confirms cyberattack after GitHub source code breach", "The Record"),
    L("SAP investigates GitHub activity as reports say source code was altered", "SecurityWeek")]);
  assert.equal(g.length, 1);
});

test("filing: one stray headline does not file a whole story against an event", () => {
  const evs = [ev("hexpm-registry-rce-exploited-2026-11", "Hex.pm says an attacker exploited a flaw to run commands on its web servers", { org: "Hex.pm", category: "vuln" })];
  const s = story([L("SAP investigates suspected attack impacting source code", "A"), L("SAP confirms cyberattack after GitHub source code breach", "B"),
    L("Hex.pm says an attacker exploited a flaw to run commands on its web servers, GitHub repos safe", "C")], evs, NOW);
  assert.equal(s.event, "", "a single member's match is not enough");
  const s2 = story([L("SAP investigates suspected attack impacting source code", "A"), L("Hex.pm says an attacker exploited a flaw to run commands on its web servers", "B"),
    L("Hex.pm attacker exploited a flaw to run commands on its web servers", "C")], evs, NOW);
  assert.equal(s2.event, "hexpm-registry-rce-exploited-2026-11", "two members agreeing still file it");
});

test("reopening: a headline that shares nothing with the event it was filed under is unrelated; same-story ones are not", () => {
  const e = ev("eu-academy-platform-cyberattack-2026-11", "EU Academy learning platform hit by cyberattack", { org: "European Commission" });
  assert.equal(unrelated(L("Google says suspected China-linked group exploited VMware flaw in September", "X"), e), true);
  assert.equal(unrelated(L("EU Academy platform offline after cyberattack", "X"), e), false);
  assert.equal(unrelated(L("Plataforma de la UE sufre un ciberataque", "X", { lang: "es" }), e), false, "other languages are not judged");
  assert.equal(unrelated(L("x y", "X"), e), false, "too short to judge");
});

test("not-an-event: real reports with a listed word are kept; guides and deals are still closed", () => {
  for (const t of ["DNI Clayton Says Recent Tech Outages Were 'Not Coordinated' Or 'State-Sponsored'", "CrowdStrike to acquire Zscaler in $44 billion deal",
    "FBI Investigates Reported NCIC Network Breach: What Is Known as of Nov. 21, 2026", "Data Breach of Up to 11.25 Million Accounts at Rakuten Securities | 3 Things Account Holders Should Check",
    "Sites down as banks, Apple, spy agency deal with cyber attacks, outages", "Claim: HYFLOCK lists A Company Ranked Among the Top 30 in the Fortune 500 on its leak site",
    "AI cyber attack targets the European Union – what we know"])
    assert.equal(NOT_EVENT.test(t), false, t);
  for (const t of ["Webinar: securing your cloud in 2027", "Week in review: ransomware, patches and more", "How to tell if it's a cyberattack or just an outage",
    "Black Friday, Cyber Monday scams | Here's how to protect yourself", "Top 10 platforms for protecting corporate data", "The best Black Friday deals on VPNs",
    "Sponsored: why your SOC needs AI"])
    assert.equal(NOT_EVENT.test(t), true, t);
});

test("cyber filter: words it used to miss", () => {
  for (const [t, lang] of [["Microsoft's November fixes include an Outlook zero-day", "en"], ["Ủy ban châu Âu bị tấn công mạng", "vi"],
    ["Drupal Sitelerini Hedefleyen Yeni Kritik Açık", "tr"], ["Retailer confirms security incident", "en"], ["Serangan siber lumpuhkan layanan bank", "id"]])
    assert.ok(isCyber(t, lang), t);
  assert.ok(!isCyber("New windshield wiper blades for winter", "en"));
});

test("searches: every standing search is asked, rotating, not cut at 60", () => {
  const all = Array.from({ length: 125 }, (_, i) => i), seen = new Set();
  for (let k = 0; k < Math.ceil(all.length / PER_RUN); k++) rotation(all, k * 30 * 60e3).forEach((x) => seen.add(x));
  assert.equal(seen.size, 125);
  assert.equal(rotation(all, 0).length, PER_RUN);
  assert.deepEqual(rotation([1, 2, 3], 0), [1, 2, 3]);
});
