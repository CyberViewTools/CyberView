// "cyber" inside a product, place or shopping name is not a cyber story (a Tesla Cybertruck crash reached "Reported, being checked").
import test from "node:test";
import assert from "node:assert/strict";
import { isCyber, cyberNameOnly } from "../../scripts/collect.mjs";
import { cyberTitle } from "../../scripts/gdelt-gkg.mjs";
import { CYBER as SEARCH_CYBER, readsCyber } from "../../scripts/osint.mjs";
import { cluster, story, developing } from "../../scripts/fuse.mjs";

const OFF = [
  "2 Chainz Updates Fans After Breaking Ribs in Tesla Cybertruck Crash",
  "Tesla Raises Cyberbeast Price Again, Ends Cybertruck Leases",
  "Tesla tue le Cybertruck, et les prix d’occasion s’envolent",
  "Cyberboard AI: A keyboard inspired by Tesla’s Cybertruck with voice input and AI features",
  "Cyberpunk 2 «отменили» из-за GTA VI — разработчики в депрессии",
  "Cyberabad Moves: Why Public Transport Can Fix Hyderabad's IT Corridor Traffic",
  "New Study Shows AI Agent Traffic to Soar During Cyber Week: NYSE Content Update",
  "Best Cyber Monday laptop offers you can still get",
  "Falcis faces cyberlibel, unjust vexation raps",
];
const ON = [
  "Hackers breach CIA intelligence network in latest US cyberattack",
  "Tesla Cybertruck infotainment hacked at Pwn2Own",
  "Cyberabad police arrest gang behind cyber fraud ring",
  "Cyber Monday phishing campaign spoofs Amazon delivery notices",
  "CD Projekt confirms ransomware attack, Cyberpunk 2077 source code stolen",
  "Deichmann padł ofiarą cyberataku",
  "BSI-Lagebericht: Cybersicherheit in Deutschland bleibt angespannt",
  "Legislature responds to cyber-attack on network",
  "Even The CIA Can’t Withstand The Tidal Wave Of Cyber Attacks",
];

test("a headline that is cyber only by a product, place or shopping name is not cyber", () => {
  for (const t of OFF) {
    assert.equal(isCyber(t), false, "feed filter: " + t);
    assert.equal(cyberTitle(t), false, "gdelt: " + t);
    assert.equal(readsCyber(t), false, "search collectors: " + t);
    assert.equal(cyberNameOnly(t), true, t);
  }
});
test("a real cyber story that also carries such a name is kept", () => {
  for (const t of ON) {
    assert.equal(isCyber(t), true, "feed filter: " + t);
    assert.equal(cyberTitle(t), true, "gdelt: " + t);
    assert.equal(readsCyber(t), true, "search collectors: " + t);
    assert.equal(cyberNameOnly(t), false, t);
  }
  assert.ok(SEARCH_CYBER.test("Major outage at telecom"));
  assert.equal(cyberNameOnly("Fortinet patches FortiWeb flaw"), false, "no cyber word at all is not this filter's business");
});
test("a name-only story already filed never reaches 'Reported, being checked'", () => {
  const now = Date.parse("2026-11-29T02:30:00Z");
  const lead = (title, source, url, published) => ({ title, source, url, tier: "news", via: "rss", seen_at: published, published, _open: true });
  const leads = [
    lead("2 Chainz Updates Fans After Breaking Ribs in Tesla Cybertruck Crash", "KFRU (Columbia, MO)", "https://www.kfru.com/a", "2026-11-28T20:00:00Z"),
    lead("2 Chainz reveals what led to Tesla Cybertruck crash", "WSB-TV (Atlanta, GA)", "https://www.wsbtv.com/b", "2026-11-29T01:00:00Z"),
    lead("Tesla Cybertruck crash: 2 Chainz breaks ribs", "www.bgr.com", "https://www.bgr.com/c", "2026-11-29T01:13:00Z"),
  ];
  const stories = cluster(leads).map((g) => story(g, [], now));
  assert.equal(stories.length, 1);
  assert.equal(stories[0].off_topic, true);
  assert.deepEqual(developing(stories, now), []);
});
