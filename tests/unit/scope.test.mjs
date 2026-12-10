// CyberView's scope (scripts/lib/scope.mjs, owner 2026-12-10): crimes against people that only use the internet as a
// channel are not cyber events. Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { scopeReason, eventOutOfScope } from "../../scripts/lib/scope.mjs";
import { story, developing } from "../../scripts/fuse.mjs";
import { autoReason } from "../../scripts/backlog.mjs";

test("scope: sextortion, child exploitation, romance and investment scams are out", () => {
  for (const t of [
    "Nigerian man pleads guilty in US federal court over sextortion tied to South Carolina teen's death, 1News reports",
    "Two Ivory Coast men sentenced to 10 years in sextortion case tied to Ohio teen's 2021 death",
    "Côte d'Ivoire: enquête sur la sextorsion menée avec le FBI",
    "Pakistan's NCCIA arrests Peshawar suspect on NCMEC tip over child exploitation material",
    "APP: Pakistan's NCCIA arrests four over Rs 5.809 million romance scam",
    "North Texas man federally indicted over alleged $1 million crypto investment fraud",
    "Meta says it removed over 1.8 million suspected sextortion accounts from Nigeria and Côte d'Ivoire",
    "Police arrest three over alleged harassment and online blackmail through fake social media accounts",
  ]) assert.match(scopeReason(t), /outside CyberView's scope/, t);
});

test("scope: attacks on systems and accounts stay in, whatever else the story says", () => {
  for (const t of [
    "Ransomware gang member sentenced to 8 years",
    "Hacker who took over victims' accounts to sextort them is charged",
    "SIM swapper sentenced over $20 million crypto thefts",
    "Phishing-as-a-service operator arrested in Europol operation",
    "Domestic violence centre reports data breach exposing client files",
    "Police officer arrested; sheriff cites computer tampering and stalking",
    "Police warn of fake loan apps that ask for permissions to contacts and photos, then harass victims",
    "Turkey arrests 60 after cybercrime operations; suspects ran malware and investment fraud sites",
    "Volt Typhoon targets US water utilities",
  ]) assert.equal(scopeReason(t), "", t);
});

test("scope: a person's explicit out_of_scope wins, and events are read by title and summary", () => {
  assert.equal(eventOutOfScope({ title: "Data breach at a clinic", out_of_scope: "not a cyber event: a paper records theft" }), "not a cyber event: a paper records theft");
  assert.match(eventOutOfScope({ title: "Man sentenced in federal court", summary: "The Justice Department says he ran a sextortion scheme against teenagers on Instagram." }), /scope/);
  assert.equal(eventOutOfScope({ title: "Man sentenced in federal court", summary: "He hacked hundreds of Snapchat accounts and used the images for sextortion." }), "");
  assert.equal(eventOutOfScope(null), "");
});

const NOW = Date.parse("2026-12-10T23:00:00Z");
const lead = (o) => ({ title: "x", url: "https://example.org/" + Math.random(), source: "Example", tier: "news", via: "rss", seen_at: "2026-12-10T22:30:00Z", published: "2026-12-10T22:00:00Z", lang: "en", region: "north-america", _open: true, ...o });

test("scope: an out-of-scope story never reaches 'being checked' and is closed by rule, even with three publishers", () => {
  const s = story(["A", "B", "C"].map((p) => lead({ title: "Nigerian man pleads guilty over sextortion tied to teen's death", source: p })), [], NOW);
  assert.match(s.out_of_scope, /scope/);
  assert.deepEqual(developing([s], NOW), []);
  assert.match(autoReason(s, NOW), /outside CyberView's scope/);
  const cyber = story(["A", "B", "C"].map((p) => lead({ title: "Ransomware attack disrupts county hospital", source: p })), [], NOW);
  assert.equal(cyber.out_of_scope, "");
  assert.equal(developing([cyber], NOW).length, 1);
});
