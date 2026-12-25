// CyberView's scope (scripts/lib/scope.mjs, owner 2026-12-10): crimes against people that only use the internet as a
// channel are not cyber events. Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { scopeReason, headlineReason, eventOutOfScope } from "../../scripts/lib/scope.mjs";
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

test("scope: frauds and scams with no attack on systems are out (owner: 'it needs to be all cyber related')", () => {
  for (const t of [
    "Bareilly police arrest MBBS student over digital arrest fraud that cost a retired health worker Rs 80.20 lakh",
    "Sri Lanka police arrest 119 foreign nationals in Colombo raids over suspected online scams",
    "Palghar police arrest seven over fake call centre targeting US citizens",
    "Gurugram police arrest Ludhiana man who allegedly sold his bank account to a cyber-fraud gang",
    "Keralam Home Minister tells Assembly of 27,455 cyber financial fraud complaints",
    "Powai police arrest man over fake house-rental fraud tied to more than 28 complaints",
  ]) assert.match(scopeReason(t), /fraud or scam/, t);
});

test("scope: phishing, malicious apps, stolen data, BEC and crypto hacks stay in even when called fraud", () => {
  for (const t of [
    "Armenia's Cyber Police warn of fake debt SMS leading to phishing site",
    "Goa police arrest two over fake e-challan APK fraud",
    "Kosovo man indicted over stolen credit card data sales extradited to the US",
    "Two men charged over alleged email scheme that diverted state payments",
    "Hungarian police stop car with SMS blaster used for fake traffic-fine texts",
    "Elliptic: 8,180 BTC from the Binance theft has gone into coinjoins",
    "Socket reports 13 malicious NuGet packages targeting developers with fake job assessments",
    "MAS raises alert level after cybersecurity incidents at two investment firms; urges customers to watch for scam emails",
  ]) assert.equal(scopeReason(t), "", t);
});

test("scope: a flaw is always in scope", () => {
  assert.equal(eventOutOfScope({ category: "vuln", title: "Erlang TLS flaw lets a man-in-the-middle impersonate servers in fraud schemes" }), "");
  assert.equal(eventOutOfScope({ category: "report", cves: ["CVE-2026-1"], title: "Scam ring used CVE-2026-1" }), "");
});

// Three headline rules (25 December 2026): stories whose subject is money, procedure or a private look-up, not an attack.
// They read the headline alone and are switched by config/scope.json.
const OUT_HEADLINES = [
  "Delaware judge rules Zagg's email fraud loss falls under Berkley's $5 million crime cover",
  "Email fraud loss falls under Berkley unit's $5M crime cover: judge",
  "Jefferson Parish, Louisiana, lost $998,102 to a phishing scam in 2025, audit says",
  "Jefferson Parish pays nearly $1M in phishing scam: audit | Jefferson Parish",
  "Kalmar County police employee convicted of data intrusion over private searches, vt.se reports",
];
const IN_HEADLINES = [
  "Court rules insurer must cover Merck's NotPetya cyberattack losses despite war exclusion",
  "Judge rules insurer must cover ransomware loss after email fraud",
  "Audit says county lost $1.2 million after hackers took over a vendor's email in phishing scam",
  "Audit finds phishing scam exposed data of residents, county lost nothing",
  "Police officer convicted after private searches, then sold the records",
  "Hospital employee fired over private look-ups of 1,400 patients",
  "Comet users say their private searches went to Perplexity anyway",
  "Kenya detectives arrest two over money taken from a firm's M-Pesa accounts",
  "Athens court orders Greek PM's ex-aide detained for refusing to testify in Predator trial",
  "Court jails man over phishing tools and bitcoin laundering",
  "Bangladesh Bank orders urgent audits at commercial banks after cyberattacks",
  "Information and Privacy Commissioner confirms health authority updates following snooping incidents",
];

test("scope headlines: insurance disputes, audits of money lost to a scam and private look-ups are out", () => {
  for (const t of OUT_HEADLINES) assert.match(headlineReason(t), /outside CyberView's scope/, t);
});

test("scope headlines: real incidents and cyber rulings are never closed", () => {
  for (const t of IN_HEADLINES) assert.equal(headlineReason(t), "", t);
});

test("scope headlines: each rule can be switched off on its own", () => {
  assert.equal(headlineReason(OUT_HEADLINES[0], { insurance_dispute: false }), "");
  assert.equal(headlineReason(OUT_HEADLINES[2], { audit_scam_loss: false }), "");
  assert.equal(headlineReason(OUT_HEADLINES[4], { private_lookup: false }), "");
  assert.match(headlineReason(OUT_HEADLINES[4], { insurance_dispute: false }), /scope/);
});

test("scope headlines: apply to events (title only) and to stories, where one hacking headline keeps the story in", () => {
  assert.match(eventOutOfScope({ category: "enforcement", title: OUT_HEADLINES[0], summary: "In August 2024, hackers took over two employees' email accounts." }), /insurance/);
  assert.equal(eventOutOfScope({ category: "incident", title: "Parish reports a breach", summary: "An audit says it lost money to a phishing scam." }), "");
  const closed = story([lead({ title: OUT_HEADLINES[2] })], [], NOW);
  assert.match(autoReason(closed, NOW), /audit/);
  assert.equal(headlineReason(`${OUT_HEADLINES[2]} \n Hackers breached the parish's mail server, officials say`), "");
});

test("scope: the written test reaches every job that writes, sorts or reviews, and the reviewer is told to check it", () => {
  for (const job of ["researcher", "gap", "updater", "reviewer", "backlog-triager", "triage"]) {
    const prompt = execFileSync(process.execPath, [fileURLToPath(new URL("../../scripts/job-prompt.mjs", import.meta.url)), job, "--worker"], { encoding: "utf8", env: { ...process.env, NO_HOUSEKEEPING: "1" }, maxBuffer: 1 << 24 });
    assert.match(prompt, /SCOPE TEST \(owner/, job);
    if (job === "reviewer") assert.match(prompt, /0\. SCOPE TEST, first/);
  }
});
