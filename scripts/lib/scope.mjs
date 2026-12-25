// CyberView's scope (owner, 2026-12-10): the map is about attacks on computers, networks, accounts and data, the flaws
// that let them in, the outages around them, and the laws, money and enforcement that act on them. A crime against a
// person that only uses the internet as a channel (sextortion, child sexual exploitation, romance and investment scams,
// harassment and stalking) is not a cyber event for the map, even when police or a court act on it, unless the report
// also describes an attack on systems or accounts (hacked accounts, malware, a breach, phishing kits, SIM swaps).
// "Nigerian man pleads guilty in US federal court over sextortion tied to South Carolina teen's death" reached "Just added"
// on 10 December 2026: fifteen sextortion cases had been filed as enforcement events in the three weeks before.
// Owner, same day: "it needs to be all cyber related": fraud and scam cases with no attack on systems are out too (police
// busts of scam call centres, "digital arrest" and fake-rental or loan fraud, fraud statistics), unless the report also
// describes phishing, malware, a breach, hacked accounts or another attack on systems or data.
// No AI model: fixed word lists, applied to leads (scripts/fuse.mjs, scripts/backlog.mjs) and to events (scripts/build.mjs
// leaves them out; the desks skip them). Tests in tests/unit/scope.test.mjs. The full in/out test that writers and
// reviewers apply is the SCOPE TEST in docs/jobs.md (shared preamble); words decide only what it can decide surely.

import { readFileSync } from "node:fs";

/** The dial (config/scope.json): each headline rule is on unless it is set to false there. */
function dial() {
  try { return JSON.parse(readFileSync(new URL("../../config/scope.json", import.meta.url), "utf8")).headline_rules || {}; } catch { return {}; }
}
const DIAL = dial();

/** Crimes against people that use the internet only as a channel. */
export const PERSONAL_CRIME = /\b(sextort\w*|sextorsion\w*|sexto(rsão|rsion)|sexual(ly)?[- ](exploit\w*|abus\w*|extort\w*)|child (sexual )?(abuse|exploitation)|csam|child porn\w*|grooming|enticement of (a )?minors?|romance (scam|fraud)\w*|sweetheart scam\w*|pig[- ]butcher\w*|catfish\w*|cyber ?stalk\w*|stalking|harass\w*|cyber ?bull(y|ying|ied)|revenge porn\w*|intimate (images?|photos?|videos?|data)|nude (images?|photos?)|investment (fraud|scam)s?|ponzi|inheritance scam\w*|lottery scam\w*|advance[- ]fee)\b/i;

/** Fraud and scams: out unless an attack on systems, accounts or data is reported too. */
export const FRAUD = /\b(scam\w*|fraud\w*|digital arrest|call (centre|center)s?|money[- ]launder\w*|mule accounts?|swindl\w*|cheat(ed|ing|s)?|con artists?|fake (arrest|warrant|police|officers?|officials?|websites?|sites?|apps?|loan|job|investment|rental|licen[cs]e)\w*)\b/i;

/** An attack on systems, accounts or data: when a report also says this, it stays a cyber event. */
export const SYSTEMS_ATTACK = /\b(hack(ed|er|ers|ing|s)?|ransomware|malware|botnet|ddos|cyber ?attack\w*|attack(ed|s)?|cve-\d{4}-\d+|vulnerabilit\w*|flaws?|malicious (\w+ )?(packages?|domains?|extensions?)|cyber ?security|stolen (credit |payment |bank )?card (data|details|numbers)|carding|stolen ([\w-]+ )?(client|customer|patient|user) (files|data|records|details)|apks?\b|sms blasters?|imsi catchers?|fake base stations?|wallet[- ]drain\w*|e-?mail (fraud|scheme|compromise|spoofing)|spoofed e-?mails?|heist\w*|(crypto|bitcoin|btc|exchange|binance|bybit)\w* (\w+ )?(theft|hack)|fake ([\w-]+ ){0,2}(sms|text messages?|messages|e-?mails?)|(sms|text messages?|messages|e-?mails?) impersonating|rat\b|remote access tool\w*|sessions? (tokens?|cookies?)|stole \w+ sessions|took (all )?systems offline|systems offline|suspicious activity|computer fraud|computer-related fraud|accessed without authori[sz]ation|(fake|fraudulent|spoofed|malicious) (links?|e-?mails?|sms|text messages?|qr codes?|login pages?|portal|domains?)|copy of the \w+ (site|portal|page|website)|otp|one-time (password|code)s?|typosquat\w*|look-?alike domains?|[\d,]+ (fake |malicious )?(domains|web pages|websites)|fake[- ]shop\w*|business email compromise|\bbec\b|deepfake\w*|skimm(er|ers|ing)|magecart|laptop farms?|(north korean|dprk|remote) it workers?|cyber ?(security )?incidents?|security incidents?|malicious (apps?|files?|links?|software|code|programs?)|(installing|install|download\w*) (programs?|software|apps?|files?) from|data breach\w*|breach(ed|es)?|data leak\w*|leak(ed|s)? (data|records|databases?)|records (were )?(exposed|leaked|stolen)|phishing|smishing|hijack\w*|intrusion\w*|zero-day|0-day|exploit(ed|ing)? (a |the )?(flaw|vulnerabilit\w+|bug)|phishing[- ](kit|as-a-service|panel|infrastructure)\w*|infostealer\w*|stealer\w*|spyware|stalkerware|trojan\w*|account takeover\w*|took over (their |the )?accounts?|sim[- ]swap\w*|wiper|compromised (accounts?|servers?|systems?|networks?|devices?)|unauthori[sz]ed access|stolen (data|credentials|passwords)|computer (tampering|intrusion|misuse)|(ask|asks|request|requests|abuse|abuses) (for )?permissions|(harvest|steal|take)\w* (their |users' |the )?(data|contacts)|credential (theft|stuffing)|drainer\w*)\b/i;

// Headline rules (25 December 2026): an insurer's cover dispute, an audit's account of money lost to a scam and a clerk's
// private look-ups each reached the map although the headline names an "email fraud", a "phishing scam" or a "data
// intrusion", which the word list above reads as an attack. These read the headline alone (the subject of the story), so
// they close little and surely. Any headline of the story that speaks of an attack or of data keeps it in.
const ATTACKED = /\b(hack\w*|ransom\w*|breach\w*|compromis\w*|malware|cyber[- ]?attack\w*|intrusions?|t(ook|aken) over|takeover|data|records|war exclusion|notpetya)\b/i;
const HEADLINE_RULES = {
  insurance_dispute: {
    why: "an insurance dispute over who pays for a fraud loss, not an attack",
    all: [/\b(judge|court|ruling|ruled|rules)\b/i, /\b(insur(er|ers|ance)|crime (cover|coverage|policy))\b/i, /\b(e-?mail fraud|phishing scam|social engineering|(fraud|scam) loss)\b/i],
    not: ATTACKED,
  },
  audit_scam_loss: {
    why: "an audit's account of money lost to a scam, with no system or account said to be compromised",
    all: [/\baudit(s|or|ors)?\b/i, /\b(lost|loses|loss|paid|pays)\b/i, /\b(phishing scam|e-?mail scam|e-?mail fraud|scam)\b/i],
    not: ATTACKED,
  },
  private_lookup: {
    why: "a member of staff disciplined for private look-ups, with no data taken",
    all: [/\b(private|personal) (searches|look-?ups|queries)\b/i, /\b(convicted|fined|charged|sentenced|sacked|fired|dismissed|disciplined)\b/i, /\b(police|officer|employee|staff|worker|nurse|doctor|clerk|official|administrator)\b/i],
    not: /\b(sold|sell\w*|leak\w*|hack\w*|ransom\w*|breach\w*|stole\w*|shared|passed|patients|thousands)\b|\d{3,}|\d,\d{3}/i,
  },
};

/** Pure: why a headline (or a story's headlines, one per line) is outside scope, or "". `on` switches rules off by name. */
export function headlineReason(headlines, on = DIAL) {
  const all = String(headlines || ""), lines = all.split("\n");
  for (const [name, r] of Object.entries(HEADLINE_RULES)) {
    if (on[name] === false || r.not.test(all)) continue;
    if (lines.some((line) => r.all.every((re) => re.test(line)))) return `outside CyberView's scope: ${r.why}`;
  }
  return "";
}

/** Pure: why this text is outside CyberView's scope, or "" when it is in scope (or cannot be told by words). */
export function scopeReason(text) {
  const t = String(text || "");
  if (SYSTEMS_ATTACK.test(t)) return "";
  const m = t.match(PERSONAL_CRIME);
  if (m) return `outside CyberView's scope: a crime against people (${m[0].toLowerCase()}), not an attack on systems or data`;
  const f = t.match(FRAUD);
  if (f) return `outside CyberView's scope: a fraud or scam (${f[0].toLowerCase()}) with no attack on systems or data`;
  return "";
}

/** Pure: the reason an event is left off the map, or "". An explicit `out_of_scope` (a person's decision) wins; otherwise
 *  the headline rules read the title, then the word rule reads the title and summary. */
export function eventOutOfScope(e) {
  if (!e) return "";
  if (typeof e.out_of_scope === "string" && e.out_of_scope.trim()) return e.out_of_scope.trim().slice(0, 200);
  if (e.category === "vuln" || (Array.isArray(e.cves) && e.cves.length)) return "";   // a flaw in software is cyber by nature
  return headlineReason(e.title) || scopeReason(`${e.title || ""} \n ${e.summary || ""}`);
}
