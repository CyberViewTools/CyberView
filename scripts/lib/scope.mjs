// CyberView's scope (owner, 2026-12-10): the map is about attacks on computers, networks, accounts and data, the flaws
// that let them in, the outages around them, and the laws, money and enforcement that act on them. A crime against a
// person that only uses the internet as a channel (sextortion, child sexual exploitation, romance and investment scams,
// harassment and stalking) is not a cyber event for the map, even when police or a court act on it, unless the report
// also describes an attack on systems or accounts (hacked accounts, malware, a breach, phishing kits, SIM swaps).
// "Nigerian man pleads guilty in US federal court over sextortion tied to South Carolina teen's death" reached "Just added"
// on 10 December 2026: fifteen sextortion cases had been filed as enforcement events in the three weeks before.
// No AI model: a fixed word list, applied to leads (scripts/fuse.mjs, scripts/backlog.mjs) and to events (scripts/build.mjs
// leaves them out; the desks skip them). Pure; tests in tests/unit/scope.test.mjs.

/** Crimes against people that use the internet only as a channel. */
export const PERSONAL_CRIME = /\b(sextort\w*|sextorsion\w*|sexto(rsão|rsion)|sexual(ly)?[- ](exploit\w*|abus\w*|extort\w*)|child (sexual )?(abuse|exploitation)|csam|child porn\w*|grooming|enticement of (a )?minors?|romance (scam|fraud)\w*|sweetheart scam\w*|pig[- ]butcher\w*|catfish\w*|cyber ?stalk\w*|stalking|harass\w*|cyber ?bull(y|ying|ied)|revenge porn\w*|intimate (images?|photos?|videos?|data)|nude (images?|photos?)|investment (fraud|scam)s?|ponzi|inheritance scam\w*|lottery scam\w*|advance[- ]fee)\b/i;

/** An attack on systems, accounts or data: when a report also says this, it stays a cyber event. */
export const SYSTEMS_ATTACK = /\b(hack(ed|er|ers|ing|s)?|ransomware|malware|botnet|ddos|data breach\w*|breach(ed|es)? (of|at)|intrusion\w*|zero-day|0-day|exploit(ed|ing)? (a |the )?(flaw|vulnerabilit\w+|bug)|phishing[- ](kit|as-a-service|panel|infrastructure)\w*|infostealer\w*|stealer\w*|spyware|stalkerware|trojan\w*|account takeover\w*|took over (their |the )?accounts?|sim[- ]swap\w*|wiper|compromised (accounts?|servers?|systems?|networks?|devices?)|unauthori[sz]ed access|stolen (data|credentials|passwords)|computer (tampering|intrusion|misuse)|(ask|asks|request|requests|abuse|abuses) (for )?permissions|(harvest|steal|take)\w* (their |users' |the )?(data|contacts)|credential (theft|stuffing)|drainer\w*)\b/i;

/** Pure: why this text is outside CyberView's scope, or "" when it is in scope (or cannot be told by words). */
export function scopeReason(text) {
  const t = String(text || "");
  const m = t.match(PERSONAL_CRIME);
  if (!m || SYSTEMS_ATTACK.test(t)) return "";
  return `outside CyberView's scope: a crime against people (${m[0].toLowerCase()}), not an attack on systems or data`;
}

/** Pure: the reason an event is left off the map, or "". An explicit `out_of_scope` (a person's decision) wins; otherwise
 *  the word rule reads the title and summary. */
export function eventOutOfScope(e) {
  if (!e) return "";
  if (typeof e.out_of_scope === "string" && e.out_of_scope.trim()) return e.out_of_scope.trim().slice(0, 200);
  return scopeReason(`${e.title || ""} \n ${e.summary || ""}`);
}
