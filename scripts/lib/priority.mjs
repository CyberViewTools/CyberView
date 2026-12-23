// High priority and routine (owner, 2026-12-22). Pure rules, no AI model; applied by scripts/build.mjs to what the site shows.
//
// HIGH PRIORITY used to be every medium incident or flaw: 666 of 1,141 events, so it told nobody anything. It now means one of:
//   - a flaw attackers are using now: the event is about the flaw, and CISA added it to its known-exploited list in the last
//     30 days (an old flaw named in passing does not count);
//   - top severity (3) for an incident, an outage or a flaw. Research write-ups are context, not something to act on tonight.
// Never: a claim, a disputed event, or one the second review flagged. One flaw is one alert: of the events about the same
// CVE only the best is high; the others stay on the map. The page adds events that match the visitor's own list.
// Each high event carries its reasons (`hp`, a list of short sentences), shown on the card.
//
// ROUTINE is what is kept on file and searchable but not shown until asked for ("Show routine items"): service hiccups that
// are not cyber, low-severity commentary, low-severity flaws, surveys, and a second record of an incident already shown.
// An exploited flaw, a high event and a top-severity event are never routine. The reason travels with the event (`routine`).
// Tests: tests/unit/priority.test.mjs.
const DAY = 864e5;
const shown = (e) => e.status !== "claimed" && !(e.validation && ["disputed", "unconfirmed_claim"].includes(e.validation.state)) && !(e.review && e.review.state === "flagged");
const cvesOf = (e) => (Array.isArray(e.cves) ? e.cves : []).map((c) => String(c).toUpperCase());

/** Pure: why one event is high priority ([] when it is not). kevAdded: Map(CVE -> YYYY-MM-DD added to CISA's list). */
export function highReasons(e, kevAdded, now = Date.now()) {
  if (!e || !shown(e)) return [];
  const why = [], cut = new Date(now - 30 * DAY).toISOString().slice(0, 10);
  if (e.category === "vuln" && e.severity >= 2) {
    const hit = cvesOf(e).filter((c) => (kevAdded.get(c) || "") >= cut);
    if (hit.length) why.push(`Attackers are using this flaw: on CISA's known-exploited list since ${kevAdded.get(hit[0])}`);
  }
  if (e.severity === 3 && ["incident", "outage", "vuln"].includes(e.category)) why.push(e.category === "vuln" ? "Top severity: exploited, public exploit code, or patch-now advice" : "Top severity: wide or critical impact");
  return why;
}

/** Pure: Map(id -> reasons) for a list of events, one per flaw. */
export function highPriority(events, kevAdded, now = Date.now()) {
  const c = events.map((e) => ({ e, why: highReasons(e, kevAdded, now) })).filter((x) => x.why.length);
  const rank = (x) => [x.why.length, x.e.severity, { primary: 2, established: 1 }[x.e.source_tier] || 0, (x.e.validation || {}).state === "corroborated" ? 1 : 0, -cvesOf(x.e).length, x.e.date, x.e.id];
  c.sort((a, b) => { const p = rank(a), q = rank(b); for (let i = 0; i < p.length; i++) if (p[i] !== q[i]) return p[i] < q[i] ? 1 : -1; return 0; });
  const used = new Set(), out = new Map();
  for (const { e, why } of c) {
    const cs = cvesOf(e);
    if (cs.length && cs.every((x) => used.has(x))) continue;
    // a roundup of many flaws does not use up the flaws it lists
    if (cs.length <= 5) cs.forEach((x) => used.add(x));
    out.set(e.id, why);
  }
  return out;
}

const NOT_CYBER = /\b(not (a |an |caused by (a |an )?|the result of (a |an )?|due to (a |an )?)(cyber|hack|security incident|malicious)\w*|no (evidence|indication|sign|signs|indications) (of|that) (a |an |any )?(cyber|hack|security|malicious|attack|it was)\w*|(technical|hardware|software) (fault|issue|failure|error|problem),? not (a |an )?(cyber|hack)\w*)/i;
const CYBERISH = /\b(cyber\w*|hack\w*|attack\w*|ransom\w*|malware|breach\w*|intrusion|unauthori[sz]ed|vulnerab\w*|precaution\w*|security (reasons|incident|threat|risk)s?|ddos|compromis\w*)\b/i;
const SURVEY = /\b(survey|poll(ed)?|respondents|annual report|market (size|forecast|report)|estimates?|forecasts?|predict\w*|outlook|webinar|conference|summit|workshop|opinion|interview|appoint\w*|award\w*)\b/i;

/** Pure: why an event is routine, or "". */
export function routineReason(e, high = false) {
  if (!e || high || e.severity === 3 || e.status === "claimed") return "";
  const text = `${e.title || ""} ${e.summary || ""}`;
  if (e.category === "outage") {
    if (NOT_CYBER.test(text)) return "An outage its operator says was not a cyberattack";
    if (!CYBERISH.test(text)) return "A service outage with no sign of an attack";
    return "";
  }
  const kev = (e.cve_meta || []).some((c) => c && c.kev);
  if (kev || e.severity !== 1) return e.severity === 2 && ["report", "policy", "investment"].includes(e.category) && !kev && SURVEY.test(e.title || "") ? "A survey, forecast or event notice" : "";
  if (e.category === "vuln") return "A low-severity flaw with no known exploitation";
  if (["report", "policy", "investment"].includes(e.category)) return "Low-severity commentary or announcement";
  return "";
}

// ---------- the same incident filed twice ----------
const STOP = new Set("a an the of in on at to for and or by with after from its it is was has have says say said reports report reported confirms confirm confirmed some data cyber cyberattack cyberattacks attack incident security breach customers customer personal information services service after over that this as be may not no".split(" "));
const words = (s) => new Set(String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().split(/[^a-z0-9]+/).filter((w) => w.length > 2 && !STOP.has(w)));
const orgKey = (s) => String(s || "").normalize("NFD").replace(/[\u0300-\u036f]/g, "").toLowerCase().replace(/\(.*?\)/g, " ").replace(/\b(inc|ltd|llc|plc|corp|corporation|company|co|group|holdings?|gmbh|ag|sa|nv|bv|ab)\b\.?/g, " ").replace(/[^a-z0-9]+/g, "");
const figures = (t) => (String(t || "").match(/\d[\d,.]*\d/g) || []).map((n) => n.replace(/[,.]/g, "")).filter((n) => n.length > 2 && !/^20[23]\d$/.test(n));
/** Pure: Map(id -> id of the record shown in its place): same organization and country, both incidents (or both outages), within
 *  five days, no conflicting figures, and one of: the same day, a source page in common, or titles that say the same. The richer record is the one shown. */
export function sameIncident(events) {
  const by = new Map(), out = new Map();
  for (const e of events) {
    if (!["incident", "outage"].includes(e.category) || e.status === "claimed") continue;
    const k = orgKey(e.org); if (k.length < 4) continue;
    const g = `${k}|${e.cc || e.country || ""}|${e.category}`; by.has(g) ? by.get(g).push(e) : by.set(g, [e]);
  }
  const worth = (e) => [e.severity, (e.sources || []).length, e.records_affected ? 1 : 0, String(e.summary || "").length, e.id];
  for (const list of by.values()) {
    if (list.length < 2) continue;
    list.sort((a, b) => { const p = worth(a), q = worth(b); for (let i = 0; i < p.length; i++) if (p[i] !== q[i]) return p[i] < q[i] ? 1 : -1; return 0; });
    const kept = [];
    for (const e of list) {
      const w = words(e.title), urls = new Set((e.sources || []).map((s) => s && s.url)), own = words(e.org);
      const twin = kept.find((k) => {
        if (Math.abs(Date.parse(k.date) - Date.parse(e.date)) > 5 * DAY) return false;
        // two different figures are two different incidents, whoever they happened to
        const na = figures(k.title), nb = figures(e.title);
        if (na.length && nb.length && !na.some((n) => nb.includes(n))) return false;
        if (k.date === e.date || (k.sources || []).some((s) => s && urls.has(s.url))) return true;
        const v = words(k.title), a = [...w].filter((x) => !own.has(x)), hit = a.filter((x) => v.has(x)).length;
        return a.length > 0 && hit >= 2 && hit / Math.min(a.length, [...v].filter((x) => !own.has(x)).length || 1) >= 0.5;
      });
      if (twin) out.set(e.id, twin.id); else kept.push(e);
    }
  }
  return out;
}
/** Pure: how many different publishers an event's sources are (two pages of one site are one publisher). */
export function publishers(e) {
  const host = (u) => { try { return new URL(u).hostname.replace(/^www\./, "").split(".").slice(-3).join(".").replace(/^(news|blog|blogs|support|status|security|en|m|amp)\./, ""); } catch { return ""; } };
  return new Set((e.sources || []).map((s) => host(s && s.url)).filter(Boolean)).size;
}
