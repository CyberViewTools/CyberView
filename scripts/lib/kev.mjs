// Which entries of CISA's known-exploited catalog scripts/feeds.mjs writes to data/kev/<CVE>.json. Pure; no network.
const CVE = /^CVE-\d{4}-\d{4,}$/;

/**
 * Entries to import: every entry in CISA's catalog (owner, 2026-11-30: "get all known exploits and make sure it's updated
 * when a new one comes out"). It used to be only the last 45 days plus older entries an event named, so CyberView knew
 * about 100 of CISA's 1,800. Each feeds run writes new and changed entries; files are never deleted, so the history only
 * grows. Bad input is ignored.
 */
export function kevToImport(vulns) {
  return (Array.isArray(vulns) ? vulns : []).filter((v) => v && CVE.test(v.cveID || ""));
}

/** Of two copies of the catalog (CISA's own feed and its GitHub mirror), the newer one: the later dateReleased, then more
 *  entries. Either may be missing (null) or malformed; null when neither is usable. */
export function newerCatalog(a, b) {
  const ok = (c) => c && Array.isArray(c.vulnerabilities) && c.vulnerabilities.length ? c : null;
  a = ok(a); b = ok(b);
  if (!a || !b) return a || b;
  const ra = String(a.dateReleased || ""), rb = String(b.dateReleased || "");
  if (ra !== rb) return ra > rb ? a : b;
  return b.vulnerabilities.length > a.vulnerabilities.length ? b : a;
}
