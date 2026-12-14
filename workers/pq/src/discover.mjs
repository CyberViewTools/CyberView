// Subdomain discovery for the Post-quantum check (owner, 2026-12-05): GET /api/pq/names?domain=<domain>.
// Reads the public certificate transparency logs (Cert Spotter's issuances API and crt.sh) for names under the domain that
// certificates were issued for, keeps the ones a person is likely to use (fewest labels first, most often certified), checks
// each still has an address in DNS, and answers { domain, names: [...], found, source } with at most MAX_NAMES. The log
// answers can be very large (amazon.com); only the first MAX_BYTES of each is read and the names are taken from the text
// with a pattern, so a cut-off answer still gives names. Only the domain goes to the logs; nothing of the visitor.
// Names that look internal (corp, staging, test, beta and the like, INTERNAL) are tested last, and the answer's `internal`
// block says how many such names the logs list and how many of a sample have an address in public DNS: an exposure finding
// for defenders. These names are already public in the logs; nothing beyond a DNS lookup is done to them.
export const CERTSPOTTER = "https://api.certspotter.com/v1/issuances";
export const CRTSH = "https://crt.sh/";
export const MAX_NAMES = 15;
const MAX_BYTES = 3 * 1024 * 1024;
const MAX_DNS_CHECKS = 24;
const MAX_INTERNAL_CHECKS = 30;     // internal-looking names checked in DNS for the exposure finding
const MAX_INTERNAL_SHOWN = 10;
const MAX_DANGLING_CHECKS = 30;    // names with no address whose CNAME is checked for a takeover risk
const TIMEOUT_MS = 12000;

/** Pure: every hostname under `domain` that appears in a log answer's text, with how often. Wildcards lose their "*.". */
export function namesIn(text, domain) {
  const out = new Map(), d = String(domain).toLowerCase(), esc = d.replace(/[.]/g, "\\.");
  const re = new RegExp("(?:\\*\\.)?((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+" + esc + ")(?![a-z0-9.-])", "gi");
  let m;
  const t = String(text || "").replace(/\\[nrt]/g, " ");     // crt.sh joins names with an escaped newline inside a JSON string
  while ((m = re.exec(t))) {
    const h = m[1].toLowerCase();
    if (h === d || h === "www." + d || h.length > 253) continue;
    out.set(h, (out.get(h) || 0) + 1);
  }
  return out;
}

/** Hosting services where a name that a CNAME points at can be claimed by anyone once the owner deletes it (the
    "subdomain takeover" pattern). Only reported when that target name no longer exists in DNS. */
export const TAKEOVER = [
  [/\.s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com\.?$/i, "Amazon S3"], [/\.elasticbeanstalk\.com\.?$/i, "AWS Elastic Beanstalk"],
  [/\.azurewebsites\.net\.?$/i, "Azure App Service"], [/\.cloudapp\.(?:net|azure\.com)\.?$/i, "Azure Cloud Services"],
  [/\.trafficmanager\.net\.?$/i, "Azure Traffic Manager"], [/\.blob\.core\.windows\.net\.?$/i, "Azure Storage"],
  [/\.azureedge\.net\.?$/i, "Azure CDN"], [/\.azurefd\.net\.?$/i, "Azure Front Door"],
  [/\.herokuapp\.com\.?$|\.herokudns\.com\.?$/i, "Heroku"], [/\.github\.io\.?$/i, "GitHub Pages"],
  [/\.pantheonsite\.io\.?$/i, "Pantheon"], [/\.ghost\.io\.?$/i, "Ghost"], [/\.surge\.sh\.?$/i, "Surge"],
  [/\.bitbucket\.io\.?$/i, "Bitbucket"], [/\.netlify\.(?:app|com)\.?$/i, "Netlify"], [/\.fly\.dev\.?$/i, "Fly.io"],
  [/\.readthedocs\.io\.?$/i, "Read the Docs"], [/\.wordpress\.com\.?$/i, "WordPress.com"], [/\.zendesk\.com\.?$/i, "Zendesk"],
];

/** Pure: which takeover-prone service a CNAME target belongs to, or "". */
export function takeoverService(target) { const t = String(target || ""); for (const [re, n] of TAKEOVER) if (re.test(t)) return n; return ""; }

/** Labels that mark a name as internal, pre-production or test rather than one the public is meant to use. */
export const INTERNAL = new Set(["corp", "internal", "intranet", "int", "integ", "intg", "dev", "devel", "development", "test", "testing", "tst",
  "qa", "uat", "sit", "stage", "staging", "stg", "preprod", "pre-prod", "nonprod", "non-prod", "sandbox", "sbx", "beta", "gamma", "alpha",
  "canary", "perf", "load", "debug", "lab", "labs", "local", "vpn", "jenkins", "gitlab", "jira", "confluence", "grafana", "kibana", "admin"]);

/** Pure: does a name look internal? A label below the domain is, or starts or ends with, an internal word ("cc-gamma", "dev2"). */
/** Longer words that mark a name as internal even inside a joined label ("njtesting", "vitesting001"). */
export const INTERNAL_PARTS = ["testing", "staging", "internal", "sandbox", "preprod", "nonprod", "development", "intranet"];

export function looksInternal(host, domain) {
  const labels = host.slice(0, -(domain.length + 1)).split(".");
  return labels.some((l) => INTERNAL.has(l) || INTERNAL_PARTS.some((p) => l.includes(p)) ||
    l.split(/[-_]/).some((w) => INTERNAL.has(w) || INTERNAL.has(w.replace(/\d+$/, ""))));
}

/** Pure: the order to try names in: names the public uses before internal-looking ones, then fewest labels below the domain,
    then most often certified, then shortest. */
export function rank(counts, domain) {
  const depth = (h) => h.slice(0, -(domain.length + 1)).split(".").length, inn = (h) => (looksInternal(h, domain) ? 1 : 0);
  return [...counts.entries()].sort((a, b) => inn(a[0]) - inn(b[0]) || depth(a[0]) - depth(b[0]) || b[1] - a[1] || a[0].length - b[0].length || (a[0] < b[0] ? -1 : 1)).map((x) => x[0]);
}

/** Read at most MAX_BYTES of a response body as text. */
async function head(res) {
  if (!res || !res.body) return "";
  const reader = res.body.getReader(), dec = new TextDecoder();
  let text = "", n = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      n += value.byteLength; text += dec.decode(value, { stream: true });
      if (n >= MAX_BYTES) { try { await reader.cancel(); } catch {} break; }
    }
  } catch {}
  return text;
}

async function get(url, ms = TIMEOUT_MS) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), ms);
  try {
    const r = await fetch(url, { headers: { accept: "application/json", "user-agent": "CyberView-pq/1.0 (+https://cyberview.tools/tool-pq.html)" }, signal: ac.signal });
    return r.ok ? await head(r) : "";
  } catch { return ""; } finally { clearTimeout(t); }
}

/** Names for a domain from both logs, DNS-checked with `resolves(host) -> true|false|null`. */
/** For names with no address: does a CNAME point at a takeover-prone service whose name no longer exists?
    `dnsq(name, type) -> DoH JSON | null`. Returns [{ host, service }]. */
export async function danglers(names, dnsq) {
  const out = [];
  await Promise.all(names.slice(0, MAX_DANGLING_CHECKS).map(async (h) => {
    const r = await dnsq(h, "CNAME").catch(() => null);
    const c = r && Array.isArray(r.Answer) ? r.Answer.find((x) => x && x.type === 5) : null;
    const target = c ? String(c.data || "").toLowerCase() : "", service = takeoverService(target);
    if (!service) return;
    const t = await dnsq(target.replace(/\.$/, ""), "A").catch(() => null);
    if (t && t.Status === 3) out.push({ host: h, service });
  }));
  return out;
}

export async function discover(domain, resolves, dnsq = null) {
  const [a, b] = await Promise.all([
    get(CERTSPOTTER + "?domain=" + encodeURIComponent(domain) + "&include_subdomains=true&expand=dns_names"),
    get(CRTSH + "?q=" + encodeURIComponent("%." + domain) + "&output=json&exclude=expired", 25000),   // crt.sh is slow for big domains
  ]);
  const counts = namesIn(a, domain);
  for (const [h, n] of namesIn(b, domain)) counts.set(h, (counts.get(h) || 0) + n);
  const source = [a && "Cert Spotter", b && "crt.sh"].filter(Boolean).join(" and ");
  const all = rank(counts, domain), pub = all.filter((h) => !looksInternal(h, domain)), inner = all.filter((h) => looksInternal(h, domain));
  // names to test: public-facing first, internal-looking ones only to fill the list
  const order = pub.slice(0, MAX_DNS_CHECKS).concat(inner.slice(0, Math.max(0, MAX_DNS_CHECKS - pub.length)));
  // internal-looking names with an address in public DNS: reported as exposure, whether or not they are tested
  const innerCheck = inner.slice(0, MAX_INTERNAL_CHECKS);
  const [checks, innerRes] = await Promise.all([
    Promise.all(order.map((h) => resolves(h).catch(() => null))),
    Promise.all(innerCheck.map((h) => resolves(h).catch(() => null))),
  ]);
  const live = [];
  order.forEach((h, i) => { if (checks[i] !== false && live.length < MAX_NAMES) live.push(h); });
  const exposed = innerCheck.filter((h, i) => innerRes[i] === true);
  const noAddr = order.filter((h, i) => checks[i] === false).concat(innerCheck.filter((h, i) => innerRes[i] === false));
  const dangling = dnsq ? await danglers(noAddr, dnsq) : [];
  const services = [...new Set(dangling.map((x) => x.service))];
  return { domain, names: live, found: counts.size, source,
    internal: { found: inner.length, checked: innerCheck.length, public_dns: exposed.length, examples: exposed.slice(0, MAX_INTERNAL_SHOWN) },
    // takeover risks: counted and the services named, never the host names, so the answer is not a list of targets
    takeover: dnsq ? { checked: Math.min(noAddr.length, MAX_DANGLING_CHECKS), dangling: dangling.length, services } : null };
}
