// Subdomain discovery for the Post-quantum check (owner, 2026-12-05): GET /api/pq/names?domain=<domain>.
// Reads the public certificate transparency logs (Cert Spotter's issuances API and crt.sh) for names under the domain that
// certificates were issued for, keeps the ones a person is likely to use (fewest labels first, most often certified), checks
// each still has an address in DNS, and answers { domain, names: [...], found, source } with at most MAX_NAMES. The log
// answers can be very large (amazon.com); only the first MAX_BYTES of each is read and the names are taken from the text
// with a pattern, so a cut-off answer still gives names. Only the domain goes to the logs; nothing of the visitor.
export const CERTSPOTTER = "https://api.certspotter.com/v1/issuances";
export const CRTSH = "https://crt.sh/";
export const MAX_NAMES = 15;
const MAX_BYTES = 3 * 1024 * 1024;
const MAX_DNS_CHECKS = 24;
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

/** Pure: the order to try names in: fewest labels below the domain first, then most often certified, then shortest. */
export function rank(counts, domain) {
  const depth = (h) => h.slice(0, -(domain.length + 1)).split(".").length;
  return [...counts.entries()].sort((a, b) => depth(a[0]) - depth(b[0]) || b[1] - a[1] || a[0].length - b[0].length || (a[0] < b[0] ? -1 : 1)).map((x) => x[0]);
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

async function get(url) {
  const ac = new AbortController(), t = setTimeout(() => ac.abort(), TIMEOUT_MS);
  try {
    const r = await fetch(url, { headers: { accept: "application/json", "user-agent": "CyberView-pq/1.0 (+https://cyberview.tools/tool-pq.html)" }, signal: ac.signal });
    return r.ok ? await head(r) : "";
  } catch { return ""; } finally { clearTimeout(t); }
}

/** Names for a domain from both logs, DNS-checked with `resolves(host) -> true|false|null`. */
export async function discover(domain, resolves) {
  const [a, b] = await Promise.all([
    get(CERTSPOTTER + "?domain=" + encodeURIComponent(domain) + "&include_subdomains=true&expand=dns_names"),
    get(CRTSH + "?q=" + encodeURIComponent("%." + domain) + "&output=json&exclude=expired"),
  ]);
  const counts = namesIn(a, domain);
  for (const [h, n] of namesIn(b, domain)) counts.set(h, (counts.get(h) || 0) + n);
  const source = [a && "Cert Spotter", b && "crt.sh"].filter(Boolean).join(" and ");
  const order = rank(counts, domain).slice(0, MAX_DNS_CHECKS), live = [];
  const checks = await Promise.all(order.map((h) => resolves(h).catch(() => null)));
  order.forEach((h, i) => { if (checks[i] !== false && live.length < MAX_NAMES) live.push(h); });
  return { domain, names: live, found: counts.size, source };
}
