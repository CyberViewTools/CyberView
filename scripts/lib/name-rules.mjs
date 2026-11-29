// Rule joins for the names the product dictionary's key rules cannot join (match schema 3.4 step 7, 3.6). Rules only: no
// AI model, no network. Each rule reads the shape of one vendor/product name and proposes the names it stands for; a
// proposal joins only when every name it proposes resolves, under the same vendor, to one product the dictionary already
// knows from steps 1-6 (NVD, CVE records with a CPE, the Scanner, packages, CSAF, KEV) or from the key rules. Nothing here
// makes a product up: a name whose parts do not all resolve stays unresolved for the alias desk.
//
//   order-number  a hardware order number in brackets at the end ("... MFP (6ES7518-4AX00-1AB0)"): kept as the model, the
//                 name before it is the product (and, failing that, the name without a variant bracket just before the
//                 order number, "SCALANCE XRM334 (24 V DC, 8xFO) (6GK5334-...)"). Order number shapes come from the vendor
//                 table config/match/names.json `order_numbers`, never guessed for a vendor not listed there.
//   restated      a bracket that only restates the name: "(formerly XML Publisher)", or an acronym made of the initials of
//                 the words just before it ("Cisco Wireless LAN Controller (WLC)"). The name without it is the product.
//   running-on    "<product> on <platform>" for the vendors and platforms of config/match/names.json `running_on`
//                 ("Internet Explorer 11 on Windows Server 2012"): the product, the platform kept as the platform.
//   tagline       a product name, an en or em dash and a tagline of at least TAGLINE_WORDS words (the WordPress plugin
//                 directory's titles: "LearnPress – WordPress LMS Plugin for Create and Sell Online Courses"). A hyphen is
//                 never read as a tagline ("MediaWiki - Cargo extension" names an extension, not MediaWiki).
//   list          a slash, comma or "X and Y" list of names ("SC9863A/SC9832E/T610", "RTX, Quadro, NVS", "Acrobat and
//                 Reader"): joined to every product it names, only when every part resolves and they are at least two
//                 different products. A slash name whose first part is the vendor itself is a repository path
//                 ("grafana/grafana-enterprise"), never a list.
// The edition and support-stream suffixes (LTSC, LTS, ESR, Extended Update Support, GDR, CU n) are deliberately NOT here:
// the sources keep those streams as products of their own (mozilla:firefox_esr, redhat:rhel_eus, adobe:flash_player_esr),
// so cutting the suffix joins the wrong product (measured on the dictionary's own record-proven aliases, docs/schema.md).

export const TAGLINE_WORDS = 4;
const arr = (x) => (Array.isArray(x) ? x : []);
const fold = (s) => String(s || "").normalize("NFKD").replace(/[̀-ͯ]/g, "").toLowerCase();

/** config/match/names.json -> the tables the rules read, every pattern compiled once (a bad pattern is left out). */
export function nameRulesConfig(json) {
  const re = (s) => { try { return new RegExp(`^(?:${s})$`, "i"); } catch { return null; } };
  const j = json && typeof json === "object" ? json : {};
  return {
    order: arr(j.order_numbers).filter((x) => x && x.vendor && x.pattern).map((x) => ({ vendor: String(x.vendor), re: re(x.pattern) })).filter((x) => x.re),
    on: arr(j.running_on).filter((x) => x && x.vendor && Array.isArray(x.platforms)).map((x) => ({ vendor: String(x.vendor), platforms: x.platforms.map((p) => fold(p)).filter(Boolean) })),
  };
}

/** The initials of the last n words before position `at` ("Wireless LAN Controller" -> "wlc"); hyphens split words. */
function initials(before, n) {
  const w = fold(before).split(/[\s\-]+/).filter((x) => /[a-z0-9]/.test(x));
  return w.length >= n ? w.slice(-n).map((x) => x.replace(/^[^a-z0-9]+/, "")[0]).join("") : "";
}
/** The name with every bracket that only restates it removed, or null when there is none. */
export function withoutRestated(product) {
  let changed = false;
  const out = String(product || "").replace(/\s*\(([^()]{1,80})\)/g, (all, inner, at, whole) => {
    const t = inner.trim();
    if (/^formerly\s+\S/i.test(t)) { changed = true; return ""; }
    if (/^[A-Za-z][A-Za-z0-9]{1,7}$/.test(t) && /[A-Z]/.test(t) && !/^\d/.test(t)) {
      const letters = fold(t);
      if (initials(whole.slice(0, at), letters.length) === letters) { changed = true; return ""; }
    }
    return all;
  }).replace(/\s+/g, " ").trim();
  return changed && out ? out : null;
}

/** The parts of a list name, or null: slash lists (no part holding a space, a dot path or "://"), comma lists (with an
 *  optional final "and"/"&"), and a single "X and Y". vendorKey and normVendor tell a repository path from a list. */
export function listParts(product, vendorKey = "", normVendor = null) {
  const p = String(product || "").trim();
  if (!p || /:\/\//.test(p)) return null;
  let parts = null;
  if (p.includes("/")) {
    const s = p.split(/\s*\/\s*/);
    if (s.length < 2 || s.some((x) => !x || /\s/.test(x) || /\./.test(x))) return null;
    if (vendorKey && normVendor && normVendor(s[0]) === vendorKey) return null;   // owner/repo, not a list
    parts = s;
  } else if (p.includes(",")) {
    parts = p.split(/\s*,\s*(?:(?:and|&)\s+)?/i);
    const last = parts[parts.length - 1], m = /^(.+?)\s+(?:and|&)\s+(.+)$/i.exec(last);
    if (m) parts.splice(parts.length - 1, 1, m[1], m[2]);
  } else {
    const m = /^(.+?)\s+and\s+(.+)$/i.exec(p);
    if (m && !/\s+and\s+/i.test(m[2])) parts = [m[1], m[2]];
  }
  if (!parts) return null;
  parts = [...new Set(parts.map((x) => x.trim()).filter(Boolean))];
  return parts.length >= 2 && parts.length <= 40 ? parts : null;
}

/** Pure: the readings of one name, in the order they are tried: [{rule, names, model?, platform?, list?}]. */
export function nameReadings(product, vendorKey, cfg, normVendor = null) {
  const p = String(product || "").replace(/\s+/g, " ").trim(), out = [];
  if (!p) return out;
  const c = cfg || { order: [], on: [] };
  // order-number: "<name> (<order number>[, <order number>...])", for a vendor whose order numbers the table describes
  const orderRes = arr(c.order).filter((x) => x.vendor === vendorKey).map((x) => x.re);
  const om = orderRes.length ? /^(.*\S)\s*\(([^()]+)\)$/.exec(p) : null;
  if (om) {
    const nums = om[2].split(/\s*,\s*/);
    if (nums.length && nums.every((n) => orderRes.some((re) => re.test(n.trim())))) {
      const base = om[1].trim(), model = nums.map((n) => n.trim()).join(", ");
      out.push({ rule: "order-number", names: [base], model });
      const vm = /^(.*\S)\s*\([^()]+\)$/.exec(base);
      if (vm) out.push({ rule: "order-number", names: [vm[1].trim()], model, variant: true });
    }
  }
  const rs = withoutRestated(p);
  if (rs) out.push({ rule: "restated", names: [rs] });
  for (const o of arr(c.on).filter((x) => x.vendor === vendorKey)) {
    const m = / on (.+)$/i.exec(p);
    if (m && o.platforms.some((w) => fold(m[1]).startsWith(w + " ") || fold(m[1]) === w)) out.push({ rule: "running-on", names: [p.slice(0, m.index).trim()], platform: m[1].trim() });
  }
  const tm = /^(.+?)\s+[–—]\s+(.+)$/.exec(p);
  if (tm && tm[2].split(/\s+/).filter((w) => /[A-Za-z0-9]/.test(w)).length >= TAGLINE_WORDS) out.push({ rule: "tagline", names: [tm[1].trim()] });
  const lp = listParts(p, vendorKey, normVendor);
  if (lp) out.push({ rule: "list", names: lp, list: true });
  return out;
}

/** Join one name by its readings. resolve(name) -> the one product id that name has under this vendor, or null. Returns
 *  {rule, id, model?, platform?} for a single product, {rule: "list", ids} for a list (two or more different products,
 *  every part resolved), else null. The first reading that joins wins. */
export function ruleJoin(product, vendorKey, resolve, cfg, normVendor = null) {
  if (!vendorKey) return null;   // a name without a vendor is never joined by its shape
  for (const r of nameReadings(product, vendorKey, cfg, normVendor)) {
    const ids = r.names.map((n) => resolve(n) || null);
    if (ids.some((x) => !x)) continue;
    if (r.list) { const u = [...new Set(ids)].sort(); if (u.length >= 2) return { rule: "list", ids: u }; continue; }
    const j = { rule: r.rule, id: ids[0] };
    if (r.model) j.model = r.model;
    if (r.platform) j.platform = r.platform;
    return j;
  }
  return null;
}
