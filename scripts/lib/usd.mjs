// Money in US dollars on the site (owner, 2026-11-30: "everything should be in USD on the site").
//
// Stored text keeps the amount exactly as the source states it, so the evidence quotes and the second review are untouched.
// At build time every amount in another currency is shown as "about US$X (original)", converted at the rate of the
// event's own date (data/fx/usd.json, written by scripts/fx.mjs). No rate on file for a currency: the text is left as is.
// Pure: no file or network access here.

// code: the lowercase ISO code in the rate file. Ambiguous names (pesos, francs, dinars, riyals, kroner, plain "dollars",
// plain "pounds", "R" and "Rs") are left alone on purpose: a wrong currency is worse than an unconverted one.
const PREFIX = [
  ["NT$", "twd"], ["NTD", "twd"], ["TWD", "twd"], ["C$", "cad"], ["CA$", "cad"], ["CAD$", "cad"], ["CAD", "cad"], ["A$", "aud"], ["AU$", "aud"], ["AUD", "aud"],
  ["NZ$", "nzd"], ["NZD", "nzd"], ["HK$", "hkd"], ["HKD", "hkd"], ["S$", "sgd"], ["SGD", "sgd"], ["R$", "brl"], ["BRL", "brl"], ["MX$", "mxn"], ["MXN", "mxn"],
  ["€", "eur"], ["EUR", "eur"], ["£", "gbp"], ["GBP", "gbp"], ["₹", "inr"], ["INR", "inr"], ["₩", "krw"], ["KRW", "krw"], ["₽", "rub"], ["RUB", "rub"],
  ["₺", "try"], ["TRY", "try"], ["₦", "ngn"], ["NGN", "ngn"], ["₱", "php"], ["₪", "ils"], ["ILS", "ils"], ["₴", "uah"], ["UAH", "uah"],
  ["CHF", "chf"], ["SEK", "sek"], ["NOK", "nok"], ["DKK", "dkk"], ["PLN", "pln"], ["CZK", "czk"], ["HUF", "huf"], ["RON", "ron"], ["ZAR", "zar"],
  ["JPY", "jpy"], ["CNY", "cny"], ["RMB", "cny"], ["MYR", "myr"], ["THB", "thb"], ["IDR", "idr"], ["VND", "vnd"], ["AED", "aed"], ["SAR", "sar"], ["¥", "yen-sign"],
];
const SUFFIX = [
  ["euros", "eur"], ["euro", "eur"], ["€", "eur"], ["EUR", "eur"], ["pounds sterling", "gbp"], ["GBP", "gbp"], ["lei", "ron"], ["leu", "ron"], ["RON", "ron"],
  ["won", "krw"], ["KRW", "krw"], ["yen", "jpy"], ["JPY", "jpy"], ["rupees", "inr"], ["rupee", "inr"], ["INR", "inr"], ["yuan", "cny"], ["renminbi", "cny"], ["CNY", "cny"],
  ["kronor", "sek"], ["SEK", "sek"], ["NOK", "nok"], ["DKK", "dkk"], ["zloty", "pln"], ["złoty", "pln"], ["PLN", "pln"], ["forint", "huf"], ["HUF", "huf"],
  ["koruna", "czk"], ["CZK", "czk"], ["CHF", "chf"], ["Swiss francs", "chf"], ["rand", "zar"], ["ZAR", "zar"], ["reais", "brl"], ["BRL", "brl"],
  ["ringgit", "myr"], ["MYR", "myr"], ["naira", "ngn"], ["NGN", "ngn"], ["shekels", "ils"], ["shekel", "ils"], ["ILS", "ils"], ["baht", "thb"], ["THB", "thb"],
  ["rupiah", "idr"], ["IDR", "idr"], ["dong", "vnd"], ["VND", "vnd"], ["hryvnias", "uah"], ["hryvnia", "uah"], ["UAH", "uah"],
  ["roubles", "rub"], ["rubles", "rub"], ["RUB", "rub"], ["lira", "try"], ["liras", "try"], ["TRY", "try"], ["dirhams", "aed"], ["AED", "aed"],
  ["Taiwan dollars", "twd"], ["NT dollars", "twd"], ["TWD", "twd"], ["Canadian dollars", "cad"], ["CAD", "cad"], ["Australian dollars", "aud"], ["AUD", "aud"],
  ["New Zealand dollars", "nzd"], ["NZD", "nzd"], ["Hong Kong dollars", "hkd"], ["HKD", "hkd"], ["Singapore dollars", "sgd"], ["SGD", "sgd"], ["MXN", "mxn"],
];
// every code the rate file keeps (scripts/fx.mjs)
export const CODES = [...new Set([...PREFIX, ...SUFFIX].map(([, c]) => c).filter((c) => c !== "yen-sign"))].sort();

const MULT = { thousand: 1e3, k: 1e3, million: 1e6, mn: 1e6, m: 1e6, mio: 1e6, billion: 1e9, bn: 1e9, b: 1e9, trillion: 1e12, lakh: 1e5, lakhs: 1e5, crore: 1e7, crores: 1e7 };
const esc = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const alt = (list) => list.map(([k]) => k).sort((a, b) => b.length - a.length).map(esc).join("|");
// a number: 1,81,00,446 (Indian grouping) | 1,234,567.89 | 1.234.567,89 | 100 000 | 17.42 | 2,5
const NUM = String.raw`\d{1,2}(?:,\d{2})+,\d{3}(?:\.\d{1,2})?|\d{1,3}(?:[,.   ]\d{3})+(?:[.,]\d{1,2})?|\d+(?:[.,]\d+)?`;
const MULT_RE = String.raw`(?:\s?(?:thousand|million|billion|trillion|lakhs?|crores?|mio|mn|bn|[kKmMbB])(?![\p{L}\d]))?`;
const PREFIX_RE = new RegExp(String.raw`(?<![\p{L}\d$])(?<pc>${alt(PREFIX)})\s?(?<pn>${NUM})(?<pm>${MULT_RE})`, "gu");
const SUFFIX_RE = new RegExp(String.raw`(?<![\p{L}\d.,$€£¥₹₩])(?<sn>${NUM})(?<sm>${MULT_RE})[\s-]?(?<sc>${alt(SUFFIX)})(?![\p{L}])`, "gu");
const WEAK = new Set(["won", "rand", "dong", "lira", "yen", "leu"]);
const CODE_OF =new Map([...PREFIX, ...SUFFIX].map(([k, c]) => [k.toLowerCase(), c]));

/** Pure: the value of a number as written ("26.649" with no multiplier is 26649, "17.42 million" is 17420000, "2,5" is 2.5). */
export function parseAmount(num, mult) {
  let s = String(num).replace(/[   ]/g, "");
  const m = MULT[String(mult || "").trim().toLowerCase()] || 1;
  if (/^\d{1,2}(,\d{2})+,\d{3}(\.\d{1,2})?$/.test(s)) s = s.replace(/,/g, "");                  // 1,81,00,446 (Indian)
  else if (/^\d{1,3}(\.\d{3})+,\d{1,2}$/.test(s)) s = s.replace(/\./g, "").replace(",", ".");          // 1.234.567,89
  else if (/^\d{1,3}(,\d{3})+(\.\d{1,2})?$/.test(s)) s = s.replace(/,/g, "");                      // 1,234,567.89
  else if (/^\d{1,3}(\.\d{3})+$/.test(s)) s = m === 1 ? s.replace(/\./g, "") : s;                   // 26.649 (but 1.500 million is 1.5 million)
  else if (/^\d+,\d{1,2}$/.test(s)) s = s.replace(",", ".");                                        // 2,5
  else s = s.replace(/,/g, "");
  const v = Number(s) * m;
  return Number.isFinite(v) && v > 0 ? v : null;
}

/** Pure: a US dollar figure for reading, about three significant digits ("1.21 billion", "540,000", "14.40"). */
export function formatUsd(v) {
  const sig = (x) => Number(x.toPrecision(3));
  if (v >= 1e9) return `${sig(v / 1e9)} billion`;
  if (v >= 1e6) return `${sig(v / 1e6)} million`;
  if (v >= 100) return sig(v).toLocaleString("en-US", { maximumFractionDigits: 0 });
  return sig(v).toFixed(2);
}

/** Pure: the rates for a day (units of each currency per US dollar): that day, else the nearest earlier day, else the nearest later. */
export function ratesOn(fx, day) {
  const days = Object.keys((fx && fx.rates) || {}).sort();
  if (!days.length) return null;
  const d = String(day || "").slice(0, 10);
  let pick = null;
  for (const k of days) if (k <= d) pick = k;
  pick = pick || days[0];
  return { day: pick, rates: fx.rates[pick] };
}

const insideQuote = (text, at) => {
  const before = text.slice(0, at);
  const straight = (before.match(/"/g) || []).length, open = (before.match(/“/g) || []).length, shut = (before.match(/”/g) || []).length;
  return straight % 2 === 1 || open > shut;
};
// "US$14.52 (~A$22)", "$5,000 (C$6,900)" and "C$6,900 (US$5,000)" already give US dollars: leave them
const USD_BEFORE = /(?:US\$|USD\s?|(?<![A-Za-z])\$)\s?\d[\d.,]*(?:\s?(?:million|billion|thousand|[kmb]n?))?\s*\(\s*(?:~|about|roughly|approximately|around)?\s*$/i;
const USD_AFTER = /^\s*\(\s*(?:~|about|roughly|approximately|around|or|equivalent to|the equivalent of)?\s*(?:US\$|USD|\$)/i;
// a second amount that only restates the first ("26.649 lei (5.000 euros)", "26.649 lei, the equivalent of 5.000 euros", "lei/euro");
// "£25,000 or £100,000" are two amounts, each converted
const RESTATE_GAP = /^\s*(?:\(\s*(?:~|about|roughly|approximately|around)?\s*|,?\s*(?:the\s+)?equivalent\s+(?:of|to)\s+|,?\s*(?:about|roughly|approximately|around)\s+|\/\s*)$/i;

/** Pure: every amount in another currency in `text`, with its place, value and currency code. */
export function findAmounts(text, opts = {}) {
  const s = String(text || ""), out = [];
  for (const re of [PREFIX_RE, SUFFIX_RE]) {
    re.lastIndex = 0;
    for (let m; (m = re.exec(s)); ) {
      const g = m.groups, word = g.pc || g.sc;
      let code = CODE_OF.get(word.toLowerCase());
      if (code === "yen-sign") code = opts.country === "CN" ? "cny" : "jpy";
      const value = parseAmount(g.pn || g.sn, g.pm || g.sm);
      if (!code || value == null) continue;
      // "won", "rand", "dong" are also ordinary words ("3 won"): only with a multiplier or a sum of 1,000 or more
      if (WEAK.has(word) && !String(g.pm || g.sm || "").trim() && value < 1000) continue;
      out.push({ start: m.index, end: m.index + m[0].length, raw: m[0], code, value });
    }
  }
  out.sort((a, b) => a.start - b.start || b.end - a.end);
  return out.filter((x, i) => !out.slice(0, i).some((y) => x.start < y.end));      // overlaps: the first, longest wins
}

/**
 * Pure: `text` with each amount in another currency shown in US dollars first: "about US$5,880 (26.649 lei)".
 * `day` is the event's date (the rate of that day is used); `fx` is the rate file. Amounts inside quotation marks, amounts
 * that already have a US dollar figure beside them, and currencies with no rate on file are left as written. An amount that
 * only restates the one before it in another currency ("26.649 lei (5.000 euros)") is kept beside it, not converted twice.
 */
export function toUsd(text, day, fx, opts = {}) {
  const s = String(text == null ? "" : text);
  if (!s || !/\d/.test(s)) return text;
  const on = ratesOn(fx, day);
  if (!on) return text;
  const found = findAmounts(s, opts);
  if (!found.length) return text;
  let out = "", at = 0;
  for (let i = 0; i < found.length; i++) {
    const a = found[i];
    if (a.start < at) continue;
    const rate = Number(on.rates[a.code]);
    if (!(rate > 0) || insideQuote(s, a.start) || USD_BEFORE.test(s.slice(Math.max(0, a.start - 40), a.start)) || USD_AFTER.test(s.slice(a.end, a.end + 30))) continue;
    // fold a restatement that follows: "26.649 lei (5.000 euros)" becomes one bracket "(26.649 lei, 5.000 euros)"
    let end = a.end, shown = a.raw;
    const b = found[i + 1];
    if (b && RESTATE_GAP.test(s.slice(a.end, b.start))) {
      const gap = s.slice(a.end, b.start), paren = /\(/.test(gap), close = paren && s[b.end] === ")";
      if (!paren || close) { end = close ? b.end + 1 : b.end; shown = `${a.raw}, ${b.raw}`; i++; }
    }
    // "a £25,000 fine" reads "a US$32,700 (£25,000) fine", not "a about"
    const lead = s.slice(at, a.start), article = /\b(?:a|an|An|A)\s$/.test(lead) ? "" : "about ";
    out += lead + `${article}US$${formatUsd(a.value / rate)} (${shown})`;
    at = end;
  }
  return at === 0 ? text : out + s.slice(at);
}

// what is shown of an event, and never the evidence quotes, source names or links (those must stay word for word)
export const EVENT_TEXT = ["title", "summary", "plain", "exec", "action", "impact"];
const SKIP_KEYS = new Set(["url", "urls", "href", "link", "links", "id", "ids", "key", "sha", "sha1", "quote", "quotes", "evidence", "sources", "source", "name", "cpe", "cves", "duplicate_of", "q"]);

/** Pure: a copy of `obj` with every shown string converted (keys in SKIP_KEYS and https links left exactly as they are). */
export function deepUsd(obj, day, fx, opts = {}, depth = 0) {
  if (depth > 12 || obj == null) return obj;
  if (typeof obj === "string") return /^https?:\/\//.test(obj) ? obj : toUsd(obj, day, fx, opts);
  if (Array.isArray(obj)) return obj.map((v) => deepUsd(v, day, fx, opts, depth + 1));
  if (typeof obj !== "object") return obj;
  const out = {};
  for (const [k, v] of Object.entries(obj)) out[k] = SKIP_KEYS.has(k) ? v : deepUsd(v, day, fx, opts, depth + 1);
  return out;
}

/** Pure: the day whose rate an event uses: when it happened, else its date, else when it was first seen. */
export const eventDay = (e) => String((e && (e.occurred_at || e.date || e.first_seen)) || "").slice(0, 10);

/** Pure: an event as shown, its text in US dollars at the rate of its own day (the review note too; the rest untouched). */
export function usdEvent(e, fx) {
  if (!e || !fx) return e;
  const day = eventDay(e), opts = { country: e.country }, out = { ...e };
  let changed = false;
  for (const k of EVENT_TEXT) if (typeof e[k] === "string") { const v = toUsd(e[k], day, fx, opts); if (v !== e[k]) { out[k] = v; changed = true; } }
  if (e.review && typeof e.review.note === "string") { const v = toUsd(e.review.note, day, fx, opts); if (v !== e.review.note) { out.review = { ...e.review, note: v }; changed = true; } }
  if (e.validation && typeof e.validation.note === "string") { const v = toUsd(e.validation.note, day, fx, opts); if (v !== e.validation.note) { out.validation = { ...e.validation, note: v }; changed = true; } }
  if (e.report && Array.isArray(e.report.key_findings)) {
    const kf = e.report.key_findings.map((x) => (typeof x === "string" ? toUsd(x, day, fx, opts) : x));
    if (kf.some((x, i) => x !== e.report.key_findings[i])) { out.report = { ...e.report, key_findings: kf }; changed = true; }
  }
  return changed ? out : e;
}

/** Pure: every day an event or document needs a rate for (scripts/fx.mjs fetches the missing ones). */
export function daysNeeded(items) {
  const days = new Set();
  for (const { text, day, country } of items) if (day && findAmounts(text, { country }).length) days.add(String(day).slice(0, 10));
  return [...days].sort();
}
