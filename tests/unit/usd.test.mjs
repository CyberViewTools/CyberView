// Money shown in US dollars (scripts/lib/usd.mjs, scripts/fx.mjs). Run: node --test tests/unit/
import test from "node:test";
import assert from "node:assert/strict";
import { gzipSync } from "node:zlib";
import { toUsd, parseAmount, formatUsd, ratesOn, usdEvent, deepUsd, findAmounts, CODES } from "../../scripts/lib/usd.mjs";
import { versionFor, tarFile, keep } from "../../scripts/fx.mjs";

const FX = { rates: {
  "2026-11-10": { eur: 0.9, gbp: 0.8, ron: 5, inr: 90, krw: 1300, twd: 32, cad: 1.4, aud: 1.5, jpy: 150, cny: 7, uah: 45 },
  "2026-11-20": { eur: 0.8, gbp: 0.8, ron: 5, inr: 90, krw: 1300, twd: 32, cad: 1.4, aud: 1.5, jpy: 150, cny: 7, uah: 45 },
} };

test("parseAmount: separators and multipliers as written", () => {
  assert.equal(parseAmount("26.649"), 26649);
  assert.equal(parseAmount("17.42", " million"), 17420000);
  assert.equal(parseAmount("1,564,777.05"), 1564777.05);
  assert.equal(parseAmount("1.234.567,89"), 1234567.89);
  assert.equal(parseAmount("100 000"), 100000);
  assert.equal(parseAmount("2,5", " million"), 2500000);
  assert.equal(parseAmount("1,81,00,446"), 18100446);
  assert.equal(parseAmount("29.54", " lakh"), 2954000);
  assert.equal(parseAmount("2.87", " crore"), 28700000);
});

test("formatUsd: about three significant digits", () => {
  assert.equal(formatUsd(1234567890), "1.23 billion");
  assert.equal(formatUsd(5432100), "5.43 million");
  assert.equal(formatUsd(5432.1), "5,430");
  assert.equal(formatUsd(14.666), "14.70");
});

test("ratesOn: the event's day, else the nearest earlier day, else the first", () => {
  assert.equal(ratesOn(FX, "2026-11-20").day, "2026-11-20");
  assert.equal(ratesOn(FX, "2026-11-15T10:00:00Z").day, "2026-11-10");
  assert.equal(ratesOn(FX, "2026-01-01").day, "2026-11-10");
  assert.equal(ratesOn({ rates: {} }, "2026-11-20"), null);
});

test("toUsd: US dollars first, the source's own amount kept in brackets", () => {
  assert.equal(toUsd("fined EUR 100 000 over a leak", "2026-11-20", FX), "fined about US$125,000 (EUR 100 000) over a leak");
  assert.equal(toUsd("losses above NT$17.42 million", "2026-11-20", FX), "losses above about US$544,000 (NT$17.42 million)");
  assert.equal(toUsd("a loss of ₹2.15 crore", "2026-11-20", FX), "a loss of about US$239,000 (₹2.15 crore)");
  assert.equal(toUsd("2.5 billion won taken", "2026-11-20", FX), "about US$1.92 million (2.5 billion won) taken");
  assert.equal(toUsd("Italy fines Meta 805 million euros", "2026-11-20", FX), "Italy fines Meta about US$1.01 billion (805 million euros)");
  assert.equal(toUsd("lost C$1,564,777.05", "2026-11-20", FX), "lost about US$1.12 million (C$1,564,777.05)");
});

test("toUsd: the rate of the event's own day", () => {
  assert.equal(toUsd("€90", "2026-11-12", FX), "about US$100 (€90)");
  assert.equal(toUsd("€90", "2026-11-21", FX), "about US$113 (€90)");
});

test("toUsd: a restatement in a second currency stays beside the first, converted once", () => {
  assert.equal(toUsd("a fine of 26.649 lei (5.000 euros) after", "2026-11-20", FX), "a fine of about US$5,330 (26.649 lei, 5.000 euros) after");
  assert.equal(toUsd("26.649 lei, the equivalent of 5.000 euros, under", "2026-11-20", FX), "about US$5,330 (26.649 lei, 5.000 euros), under");
  assert.equal(toUsd("a £25,000 or £100,000 fine", "2026-11-20", FX), "a US$31,300 (£25,000) or about US$125,000 (£100,000) fine");
});

test("toUsd: left as written", () => {
  const same = (t) => assert.equal(toUsd(t, "2026-11-20", FX), t);
  same("a $5 million ransom");                                   // already dollars
  same("US$14.52 (~A$22)");                                      // a US dollar figure is beside it
  same("2.5 billion won ($1.88 million)");
  same('the company aims for "2,5 milhões de euros" next year'); // a quotation stays word for word
  same("Team of 3 won the final");                               // "won" the verb
  same("PHP 8.2 and Python 3");                                  // the language, not pesos
  same("a fine of 500 zloty");                                   // no rate on file for it
  same("no money here");
  assert.equal(toUsd("€90", "2026-11-20", { rates: {} }), "€90"); // no rates on file at all
});

test("findAmounts: ¥ is yuan for China, yen elsewhere", () => {
  assert.equal(findAmounts("¥3,000", { country: "CN" })[0].code, "cny");
  assert.equal(findAmounts("¥3,000", { country: "JP" })[0].code, "jpy");
});

test("usdEvent: only the shown text changes; evidence quotes, sources and ids stay word for word", () => {
  const e = { id: "fine-eur-100000", date: "2026-11-20", title: "Regulator fines firm EUR 100 000", summary: "A fine of EUR 100 000.", sources: [{ name: "Fine of EUR 100 000", url: "https://example.org/eur-100000" }],
    evidence: [{ url: "https://example.org/eur-100000", quote: "a fine of EUR 100 000" }], review: { note: "checked EUR 100 000" }, validation: { note: "two publishers state EUR 100 000" } };
  const u = usdEvent(e, FX);
  assert.equal(u.title, "Regulator fines firm about US$125,000 (EUR 100 000)");
  assert.equal(u.summary, "A fine of about US$125,000 (EUR 100 000).");
  assert.equal(u.review.note, "checked about US$125,000 (EUR 100 000)");
  assert.equal(u.validation.note, "two publishers state about US$125,000 (EUR 100 000)");
  assert.deepEqual(u.evidence, e.evidence); assert.deepEqual(u.sources, e.sources); assert.equal(u.id, e.id);
  assert.equal(e.title, "Regulator fines firm EUR 100 000");          // the stored event is not changed
  assert.equal(usdEvent(e, null), e);
});

test("deepUsd: links and quote fields are never changed", () => {
  const d = deepUsd({ text: "€90 lost", url: "https://example.org/€90", facts: [{ v: "€90", q: "lost €90" }] }, "2026-11-20", FX);
  assert.equal(d.text, "about US$113 (€90) lost"); assert.equal(d.url, "https://example.org/€90");
  assert.equal(d.facts[0].v, "about US$113 (€90)"); assert.equal(d.facts[0].q, "lost €90");
});

test("fx: picks the day's snapshot, reads one file out of the npm tarball, keeps only the converted currencies", () => {
  assert.deepEqual(versionFor(["2026.11.9", "2026.11.10", "2026.11.12", "0.0.9"], "2026-11-11"), ["2026-11-10", "2026.11.10"]);
  assert.deepEqual(versionFor(["2026.11.9"], "2026-01-01"), ["2026-11-09", "2026.11.9"]);
  const body = Buffer.from(JSON.stringify({ usd: { eur: 0.9 } }));
  const head = Buffer.alloc(512); head.write("package/v1/currencies/usd.json", 0); head.write(body.length.toString(8).padStart(11, "0") + "\0", 124);
  const tar = Buffer.concat([head, body, Buffer.alloc(512 - body.length), Buffer.alloc(1024)]);
  assert.equal(JSON.parse(tarFile(tar, "package/v1/currencies/usd.json").toString()).usd.eur, 0.9);
  assert.equal(tarFile(tar, "package/v1/currencies/eur.json"), null);
  assert.ok(gzipSync(tar).length > 0);
  assert.deepEqual(keep({ eur: 0.9, btc: 0.00001, gbp: -1, xyz: 2 }), { eur: 0.9 });
  assert.ok(CODES.includes("eur") && CODES.includes("krw") && !CODES.includes("yen-sign"));
});
