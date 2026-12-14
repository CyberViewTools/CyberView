import test from "node:test";
import assert from "node:assert/strict";
import { englishProblems, quoteCountables } from "../../scripts/lib/validate.mjs";

test("non-English text in shown fields is refused", () => {
  assert.match(englishProblems({ title: "TV Tokyo says 最大62万件余り member records may have leaked" }), /title/);
  assert.match(englishProblems({ title: "ok", sources: [{ name: "Boannews: 해킹 사고" }] }), /sources name/);
  assert.equal(englishProblems({ title: "TV Tokyo says more than 620,000 member records may have leaked", evidence: [{ quote: "最大62万件余" }] }), null);
});

test("CJK qualifiers in quotes read as English classes", () => {
  const f = (t) => quoteCountables(t).map((x) => [x.value, x.q]);
  assert.deepEqual(f("会員情報最大1778件"), [[1778, "below"]]);
  assert.deepEqual(f("약 25억원"), [[2500000000, "about"]]);
  assert.deepEqual(f("8,400여 건"), [[8400, "above"]]);
  assert.deepEqual(f("損失 1,742 萬元"), [[17420000, "exact"]]);
});
