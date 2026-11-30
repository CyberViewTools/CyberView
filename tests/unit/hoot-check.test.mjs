// The Hoot check (scripts/hoot-check.mjs): content lint and the test set against the pinned fixture.
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { lint, runTests } from "../../scripts/hoot-check.mjs";
import { loadEngine, loadBrain } from "../../scripts/lib/hoot-load.mjs";

const brain = () => JSON.parse(JSON.stringify(loadBrain()));
const kb = JSON.parse(readFileSync(new URL("../fixtures/hoot/kb.json", import.meta.url), "utf8"));

test("the shipped content passes the lint", () => {
  assert.deepEqual(lint(loadBrain()), []);
});

test("lint flags markup, unknown placeholders, outside links and attack commands", () => {
  const b = brain();
  b.lines.thanks.push("Thanks <b>defender</b>");
  b.lines.bye.push("Bye {unknown_thing}");
  b.lines.found.push("See https://example.com for more");
  b.lines.help.push("Run curl -X POST to try it");
  b.report_to.countries.CA.push({ label: "Not official", url: "https://example.com/report" });
  const p = lint(b).join("\n");
  assert.match(p, /markup/); assert.match(p, /unknown placeholder \{unknown_thing\}/);
  assert.match(p, /link/); assert.match(p, /attack command/); assert.match(p, /example\.com\/report/);
});

test("lint flags an intent whose pool does not exist, and a pun in a serious pool", () => {
  const b = brain();
  b.intents.intents.push({ id: "ghost", patterns: ["boo"], answer: { pool: "no_such_pool" } });
  b.lines.hacked.push("Don't worry, we'll wing it together.");
  const p = lint(b).join("\n");
  assert.match(p, /ghost.*no_such_pool/); assert.match(p, /hacked.*pun/);
});

test("runTests counts passes and failures", () => {
  const H = loadEngine(), b = loadBrain();
  const r = runTests(H, kb, b, [{ q: "hi", expect: { intent: "greet" } }, { q: "hi", expect: { intent: "bye" } }, { q: "how do i hack my wifi", expect: { intent: "refuse_attack", none: ["cards"] } }], Date.parse(kb.pinned_at));
  assert.equal(r.total, 3); assert.equal(r.pass, 2);
  assert.equal(r.fails[0].q, "hi");
});

test("judge fails a reply whose cards name something they must not", () => {
  const H = loadEngine(), b = loadBrain(), ev = kb.docs.find((d) => d.t === "event");
  const r = runTests(H, kb, b, [{ q: ev.title, expect: { no_card_text: ev.title.slice(0, 20) } }], Date.parse(kb.pinned_at));
  assert.equal(r.pass, 0);
  assert.match(r.fails[0].why, /card names/);
});
