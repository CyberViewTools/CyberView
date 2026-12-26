// The collectors' robots.txt gate (scripts/lib/robots.mjs), RFC 9309. fetch is stubbed; no network, no real waiting.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { TTL_MS, ROBOTS_TIMEOUT_MS, RobotsError, parseRobots, selectGroup, robotsRules, robotsAllows, createGate, onRefusedDial, statusBlock, politeFetch, useGate } from "../../scripts/lib/robots.mjs";
import { getSlow, get } from "../../scripts/lib/net.mjs";
import { fetchFeed } from "../../scripts/collect.mjs";
import { check } from "../../scripts/linkcheck.mjs";
import { robotsProblems } from "../../scripts/pipecheck.mjs";

const UA = "cyberview-feeds/1.0 (+https://cyberview.tools)";
const rules = (t) => robotsRules(t, "cyberview-collector");

/** A stand-in web: routes {url: [status, body, headers] | Error | function}; anything else 404. Records every request. */
function web(routes) {
  const calls = [];
  const fetchImpl = async (url, init = {}) => {
    calls.push(`${init.method || "GET"} ${url}`);
    let r = routes[url] ?? [404, ""];
    if (typeof r === "function") r = r(init);
    if (r instanceof Error) throw r;
    return new Response(r[0] === 204 || r[0] === 304 ? null : r[1] || "", { status: r[0], headers: r[2] || {} });
  };
  return { calls, fetchImpl, asked: (part) => calls.filter((c) => c.includes(part)).length };
}
/** A gate on that web with a clock that only moves when the gate sleeps. */
function gateOn(w, o = {}) {
  const clock = { t: 1e12, slept: [] };
  const gate = createGate({ fetchImpl: w.fetchImpl, onRefused: "enforce", now: () => clock.t, sleep: async (ms) => { clock.slept.push(ms); clock.t += ms; }, log: () => {}, ...o });
  return { gate, clock };
}
const why = (p) => p.then(() => "", (e) => { assert.ok(e instanceof RobotsError, String(e)); return `${e.code}: ${e.message}`; });

test("matching: longest match wins, Allow on a tie, * and $, an empty Disallow allows", () => {
  const r = rules("User-agent: *\nDisallow: /a\nAllow: /a/b\nDisallow: /tie\nAllow: /tie\nDisallow: /*.pdf$\nDisallow: /x/*/y\nDisallow:\n");
  assert.equal(robotsAllows(r, "/a/c"), false);
  assert.equal(robotsAllows(r, "/a/b/c"), true);
  assert.equal(robotsAllows(r, "/tie"), true);
  assert.equal(robotsAllows(r, "/doc.pdf"), false);
  assert.equal(robotsAllows(r, "/doc.pdf?x=1"), true);
  assert.equal(robotsAllows(r, "/x/1/2/y/z"), false);
  assert.equal(robotsAllows(r, "/x/y"), true);
  assert.equal(robotsAllows(r, "/other"), true);
});

test("matching: both sides are percent-encoded alike, and a hostile pattern stays quick", () => {
  assert.equal(robotsAllows([{ allow: false, path: "/café" }], "/caf%c3%a9/menu"), false);
  const t = Date.now();
  assert.equal(robotsAllows([{ allow: false, path: "/" + "*a".repeat(200) + "b$" }], "/" + "a".repeat(5000)), true);
  assert.ok(Date.now() - t < 500);
});

test("groups: a group naming the reader wins over *, its groups are combined, other records do not split one", () => {
  const txt = "User-agent: *\nDisallow: /\n\nUser-agent: CyberView-Collector\nSitemap: https://x/s\nUser-agent: other\nDisallow: /p\nCrawl-delay: 4\n\nUser-agent: cyberview-collector\nDisallow: /q\n";
  assert.deepEqual(rules(txt).map((r) => r.path), ["/p", "/q"]);
  assert.equal(selectGroup(parseRobots(txt), (a) => a.startsWith("cyberview")).delay, 4);
  assert.deepEqual(robotsRules(txt, "somebody").map((r) => r.path), ["/"]);
});

test("the gate asks CyberView's group AND the * group", async () => {
  const w = web({
    "https://a.test/robots.txt": [200, "User-agent: *\nDisallow: /star\n\nUser-agent: cyberview-linkcheck\nDisallow: /mine\n"],
  });
  const { gate } = gateOn(w);
  assert.match(await why(gate.before("https://a.test/star/1", UA)), /^robots: robots.txt disallows \/star\/1 on a.test/);
  assert.match(await why(gate.before("https://a.test/mine?key=secret", UA)), /disallows \/mine on a.test$/);   // no query in the reason
  await gate.before("https://a.test/fine", UA);
  assert.equal(w.asked("robots.txt"), 1);
});

test("status classes of robots.txt", async () => {
  for (const [status, expect] of [[404, ""], [410, ""], [400, ""], [401, "refuses"], [403, "refuses"], [429, "could not be read"], [500, "could not be read"], [503, "could not be read"]]) {
    const w = web({ "https://a.test/robots.txt": [status, "User-agent: *\nDisallow: /"] });
    const { gate } = gateOn(w);
    const got = await why(gate.before("https://a.test/1", UA));
    if (expect) assert.match(got, new RegExp(expect), String(status)); else assert.equal(got, "", String(status));
    await why(gate.before("https://a.test/2", UA));
    assert.equal(w.asked("robots.txt"), status >= 500 ? 2 : 1, `one read per run; only a server error gets a second try (${status})`);
  }
  const w = web({ "https://a.test/robots.txt": new TypeError("fetch failed", { cause: { code: "ECONNRESET" } }) });
  assert.match(await why(gateOn(w).gate.before("https://a.test/1", UA)), /could not be read \(ECONNRESET\)/);
});

test("a slow or broken robots.txt gets the patience a feed gets: 20 seconds, and one second try 5 seconds later", async () => {
  assert.equal(ROBOTS_TIMEOUT_MS, 20e3);
  const timeout = () => Object.assign(new Error("The operation was aborted due to timeout"), { name: "TimeoutError" });
  const flaky = (...answers) => { let i = 0; return () => answers[Math.min(i++, answers.length - 1)]; };
  // the second answer is obeyed like any other, whatever the first fault was
  for (const first of [timeout(), new TypeError("fetch failed", { cause: { code: "ECONNRESET" } }), [500, ""], [503, "", { "retry-after": "10" }]]) {
    const w = web({ "https://a.test/robots.txt": flaky(first, [200, "User-agent: *\nDisallow: /no"]) });
    const { gate, clock } = gateOn(w);
    await gate.before("https://a.test/yes", UA);
    assert.match(await why(gate.before("https://a.test/no", UA)), /disallows \/no/);
    assert.equal(w.asked("robots.txt"), 2);
    assert.deepEqual(clock.slept, [Array.isArray(first) && first[2] ? 10e3 : 5e3]);
    assert.equal(gate.stats.excluded.size, 1);
  }
  // two faults in a row: the host is still kept out for the run, and never asked a third time
  const dead = web({ "https://a.test/robots.txt": timeout() }), one = gateOn(dead);
  assert.match(await why(one.gate.before("https://a.test/1", UA)), /could not be read \(TimeoutError\)/);
  await why(one.gate.before("https://a.test/2", UA));
  assert.equal(dead.asked("robots.txt"), 2);
  assert.equal(dead.asked("a.test/1"), 0);
  // a host that asks for time gets it: no second try after a 429, or a 503 that wants more than a minute
  for (const busy of [[429, ""], [503, "", { "retry-after": "3600" }]]) {
    const w = web({ "https://a.test/robots.txt": busy }), { gate, clock } = gateOn(w);
    assert.match(await why(gate.before("https://a.test/1", UA)), /could not be read/);
    assert.equal(w.asked("robots.txt"), 1);
    assert.deepEqual(clock.slept, []);
  }
});

test("401 or 403 on robots.txt: reported and asked all the same by default, skipped under enforce", async () => {
  for (const status of [401, 403]) {
    const w = web({ "https://a.test/robots.txt": [status, ""] });
    const soft = gateOn(w, { onRefused: "report" }).gate;
    await soft.before("https://a.test/1", UA);
    assert.equal(soft.stats.excluded.size, 0);
    assert.match(soft.stats.unenforced.get("a.test"), new RegExp(`refused, not enforced: a.test answers ${status}`));
    const dflt = createGate({ fetchImpl: w.fetchImpl });
    await dflt.before("https://a.test/1", UA);
    assert.equal(dflt.stats.unenforced.size, 1);
    const hard = gateOn(w).gate;
    assert.match(await why(hard.before("https://a.test/1", UA)), /refuses automated readers/);
    assert.equal(hard.stats.unenforced.size, 0);
    soft.enforceRefused();
    assert.match(await why(soft.before("https://a.test/2", UA)), /refuses/);
  }
  const file = join(mkdtempSync(join(tmpdir(), "dial-")), "pipeline.json");
  assert.equal(onRefusedDial(file), "report");
  for (const v of ["report", "enforce"]) { writeFileSync(file, JSON.stringify({ robots: { on_refused: v } })); assert.equal(onRefusedDial(file), v); }
  assert.equal(onRefusedDial(), "report", "the shipped setting");
  // a readable robots.txt is obeyed whatever the dial says
  const w = web({ "https://a.test/robots.txt": [200, "User-agent: *\nDisallow: /"] });
  assert.match(await why(gateOn(w, { onRefused: "report" }).gate.before("https://a.test/1", UA)), /disallows/);
});

test("cache: 24 hours on disk, then asked again; a 5xx or no reply keeps the last good copy", async () => {
  const file = join(mkdtempSync(join(tmpdir(), "robots-")), "robots.json");
  const routes = { "https://a.test/robots.txt": [200, "User-agent: *\nDisallow: /no"] };
  const w = web(routes);
  const one = gateOn(w, { file });
  await one.gate.before("https://a.test/yes", UA);
  one.gate.save();
  const two = gateOn(w, { file });
  two.clock.t = one.clock.t + TTL_MS - 1;
  assert.match(await why(two.gate.before("https://a.test/no", UA)), /disallows/);
  assert.equal(w.asked("robots.txt"), 1);
  routes["https://a.test/robots.txt"] = [503, ""];
  const three = gateOn(w, { file });
  three.clock.t = one.clock.t + TTL_MS + 1;
  assert.match(await why(three.gate.before("https://a.test/no", UA)), /disallows/);
  await three.gate.before("https://a.test/yes", UA);
  assert.equal(w.asked("robots.txt"), 2);
  writeFileSync(file, "not json");                                   // a broken cache is only a cache
  await gateOn(web({}), { file }).gate.before("https://a.test/no", UA);
});

test("Crawl-delay spaces a host's requests, and what would pass the run's budget waits for the next run", async () => {
  const w = web({ "https://a.test/robots.txt": [200, "User-agent: *\nCrawl-delay: 10"] });
  const { gate, clock } = gateOn(w, { budgetMs: 35e3 });
  for (let i = 0; i < 3; i++) await gate.before(`https://a.test/${i}`, UA);
  assert.deepEqual(clock.slept, [10e3, 10e3, 10e3]);                  // the first one too: robots.txt was a request
  assert.match(await why(gate.before("https://a.test/late", UA)), /^robots_wait: waits for the next run/);
  assert.equal(gate.stats.waiting.get("a.test").n, 1);
  await gate.before("https://b.test/1", UA);                          // a host that states none is not slowed
  await gate.before("https://b.test/2", UA);
  assert.equal(clock.slept.length, 3);
});

test("Retry-After on 429 or 503 holds the host", async () => {
  const w = web({ "https://a.test/1": [429, "", { "retry-after": "30" }], "https://a.test/2": [200, "ok"], "https://a.test/3": [503, "", { "retry-after": "3600" }] });
  const { gate, clock } = gateOn(w);
  await politeFetch("https://a.test/1", {}, { gate, fetchImpl: w.fetchImpl });
  await politeFetch("https://a.test/2", {}, { gate, fetchImpl: w.fetchImpl });
  assert.deepEqual(clock.slept, [30e3]);
  await politeFetch("https://a.test/3", {}, { gate, fetchImpl: w.fetchImpl });
  await assert.rejects(politeFetch("https://a.test/2", {}, { gate, fetchImpl: w.fetchImpl }), (e) => e.code === "robots_wait");
});

test("every redirect hop is checked before it is asked", async () => {
  const w = web({
    "https://a.test/go": [301, "", { location: "https://b.test/private/x" }],
    "https://b.test/robots.txt": [200, "User-agent: *\nDisallow: /private/"],
  });
  const { gate } = gateOn(w);
  await assert.rejects(politeFetch("https://a.test/go", {}, { gate, fetchImpl: w.fetchImpl }), (e) => e.code === "robots");
  assert.equal(w.asked("/private/x"), 0);
});

test("fail open: a fault inside the check is logged once and the request goes out", async () => {
  const logs = [];
  const gate = createGate({ fetchImpl: web({}).fetchImpl, now: () => { throw new Error("boom"); }, log: (m) => logs.push(m) });
  await gate.before("https://a.test/1", UA);
  await gate.before("https://a.test/2", UA);
  assert.equal(logs.length, 1);
  assert.match(logs[0], /go out as before: boom/);
});

test("a robots.txt rule is never retried by the collectors", async () => {
  const w = web({ "https://a.test/robots.txt": [200, "User-agent: *\nDisallow: /"] });
  const real = globalThis.fetch; globalThis.fetch = w.fetchImpl; useGate(gateOn(w).gate);
  try {
    assert.match((await fetchFeed({ url: "https://a.test/feed" })).error, /disallows \/feed/);
    await assert.rejects(get("https://a.test/j", { delayMs: 1 }), (e) => e.code === "robots");
    const fails = [];
    assert.equal(await getSlow("https://a.test/k", { sleep: async () => {}, fail: (m) => fails.push(m) }), null);
    assert.equal(fails.length, 1);
    assert.deepEqual(await check("https://a.test/page"), { status: 0, code: "robots" });
    assert.deepEqual(w.calls, ["GET https://a.test/robots.txt"]);
  } finally { globalThis.fetch = real; useGate(null); }
});

test("a 401 or 403 is asked once: no retry, no second method, no second user-agent", async () => {
  for (const status of [401, 403]) {
    const w = web({ "https://a.test/x": [status, ""] });
    const real = globalThis.fetch; globalThis.fetch = w.fetchImpl; useGate(gateOn(w).gate);
    try {
      const one = async (fn) => { const n = w.asked("/x"); await fn(); assert.equal(w.asked("/x") - n, 1); };
      await one(() => fetchFeed({ url: "https://a.test/x" }));
      await one(() => check("https://a.test/x"));
      await one(() => assert.rejects(get("https://a.test/x", { delayMs: 1, key: `k${status}` })));
      await one(() => getSlow("https://a.test/x", { sleep: async () => {} }));
      assert.ok(w.calls.filter((c) => c.endsWith("/x")).some((c) => c.startsWith("HEAD")));
    } finally { globalThis.fetch = real; useGate(null); }
  }
});

test("getSlow: 60 then 120 seconds for a busy site, Retry-After when it is given, a long one ends the run", async () => {
  const run = async (answer) => {
    const w = web({ "https://a.test/x": answer }), slept = [];
    const real = globalThis.fetch; globalThis.fetch = w.fetchImpl; useGate(gateOn(w).gate);
    try { await getSlow("https://a.test/x", { sleep: async (ms) => { slept.push(ms); } }); }
    finally { globalThis.fetch = real; useGate(null); }
    return { slept, n: w.asked("/x") };
  };
  assert.deepEqual(await run([500, ""]), { slept: [60000, 120000], n: 3 });
  assert.deepEqual(await run([503, "", { "retry-after": "3600" }]), { slept: [], n: 1 });
});

test("status.json: exclusions are kept per host, leave when read again, and do not churn", () => {
  const stats = (excluded, hosts, soft = []) => ({ hosts: new Set(hosts), excluded: new Map(excluded), unenforced: new Map(soft), waiting: new Map() });
  const b = statusBlock(undefined, "collect", stats([], ["c.test"], [["c.test", "robots.txt refused, not enforced: c.test answers 403"]]), 1, "2026-12-25");
  assert.deepEqual([b.excluded_hosts, b.refused_not_enforced_hosts], [0, 1]);
  assert.match(robotsProblems(b)[0].text, /0 excluded; 1 robots\.txt refused, not enforced \(c\.test\)/);
  const flipped = statusBlock(b, "collect", stats([["c.test", "c.test refuses automated readers"]], ["c.test"]), 1, "2026-12-26");
  assert.deepEqual([flipped.excluded_hosts, flipped.refused_not_enforced_hosts], [1, 0]);
  const a = statusBlock(undefined, "collect", stats([["a.test", "robots.txt disallows /f on a.test"]], ["a.test", "b.test"]), 2, "2026-12-25");
  assert.equal(a.excluded_hosts, 1);
  assert.equal(statusBlock(a, "collect", stats([["a.test", "robots.txt disallows /f on a.test"]], ["a.test"]), 2, "2026-12-25"), null);
  assert.equal(statusBlock(a, "grid", stats([], ["a.test"]), 2, "2026-12-25"), null);         // another job's entry stays
  assert.equal(statusBlock(a, "collect", stats([], ["a.test"]), 2, "2026-12-26").excluded_hosts, 0);
  const [p] = robotsProblems(a);
  assert.equal(p.level, "info");
  assert.match(p.text, /of 2 host\(s\) on file: 1 excluded \(a\.test\); 0 robots\.txt refused, not enforced/);
  assert.deepEqual(robotsProblems(undefined), []);
});

test("the workflows that run collectors carry the cache", () => {
  for (const wf of ["collect", "feeds", "cve", "cve-db", "linkcheck", "library"]) {
    const y = readFileSync(join(import.meta.dirname, "..", "..", ".github", "workflows", `${wf}.yml`), "utf8");
    assert.ok(y.includes("actions/cache/restore@v4") && y.includes("key: robots-v1-${{ hashFiles('cache/robots.json') }}"), wf);
  }
});
