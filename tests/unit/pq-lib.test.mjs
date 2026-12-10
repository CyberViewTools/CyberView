// Unit tests for the Post-quantum check app's rules (site/pq-lib.js): names and ports to test, the grade, the bulk list,
// the CSV and the share link. node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
const sb = { window: {} };
vm.runInNewContext(readFileSync(new URL("../../site/pq-lib.js", import.meta.url), "utf8"), sb);
// results come back as plain copies: objects made inside the sandbox have the sandbox's prototypes
const P = new Proxy(sb.window.CVPQ, { get: (t, k) => (typeof t[k] === "function" ? (...a) => { const v = t[k](...a); return v && typeof v === "object" ? JSON.parse(JSON.stringify(v)) : v; } : t[k]) });

test("clean and base take public names only, and drop a leading www", () => {
  assert.equal(P.clean("https://WWW.Acme.ca/x?y"), "www.acme.ca");
  assert.equal(P.base("https://WWW.Acme.ca/x"), "acme.ca");
  assert.equal(P.base("www.co"), "www.co", "www. is kept when nothing would be left but a top-level name");
  for (const bad of ["localhost", "10.0.0.1", "a.local", "user@acme.ca", "acme.ca:8443", "", "-x.com"]) assert.equal(P.clean(bad), "", bad);
});

test("names: the domain and www, plus the common subdomains when asked", () => {
  assert.deepEqual(P.names("www.acme.ca", false), ["acme.ca", "www.acme.ca"]);
  const all = P.names("acme.ca", true);
  assert.equal(all.length, 2 + P.SUBS.length);
  assert.ok(all.includes("mail.acme.ca") && all.includes("login.acme.ca"));
  assert.deepEqual(P.names("bad name", true), []);
});

test("extraPorts: web ports on names that exist, mail ports on mail. when it exists", () => {
  const rows = [{ host: "acme.ca", port: 443, pq: true }, { host: "www.acme.ca", port: 443, exists: false }, { host: "mail.acme.ca", port: 443, pq: false }];
  assert.deepEqual(P.extraPorts("acme.ca", rows), [{ host: "acme.ca", port: 8443 }, { host: "acme.ca", port: 853 }, { host: "mail.acme.ca", port: 993 }, { host: "mail.acme.ca", port: 995 }, { host: "mail.acme.ca", port: 465 }]);
});

test("grade: A, B, C, D, F and no grade", () => {
  const r = (host, pq, issues = []) => ({ host, port: 443, pq, issues });
  assert.equal(P.grade("acme.ca", [r("acme.ca", true), r("www.acme.ca", true)]).letter, "A");
  assert.equal(P.grade("acme.ca", [r("acme.ca", true), r("api.acme.ca", true, ["splitClientHello"])]).letter, "B");
  assert.equal(P.grade("acme.ca", [r("acme.ca", true), r("mail.acme.ca", false)]).letter, "C");
  assert.equal(P.grade("acme.ca", [r("acme.ca", false), r("app.acme.ca", true)]).letter, "D");
  assert.equal(P.grade("acme.ca", [r("acme.ca", false), r("www.acme.ca", false)]).letter, "F");
  assert.equal(P.grade("acme.ca", [{ host: "acme.ca", port: 443, error: "unreachable" }, { host: "www.acme.ca", port: 443, exists: false }]).letter, "");
  const www = P.grade("acme.ca", [{ host: "acme.ca", port: 443, error: "unreachable" }, r("www.acme.ca", true), r("mail.acme.ca", false)]);
  assert.equal(www.letter, "C", "www stands in for the main site when the bare domain does not answer");
  assert.match(P.summary("acme.ca", www), /main site of acme\.ca is post-quantum/);
  assert.match(P.summary("acme.ca", { letter: "" }), /No name on acme\.ca answered/);
});

test("parseList: cleans, de-duplicates, caps at 25 and names what it skipped", () => {
  const p = P.parseList("acme.ca\nwww.acme.ca, beta.org; 10.0.0.1 localhost");
  assert.deepEqual(p.domains, ["acme.ca", "beta.org"]);
  assert.deepEqual(p.bad, ["10.0.0.1", "localhost"]);
  const many = P.parseList(Array.from({ length: 30 }, (_, i) => `d${i}.com`).join("\n"));
  assert.equal(many.domains.length, 25); assert.equal(many.dropped, 5);
});

test("csv quotes every cell and neutralizes spreadsheet formulas", () => {
  const out = P.csv([{ domain: "acme.ca", grade: "A", mainPq: "Yes", mainKex: "=HYPERLINK(\"x\")", wwwPq: "No", wwwKex: "X25519", checkedAt: "t" }]);
  assert.equal(out.split("\r\n")[1], '"acme.ca","A","Yes","\'=HYPERLINK(""x"")","No","X25519","t"');
});

test("share link round trip", () => {
  const h = P.toHash("https://www.acme.ca/", true, false);
  assert.equal(h, "#d=acme.ca&s=1&p=0");
  assert.deepEqual(P.fromHash(h), { domain: "acme.ca", subs: true, ports: false });
  assert.equal(P.fromHash("#d=localhost"), null);
  assert.equal(P.fromHash("#d=%E0%A4%A"), null);
});

test("label says why a test failed, and retryable picks only failures worth a second try", () => {
  assert.equal(P.label({ exists: false }).text, "Not in DNS");
  assert.equal(P.label({ pq: true }).text, "Yes");
  assert.equal(P.label({ error: "unreachable", reason: "refused" }).text, "Port not open");
  assert.equal(P.label({ error: "unreachable", reason: "tls" }).cls, "no");
  assert.equal(P.label({ error: "unreachable", reason: "" }).text, "No TLS 1.3 answer");
  assert.equal(P.retryable({ error: "busy" }), true);
  assert.equal(P.retryable({ error: "unreachable", reason: "timeout" }), true);
  assert.equal(P.retryable({ error: "unreachable", reason: "refused" }), false);
  assert.equal(P.retryable({ pq: false }), false);
});

test("posture turns public facts into a plain checklist", () => {
  const items = P.posture({ domain: "acme.ca", dnssec: false, caa: [], mx: true, null_mx: false, spf: { all: "~all" }, dmarc: { p: "none" },
    mta_sts: false, tls_rpt: false, https: true, redirect_https: true, hsts: null, security_txt: false });
  const st = Object.fromEntries(items.map((x) => [x.key, x.state]));
  assert.deepEqual(st, { redirect: "good", hsts: "bad", dnssec: "warn", caa: "warn", spf: "warn", dmarc: "warn", "mta-sts": "warn", "tls-rpt": "info", "security-txt": "warn" });
  const good = P.posture({ domain: "acme.ca", dnssec: true, caa: ["letsencrypt.org"], mx: false, null_mx: true, spf: { all: "-all" }, dmarc: { p: "reject" },
    https: true, redirect_https: true, hsts: { max_age: 63072000, subdomains: true, preload: true }, security_txt: true, security_txt_expires: "2099-01-01T00:00:00Z", security_txt_expired: false });
  assert.ok(good.every((x) => x.state === "good" || x.state === "info"));
  assert.deepEqual(P.posture(null), []);
});

test("exposure: internal names in public certificate logs become one plain finding", () => {
  const bad = P.exposure({ domain: "acme.ca", internal: { found: 40, checked: 30, public_dns: 12, examples: ["dev.acme.ca", "x.evil.com", "jira.corp.acme.ca"] } });
  assert.equal(bad.state, "bad"); assert.match(bad.text, /^40 names that look internal/); assert.match(bad.text, /12 of the 30 checked have an address in public DNS/);
  assert.deepEqual(bad.names, ["dev.acme.ca", "jira.corp.acme.ca"], "only names under the domain are shown");
  assert.equal(P.exposure({ domain: "acme.ca", internal: { found: 3, checked: 3, public_dns: 0, examples: [] } }).state, "warn");
  assert.equal(P.exposure({ domain: "acme.ca", internal: { found: 0 } }).state, "good");
  assert.equal(P.exposure({ domain: "acme.ca", names: [] }), null);
  const h = P.posture({ domain: "acme.ca", https: true, hsts: { max_age: 31536000 }, hsts_host: "www.acme.ca" }).find((x) => x.key === "hsts");
  assert.match(h.text, /set on www\.acme\.ca, where acme\.ca sends visitors/);
});

test("posture: headers the checker could not read are unknown, not missing", () => {
  const items = P.posture({ domain: "acme.ca", https: true, https_unreadable: true, redirect_https: true, hsts: null, security_txt: null });
  const h = items.find((x) => x.key === "hsts");
  assert.equal(h.state, "info"); assert.match(h.text, /unknown, not missing/);
  assert.equal(items.find((x) => x.key === "security-txt"), undefined);
});

test("posture: Mozilla's answer is named with its scan time, and its grade is shown", () => {
  const items = P.posture({ domain: "acme.ca", https: true, https_unreadable: true, hsts_source: "observatory", hsts: null, hsts_host: "www.acme.ca",
    observatory: { grade: "C", score: 50, scanned_at: "2026-12-06T03:05:26Z", headers: { csp: { pass: false }, frame: { pass: false }, nosniff: { pass: true }, referrer: null } } });
  const h = items.find((x) => x.key === "hsts");
  assert.equal(h.state, "bad"); assert.match(h.text, /No HSTS header on www\.acme\.ca \(read by Mozilla's HTTP Observatory, scanned 2026-12-06 03:05 UTC/);
  const o = items.find((x) => x.key === "observatory");
  assert.equal(o.state, "warn"); assert.match(o.text, /^Grade C \(score 50\)/); assert.match(o.text, /Missing or weak: Content-Security-Policy, X-Frame-Options or frame-ancestors\./);
  assert.equal(P.posture({ domain: "acme.ca", observatory: { grade: "<b>" } }).find((x) => x.key === "observatory"), undefined);
});

test("posture: preload list, certificates, IPv6, MTA-STS mode and DMARC reporting", () => {
  const now = Date.now(), iso = (d) => new Date(now + d * 86400000).toISOString();
  const items = P.posture({ domain: "acme.ca", https: true, hsts: { max_age: 31536000 }, hsts_preload_list: "unknown", ipv6: false, mx: true, mta_sts: true, mta_sts_mode: "testing",
    dmarc: { p: "reject", rua: false, pct: 50 }, certs: { count: 3, soonest_not_after: iso(1), newest_not_after: iso(5), issuers: ["Let's Encrypt R11"] } });
  const st = Object.fromEntries(items.map((x) => [x.key, x]));
  assert.equal(st.preload.state, "info"); assert.match(st.preload.text, /not on the HTTPS-only list/);
  assert.equal(st.certs.state, "bad"); assert.match(st.certs.text, /expires in [45] days/);
  assert.equal(st.ipv6.state, "info");
  assert.equal(st["mta-sts"].state, "warn"); assert.match(st["mta-sts"].text, /testing mode/);
  assert.equal(st.dmarc.state, "warn"); assert.match(st.dmarc.text, /only 50% /); assert.match(st.dmarc.text, /No aggregate reports/);
  const ok = Object.fromEntries(P.posture({ domain: "acme.ca", https: true, hsts_preload_list: "preloaded", ipv6: true, mx: true, mta_sts: true, mta_sts_mode: "enforce",
    dmarc: { p: "reject", rua: true, pct: 100 }, certs: { count: 2, soonest_not_after: iso(0), newest_not_after: iso(60), issuers: [] } }).map((x) => [x.key, x.state]));
  for (const k of ["preload", "certs", "ipv6", "mta-sts", "dmarc"]) assert.equal(ok[k], "good", k);
  const o = P.posture({ domain: "acme.ca", observatory: { grade: "B", headers: { cookies: { pass: false } } } }).find((x) => x.key === "observatory");
  assert.match(o.text, /cookies sent without the Secure flag/);
});

test("posture: SPF size, DKIM, name servers, RPKI, expired security.txt; takeover by count only", () => {
  const st = Object.fromEntries(P.posture({ domain: "acme.ca", https: true, spf: { all: "-all" }, spf_lookups: 12, dkim: [], mx: true,
    ns: { count: 4, providers: ["awsdns.org", "awsdns.com"] }, routing: { asn: 16509, holder: "AMAZON-02", prefix: "192.0.2.0/24", rpki: "not-found" },
    security_txt: true, security_txt_expired: true, security_txt_expires: "2025-01-01T00:00:00Z" }).map((x) => [x.key, x]));
  assert.equal(st["spf-lookups"].state, "bad"); assert.equal(st.dkim.state, "info"); assert.equal(st.ns.state, "info");
  assert.equal(st.rpki.state, "warn"); assert.match(st.rpki.text, /AS16509 \(AMAZON-02\)/);
  assert.equal(st["security-txt"].state, "warn"); assert.match(st["security-txt"].text, /expired on 2025-01-01/);
  const ok = Object.fromEntries(P.posture({ domain: "acme.ca", spf: { all: "-all" }, spf_lookups: 3, dkim: ["selector1"], ns: { count: 4, providers: ["awsdns.org", "ultradns.net"] },
    routing: { asn: 13335, prefix: "104.16.0.0/13", rpki: "valid" } }).map((x) => [x.key, x.state]));
  assert.equal(ok["spf-lookups"], undefined); assert.equal(ok.dkim, "good"); assert.equal(ok.ns, "good"); assert.equal(ok.rpki, "good");
  const t = P.takeover({ domain: "acme.ca", takeover: { checked: 20, dangling: 2, services: ["Azure App Service"] } });
  assert.equal(t.state, "bad"); assert.match(t.text, /^2 names under acme\.ca point at names on Azure App Service that no longer exist\./);
  assert.equal(P.takeover({ domain: "acme.ca", takeover: { checked: 20, dangling: 0, services: [] } }).state, "good");
  assert.equal(P.takeover({ domain: "acme.ca", takeover: null }), null);
});

test("withHeaders: Mozilla's grade always, its HSTS only when CyberView was refused", () => {
  const h = { observatory: { grade: "C", hsts: { max_age: 47474747, subdomains: true, preload: true }, destination: "https://www.acme.ca/" } };
  const refused = P.withHeaders({ domain: "acme.ca", https: true, https_unreadable: true, hsts: null }, h);
  assert.equal(refused.hsts_source, "observatory"); assert.equal(refused.hsts_host, "www.acme.ca"); assert.equal(refused.hsts.max_age, 47474747);
  const read = P.withHeaders({ domain: "acme.ca", https: true, https_unreadable: false, hsts: null, hsts_source: "cyberview" }, h);
  assert.equal(read.hsts, null); assert.equal(read.hsts_source, "cyberview"); assert.equal(read.observatory.grade, "C");
  assert.deepEqual(P.withHeaders({ domain: "acme.ca" }, null), { domain: "acme.ca" });
});

test("withBrowser: a real browser's HSTS reading fills in what CyberView could not read", () => {
  const r = { browser: { on_domain: true, final_host: "www.acme.ca", scanned_at: "2026-12-06T07:00:00Z", headers: { "strict-transport-security": "max-age=47474747; includeSubDomains; preload" },
    tls: { protocol: "TLS 1.3", kex: "X25519MLKEM768", pq: true }, cookies: { insecure: 2 } } };
  const m = P.withBrowser({ domain: "acme.ca", https: true, https_unreadable: true, hsts: null, hsts_source: null }, r);
  assert.equal(m.hsts_source, "browser"); assert.equal(m.hsts.max_age, 47474747); assert.equal(m.hsts_host, "www.acme.ca");
  const items = Object.fromEntries(P.posture(m).map((x) => [x.key, x]));
  assert.equal(items.hsts.state, "good"); assert.match(items.hsts.text, /seen by a real browser through Cloudflare's URL Scanner, 2026-12-06 07:00 UTC/);
  assert.equal(items.browser.state, "bad"); assert.match(items.browser.text, /key exchange X25519MLKEM768 \(post-quantum\)/); assert.match(items.browser.text, /2 cookies are set without the Secure flag/);
  const own = P.withBrowser({ domain: "acme.ca", https: true, hsts: { max_age: 100 }, hsts_source: "cyberview" }, r);
  assert.equal(own.hsts.max_age, 100, "CyberView's own reading stays first");
  assert.equal(P.withBrowser({ domain: "acme.ca" }, { browser: { on_domain: false } }).browser, undefined, "a scan that left the domain is not used");
});

test("overall: one score from the post-quantum grade and the checklist, with what to fix first", () => {
  const items = [{ key: "dnssec", state: "warn", title: "DNSSEC", text: "d" }, { key: "takeover", state: "bad", title: "Subdomain takeover risk", text: "t" },
    { key: "spf", state: "good", title: "SPF", text: "s" }, { key: "ipv6", state: "info", title: "IPv6", text: "i" }, { key: "hsts", state: "warn", title: "HSTS", text: "h" }];
  const o = P.overall("D", items);
  assert.equal(o.score, Math.round(0.3 * 35 + 0.7 * (2 / 4) * 100)); assert.equal(o.letter, "F");
  assert.deepEqual(o.fixes.map((x) => x.title), ["Subdomain takeover risk", "Post-quantum key exchange", "HSTS"]);
  assert.equal(P.overall("A", [{ key: "spf", state: "good" }]).letter, "A");
  assert.deepEqual(P.overall("A", [{ key: "spf", state: "good" }]).fixes, []);
  assert.equal(P.overall("", []), null);
});

test("withBrowser: a challenge page changes nothing and says so", () => {
  const m = P.withBrowser({ domain: "acme.ca", https: true, https_unreadable: true, hsts: null }, { browser: { on_domain: true, challenged: true, status: 202, headers: {} } });
  assert.equal(m.hsts_source, undefined);
  const it = P.posture(m).find((x) => x.key === "browser");
  assert.equal(it.state, "info"); assert.match(it.text, /bot challenge \(HTTP 202\)/);
});

// ---- scorecard, clients and the probe note on a site CyberView's own test cannot reach (owner, 2026-12-10)
const cfRows = [
  { host: "acme.ca", port: 443, pq: true, kex: "X25519MLKEM768", issues: [], own: { error: "blocked" } },
  { host: "www.acme.ca", port: 443, pq: true, kex: "X25519MLKEM768", issues: [], own: { error: "blocked" } }
];
const cfFacts = { domain: "acme.ca", edge: { provider: "Cloudflare", by: "header" }, certs: { count: 2, newest_days: 90 } };

test("onCloudflare reads the edge header or the routing network", () => {
  assert.equal(P.onCloudflare(cfFacts), true);
  assert.equal(P.onCloudflare({ routing: { asn: 13335 } }), true);
  assert.equal(P.onCloudflare({ edge: { provider: "Akamai" }, routing: { asn: 20940 } }), false);
  assert.equal(P.onCloudflare(null), false);
});

test("configuration is not marked down for what CyberView's own test could not read", () => {
  const sc = P.scorecard("acme.ca", cfRows, { error: "connect" }, cfFacts, "ca");
  const conf = sc.parts.find((x) => x.key === "config");
  assert.equal(conf.score, 100, "Radar's both-shares reading counts for the preference; engine agreement is left out");
  assert.equal(conf.checks[0].ok, true);
  assert.match(conf.checks[0].note, /Radar/);
  assert.equal(conf.checks[2].ok, null);
  assert.match(conf.checks[2].note, /Cloudflare/);
  assert.equal(sc.overall, 100);
});

test("configuration still fails what was measured", () => {
  const rows = [{ host: "acme.ca", port: 443, pq: false, kex: "X25519", issues: [] }, { host: "mail.acme.ca", port: 443, exists: true, error: "unreachable", reason: "tls", issues: [] }];
  const conf = P.scorecard("acme.ca", rows, null, {}, "ca").parts.find((x) => x.key === "config");
  assert.equal(conf.checks[0].ok, false);
  assert.equal(conf.checks[1].ok, false);
  assert.equal(conf.score, 0);
  const own = P.scorecard("acme.ca", [{ host: "acme.ca", port: 443, pq: true, kex: "X25519MLKEM768", issues: [] }],
    { tls: { tls: "1.3", chosen: "X25519", chosen_pq: false, supports_pq: true, supports: "X25519MLKEM768", groups: ["X25519MLKEM768"] } }, {}, "ca").parts.find((x) => x.key === "config");
  assert.equal(own.checks[0].ok, false, "the own test's preference wins over Radar's when it could read it");
  assert.equal(own.score, 33, "preference 0 of 50, TLS 1.2 25 of 25, agreement not measured (no second reading on the row)");
});

test("rules leave ML-KEM-1024 out when it could not be read", () => {
  const rules = P.scorecard("acme.ca", cfRows, null, cfFacts, "au").parts.find((x) => x.key === "rules");
  assert.equal(rules.score, 100);
  assert.equal(rules.checks.find((k) => /1024/.test(k.label)).ok, null);
});

test("clients: without the own test, Radar's X25519MLKEM768 reading covers clients that offer it", () => {
  const out = P.clients(cfRows[0], null);
  assert.equal(out.find((c) => /curl/.test(c.name)).result, "pq");
  assert.equal(out.find((c) => /^Go/.test(c.name)).result, "pq");
  assert.equal(out.find((c) => /Windows/.test(c.name)).result, "classical");
  const classical = P.clients({ host: "acme.ca", port: 443, pq: false, kex: "X25519" }, null);
  assert.equal(classical.find((c) => /curl/.test(c.name)).result, "unknown", "a classical Radar answer cannot rule out groups it did not offer");
});

test("probe note explains a Cloudflare site instead of 'no usable answer'", () => {
  assert.match(P.probeNote({ error: "connect" }, true), /Cloudflare's network/);
  assert.match(P.probeNote({ error: "connect" }, false), /no usable answer/);
  assert.match(P.probeNote({ error: "blocked" }), /not counted against/);
});

test("mainRow prefers the domain, then www, and skips the own test's stand-in rows", () => {
  assert.equal(P.mainRow("acme.ca", cfRows).host, "acme.ca");
  assert.equal(P.mainRow("acme.ca", [cfRows[1]]).host, "www.acme.ca");
  assert.equal(P.mainRow("acme.ca", [{ host: "acme.ca", port: 443, pq: true, by: "probe" }]), null);
});

test("probe note says when the test ran from outside Cloudflare's network", () => {
  const t = { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, supports: "X25519MLKEM768", supports_pq: true, groups: ["X25519MLKEM768"] };
  assert.match(P.probeNote({ via: "outside", tls: t }), /outside Cloudflare's network\) agrees/);
  assert.doesNotMatch(P.probeNote({ tls: t }), /outside/);
});
