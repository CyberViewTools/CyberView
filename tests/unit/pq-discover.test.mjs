// Unit tests for the Post-quantum check's certificate-log discovery (workers/pq/src/discover.mjs), the domain security
// facts (workers/pq/src/posture.mjs) and the Worker routes for them. node --test; fetch stubbed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { namesIn, rank, discover, CERTSPOTTER, CRTSH, MAX_NAMES } from "../../workers/pq/src/discover.mjs";
import { txts, caaIssuers, hsts, posture, DOH } from "../../workers/pq/src/posture.mjs";
import { reasonOf } from "../../workers/pq/src/index.mjs";
import router from "../../workers/router.mjs";

test("namesIn takes names under the domain from any log text, wildcards and all, and counts them", () => {
  const text = '[{"dns_names":["*.shop.acme.ca","api.acme.ca","acme.ca","www.acme.ca"]},{"name_value":"api.acme.ca\\nmail.acme.ca"},' +
    '{"common_name":"notacme.ca"},{"x":"evil-acme.ca.attacker.net"},{"y":"deep.a.b.acme.ca"}]';
  const n = namesIn(text, "acme.ca");
  assert.deepEqual([...n.entries()].sort(), [["api.acme.ca", 2], ["deep.a.b.acme.ca", 1], ["mail.acme.ca", 1], ["shop.acme.ca", 1]]);
  assert.equal(namesIn('"x.acme.ca.evil.com"', "acme.ca").size, 0, "a name that only starts with the domain is not under it");
  assert.equal(namesIn("half a resp", "acme.ca").size, 0);
});

test("rank: fewest labels first, then most certified, then shortest", () => {
  const order = rank(new Map([["a.b.acme.ca", 9], ["zz.acme.ca", 1], ["shop.acme.ca", 4], ["api.acme.ca", 4]]), "acme.ca");
  assert.deepEqual(order, ["api.acme.ca", "shop.acme.ca", "zz.acme.ca", "a.b.acme.ca"]);
});

test("discover merges both logs, keeps only names in DNS, and caps the list", async () => {
  const many = Array.from({ length: 60 }, (_, i) => `"n${i}.acme.ca"`).join(",");
  globalThis.fetch = async (u) => {
    const s = String(u);
    if (s.startsWith(CERTSPOTTER)) { assert.match(s, /domain=acme\.ca/); return new Response(`[{"dns_names":["api.acme.ca","gone.acme.ca",${many}]}]`); }
    if (s.startsWith(CRTSH)) { assert.match(s, /q=%25\.acme\.ca/); return new Response('[{"name_value":"api.acme.ca\\nshop.acme.ca"}]'); }
    throw new Error("unexpected " + s);
  };
  const out = await discover("acme.ca", async (h) => h !== "gone.acme.ca");
  assert.equal(out.domain, "acme.ca");
  assert.equal(out.source, "Cert Spotter and crt.sh");
  assert.equal(out.names[0], "api.acme.ca", "certified most often comes first");
  assert.ok(!out.names.includes("gone.acme.ca"));
  assert.equal(out.names.length, MAX_NAMES);
  globalThis.fetch = async () => new Response("busy", { status: 503 });
  assert.deepEqual(await discover("acme.ca", async () => true), { domain: "acme.ca", names: [], found: 0, source: "",
    internal: { found: 0, checked: 0, public_dns: 0, examples: [] }, takeover: null });
});

test("txts, caaIssuers and hsts read DNS and headers", () => {
  assert.deepEqual(txts({ Answer: [{ type: 16, data: '"v=spf1 include:_spf.example.net " "-all"' }, { type: 5, data: "x" }] }), ["v=spf1 include:_spf.example.net -all"]);
  assert.deepEqual(caaIssuers({ Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }, { type: 257, data: '0 issuewild "digicert.com"' }, { type: 257, data: '0 iodef "mailto:x@acme.ca"' }] }), ["letsencrypt.org", "digicert.com"]);
  // generic form of 0 issue "pki.goog": flags 00, tag length 05, "issue", "pki.goog"
  const hex = "\\# 15 00 05 69 73 73 75 65 70 6b 69 2e 67 6f 6f 67";
  assert.deepEqual(caaIssuers({ Answer: [{ type: 257, data: hex }] }), ["pki.goog"]);
  assert.deepEqual(hsts("max-age=63072000; includeSubDomains; preload"), { max_age: 63072000, subdomains: true, preload: true });
  assert.equal(hsts(null), null);
});

test("posture gathers the public facts", async () => {
  const dnsAnswer = (name, type) => {
    if (type === "A") return { Status: 0, AD: true, Answer: [{ type: 1, data: "192.0.2.1" }] };
    if (type === "CAA") return { Status: 0, Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] };
    if (type === "MX") return { Status: 0, Answer: [{ type: 15, data: "10 mx.acme.ca." }] };
    if (name === "acme.ca") return { Status: 0, Answer: [{ type: 16, data: '"v=spf1 mx -all"' }] };
    if (name === "_dmarc.acme.ca") return { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=reject; rua=mailto:d@acme.ca"' }] };
    if (name === "google._domainkey.acme.ca") return { Status: 0, Answer: [{ type: 16, data: '"v=DKIM1; k=rsa; p=MIIB"' }] };
    if (name === "_mta-sts.acme.ca") return { Status: 0, Answer: [{ type: 16, data: '"v=STSv1; id=1"' }] };
    return { Status: 3 };
  };
  const sent = [];
  globalThis.fetch = async (u, init = {}) => {
    const s = String(u); sent.push({ s, init });
    if (s.startsWith(DOH)) { const q = new URL(s); return new Response(JSON.stringify(dnsAnswer(q.searchParams.get("name"), q.searchParams.get("type")))); }
    if (s === "http://acme.ca/") return new Response(null, { status: 301, headers: { location: "https://acme.ca/" } });
    if (s === "https://acme.ca/") return new Response("ok", { headers: { "strict-transport-security": "max-age=31536000" } });
    if (s === "https://mta-sts.acme.ca/.well-known/mta-sts.txt") return new Response("version: STSv1\nmode: enforce\nmx: mx.acme.ca\nmax_age: 86400\n");
    if (s.startsWith("https://hstspreload.org/")) return new Response('{"name":"acme.ca","status":"preloaded"}');
    if (s.startsWith("https://api.certspotter.com/")) return new Response('[{"not_after":"2099-01-01T00:00:00Z","issuer":{"friendly_name":"Let\'s Encrypt R11"}},{"not_after":"2001-01-01T00:00:00Z"}]');
    if (s.endsWith("/.well-known/security.txt")) return new Response("Contact: mailto:s@acme.ca\n", { headers: { "content-type": "text/plain" } });
    throw new Error(s);
  };
  const p = await posture("acme.ca");
  assert.deepEqual({ ...p, checked_at: "" }, { domain: "acme.ca", dnssec: true, caa: ["letsencrypt.org"], caa_at: null, caa_forbids_all: false, caa_mismatch: [], mx: true, mx_hosts: ["mx.acme.ca"], null_mx: false, spf: { all: "-all", via: null, broken: false }, spf_multiple: false, dmarc: { p: "reject", rua: true, pct: 100 }, dmarc_at: null, mta_sts_uncovered: [], redirect_hops: 1,
    server: null, edge: null, dnssec_algs: [], https_rr: null,
    security_txt_expires: null, security_txt_expired: null, spf_lookups: 1, dkim: ["google"], ns: { count: 0, providers: [] }, routing: null, routing_error: "no-token",
    mta_sts: true, mta_sts_mode: "enforce", ipv6: false, hsts_preload_list: "preloaded", certs: { count: 1, newest_not_after: "2099-01-01T00:00:00Z", newest_not_before: null, newest_days: null, soonest_not_after: "2099-01-01T00:00:00Z", issuers: ["Let's Encrypt R11"], keys: [], recent_caa: [], complete: true }, tls_rpt: false, https: true, redirect_https: true, hsts: { max_age: 31536000, subdomains: false, preload: false }, hsts_source: "cyberview", https_unreadable: false, https_status: 200, https_location: null, hsts_host: "acme.ca", security_txt: true, checked_at: "" });
  assert.ok(sent.every((x) => !JSON.stringify(x.init.headers || {}).includes("cookie")));
});

test("reasonOf turns Radar's error text into a short code and never passes the text on", () => {
  assert.equal(reasonOf({ success: false, errors: [{ message: "dial tcp: connection refused" }] }), "refused");
  assert.equal(reasonOf({ success: false, errors: [{ message: "i/o timeout" }] }), "timeout");
  assert.equal(reasonOf({ success: false, errors: [{ message: "remote error: tls: protocol version not supported" }] }), "tls");
  assert.equal(reasonOf({ success: false, errors: [{ message: "something else" }] }), "");
  assert.equal(reasonOf(null), "");
});

test("the routes: names and posture need only a public domain, and refuse anything else", async () => {
  globalThis.fetch = async () => new Response("[]");
  const env = {};
  const bad = await router.fetch(new Request("https://cyberview.tools/api/pq/names?domain=localhost"), env, { waitUntil() {} });
  assert.equal(bad.status, 400);
  const ok = await router.fetch(new Request("https://cyberview.tools/api/pq/names?domain=https://Acme.ca/"), env, { waitUntil() {} });
  assert.equal(ok.status, 200); assert.equal((await ok.json()).domain, "acme.ca");
  assert.match(ok.headers.get("cache-control"), /max-age=86400/);
});

test("looksInternal and rank: public names before internal-looking ones", async () => {
  const { looksInternal } = await import("../../workers/pq/src/discover.mjs");
  for (const h of ["udai.corp.acme.ca", "cc-gamma.iad.acme.ca", "dev2.acme.ca", "tes.integ.acme.ca", "staging-api.acme.ca", "aea-console-canary.aea.acme.ca", "aero-standard-njtesting.acme.ca", "vitesting001.acme.ca"])
    assert.equal(looksInternal(h, "acme.ca"), true, h);
  for (const h of ["shop.acme.ca", "developer.acme.ca", "music.acme.ca", "testimonials.acme.ca", "advertising-ai.acme.ca"])
    assert.equal(looksInternal(h, "acme.ca"), false, h);
  assert.deepEqual(rank(new Map([["dev.acme.ca", 50], ["a.b.shop.acme.ca", 1], ["shop.acme.ca", 2]]), "acme.ca"), ["shop.acme.ca", "a.b.shop.acme.ca", "dev.acme.ca"]);
});

test("discover reports internal-looking names with a public DNS address", async () => {
  globalThis.fetch = async (u) => String(u).startsWith(CERTSPOTTER)
    ? new Response('[{"dns_names":["shop.acme.ca","dev.acme.ca","jira.corp.acme.ca","old-staging.acme.ca"]}]') : new Response("busy", { status: 503 });
  const out = await discover("acme.ca", async (h) => h !== "old-staging.acme.ca");
  assert.equal(out.names[0], "shop.acme.ca");
  assert.deepEqual(out.internal, { found: 3, checked: 3, public_dns: 2, examples: ["dev.acme.ca", "jira.corp.acme.ca"] });
});

test("posture reads HSTS on the www site a bare domain redirects to", async () => {
  globalThis.fetch = async (u) => {
    const s = String(u);
    if (s.startsWith(DOH)) return new Response(JSON.stringify({ Status: 0 }));
    if (s === "https://acme.ca/") return new Response(null, { status: 301, headers: { location: "https://www.acme.ca/" } });
    if (s === "https://www.acme.ca/") return new Response("ok", { headers: { "strict-transport-security": "max-age=31536000; includeSubDomains" } });
    if (s === "http://acme.ca/") return new Response(null, { status: 301, headers: { location: "https://acme.ca/" } });
    return new Response("", { status: 404 });
  };
  const p = await posture("acme.ca");
  assert.deepEqual(p.hsts, { max_age: 31536000, subdomains: true, preload: false });
  assert.equal(p.hsts_host, "www.acme.ca");
  globalThis.fetch = async (u) => String(u) === "https://acme.ca/" ? new Response(null, { status: 301, headers: { location: "https://evil.example/" } }) : new Response(JSON.stringify({ Status: 0 }));
  assert.equal((await posture("acme.ca")).hsts, null, "never follows a redirect off the domain");
});

test("posture: a 525 from the checker's own fetch leaves HSTS and security.txt unknown", async () => {
  globalThis.fetch = async (u) => {
    const s = String(u);
    if (s.startsWith(DOH)) return new Response(JSON.stringify({ Status: 0 }));
    if (s === "http://acme.ca/") return new Response(null, { status: 301, headers: { location: "https://www.acme.ca/" } });
    return new Response("handshake failed", { status: 525 });
  };
  const p = await posture("acme.ca");
  assert.equal(p.https_unreadable, true); assert.equal(p.https, true); assert.equal(p.hsts, null); assert.equal(p.security_txt, null);
});

test("lastObject cuts the small scan and tests objects out of a huge Observatory answer", async () => {
  const { lastObject } = await import("../../workers/pq/src/posture.mjs");
  const hist = Array.from({ length: 5000 }, (_, i) => `{"id":${i},"scanned_at":"x","grade":"F","score":10}`).join(",");
  const text = `{"history":[${hist}],"scan":{"grade":"C","score":50,"scanned_at":"2026-12-06T03:05:00Z"},"tests":{"x":{"s":"a \\"}\\" b","n":{"m":1}}}}`;
  assert.deepEqual(lastObject(text, "scan"), { grade: "C", score: 50, scanned_at: "2026-12-06T03:05:00Z" });
  assert.deepEqual(lastObject(text, "tests"), { x: { s: 'a "}" b', n: { m: 1 } } });
  assert.equal(lastObject(text.slice(0, -5), "tests"), null, "a cut-off object is not guessed");
});

test("posture takes HSTS from Mozilla's Observatory when CyberView's own HTTPS request fails, and says so", async () => {
  const tests = { "strict-transport-security": { result: "hsts-not-implemented", max_age: null }, redirection: { pass: true, route: ["http://acme.ca/", "https://acme.ca/", "https://www.acme.ca/"], destination: "https://www.acme.ca/" },
    "x-frame-options": { pass: false, result: "x-frame-options-not-implemented" }, "content-security-policy": { pass: false, result: "csp-not-implemented" } };
  globalThis.fetch = async (u, init = {}) => {
    const s = String(u);
    if (s.startsWith(DOH)) return new Response(JSON.stringify({ Status: 0 }));
    if (s.includes("observatory-api") && s.includes("/scan?")) { assert.equal(init.method, "POST"); return new Response(JSON.stringify({ grade: "C", score: 50, scanned_at: "2026-12-06T03:05:26Z", error: null })); }
    if (s.includes("observatory-api") && s.includes("/analyze?")) return new Response(`{"history":[{"id":1}],"scan":{"grade":"C"},"tests":${JSON.stringify(tests)}}`);
    if (s === "http://acme.ca/") return new Response(null, { status: 301, headers: { location: "https://acme.ca/" } });
    return new Response("handshake failed", { status: 525 });
  };
  const { headersCheck } = await import("../../workers/pq/src/posture.mjs");
  const p = await posture("acme.ca");
  assert.equal(p.https_unreadable, true); assert.equal(p.hsts_source, null); assert.equal(p.observatory, undefined, "posture no longer waits for Mozilla");
  const h = (await headersCheck("acme.ca")).observatory;
  assert.equal(h.grade, "C"); assert.equal(h.scanned_at, "2026-12-06T03:05:26Z"); assert.equal(h.hsts, null);
  assert.deepEqual(h.headers.frame, { pass: false, result: "x-frame-options-not-implemented" });
  assert.deepEqual(h.route, ["http://acme.ca/", "https://acme.ca/", "https://www.acme.ca/"]);
  // Observatory down too: unknown stays unknown
  globalThis.fetch = async (u) => String(u).startsWith(DOH) ? new Response(JSON.stringify({ Status: 0 })) : new Response("x", { status: String(u).includes("observatory") ? 503 : 525 });
  const q = await headersCheck("acme.ca");
  assert.equal(q.observatory, null); assert.equal(q.observatory_error, "scan-http-503");
});

test("stsMode, dmarcOf and certsOf read the policy, the record and the certificate list", async () => {
  const { stsMode, dmarcOf, certsOf } = await import("../../workers/pq/src/posture.mjs");
  assert.equal(stsMode("version: STSv1\nmode: testing\n"), "testing"); assert.equal(stsMode("junk"), "");
  assert.deepEqual(dmarcOf("v=DMARC1; p=quarantine; pct=25"), { p: "quarantine", rua: false, pct: 25 });
  const c = certsOf([{ not_after: "2027-01-10T00:00:00Z", issuer: { name: "C=US, O=Amazon, CN=Amazon RSA 2048 M02<script>" } }, { not_after: "2026-12-20T00:00:00Z", issuer: { friendly_name: "DigiCert" } }], Date.parse("2026-12-06T00:00:00Z"));
  assert.equal(c.count, 2); assert.equal(c.soonest_not_after, "2026-12-20T00:00:00Z"); assert.equal(c.newest_not_after, "2027-01-10T00:00:00Z");
  assert.ok(c.issuers.every((x) => !/[<>]/.test(x)));
  assert.deepEqual(certsOf(null), { count: 0, newest_not_after: null, newest_not_before: null, newest_days: null, soonest_not_after: null, issuers: [], keys: [], recent_caa: [] });
});

test("takeover: a CNAME to a deleted cloud name is counted by service, never listed by host", async () => {
  const { danglers, takeoverService } = await import("../../workers/pq/src/discover.mjs");
  assert.equal(takeoverService("acme-old.azurewebsites.net."), "Azure App Service");
  assert.equal(takeoverService("acme.github.io"), "GitHub Pages");
  assert.equal(takeoverService("www.acme.ca"), "");
  const dnsq = async (n, t) => {
    if (t === "CNAME" && n === "old.acme.ca") return { Status: 0, Answer: [{ type: 5, data: "acme-old.azurewebsites.net." }] };
    if (t === "CNAME" && n === "live.acme.ca") return { Status: 0, Answer: [{ type: 5, data: "acme-live.herokuapp.com." }] };
    if (t === "A" && n === "acme-old.azurewebsites.net") return { Status: 3 };
    if (t === "A" && n === "acme-live.herokuapp.com") return { Status: 0, Answer: [{ type: 1, data: "192.0.2.9" }] };
    return { Status: 3 };
  };
  assert.deepEqual(await danglers(["old.acme.ca", "live.acme.ca", "gone.acme.ca"], dnsq), [{ host: "old.acme.ca", service: "Azure App Service" }]);
  globalThis.fetch = async (u) => String(u).startsWith(CERTSPOTTER) ? new Response('[{"dns_names":["old.acme.ca","shop.acme.ca"]}]') : new Response("x", { status: 503 });
  const out = await discover("acme.ca", async (h) => h === "shop.acme.ca", dnsq);
  assert.deepEqual(out.takeover, { checked: 1, dangling: 1, services: ["Azure App Service"] });
  assert.ok(!JSON.stringify(out.takeover).includes("old.acme.ca"), "the host name is not in the answer");
});

test("SPF lookups, name servers, security.txt expiry", async () => {
  const { spfTerms, spfLookups, nsOf, secTxt } = await import("../../workers/pq/src/posture.mjs");
  assert.deepEqual(spfTerms("v=spf1 ip4:1.2.3.4 include:_spf.a.com mx a:x.acme.ca redirect=_spf.b.com -all"), { lookups: 4, follow: ["_spf.a.com", "_spf.b.com"] });
  const zones = { "_spf.a.com": "v=spf1 include:x1.com include:x2.com include:x3.com -all", "x1.com": "v=spf1 include:y1.com include:y2.com include:y3.com -all",
    "x2.com": "v=spf1 a mx -all", "x3.com": "v=spf1 a mx ptr -all", "_spf.b.com": "v=spf1 -all" };
  const r = await spfLookups("v=spf1 include:_spf.a.com mx a redirect=_spf.b.com -all", async (d) => (zones[d] ? [zones[d]] : []));
  assert.ok(r.lookups > 10, String(r.lookups));
  assert.deepEqual(nsOf({ Answer: [{ type: 2, data: "ns-1.awsdns-12.org." }, { type: 2, data: "ns-2.awsdns-40.com." }, { type: 2, data: "pdns1.ultradns.net." }, { type: 2, data: "ns4.ultradns.co.uk." }] }), { count: 4, providers: ["awsdns.org", "awsdns.com", "ultradns.net", "ultradns.co.uk"] });
  assert.deepEqual(secTxt("Contact: mailto:s@acme.ca\nExpires: 2025-01-01T00:00:00Z\n", Date.parse("2026-12-06T00:00:00Z")), { contact: true, expires: "2025-01-01T00:00:00Z", expired: true });
});

test("routing reads the route and its RPKI status from Cloudflare Radar", async () => {
  const { routing } = await import("../../workers/pq/src/posture.mjs");
  globalThis.fetch = async (u, init = {}) => {
    const s = String(u);
    assert.equal(init.headers.authorization, "Bearer t0k");
    if (s.includes("/bgp/routes/pfx2as?prefix=192.0.2.1%2F32&longestPrefixMatch=true")) return new Response(JSON.stringify({ result: { prefix_origins: [{ origin: 64500, prefix: "192.0.2.0/24", rpki_validation: "VALID", peer_count: 900 }, { origin: 64501, prefix: "192.0.2.0/24", rpki_validation: "INVALID", peer_count: 3 }] } }));
    if (s.endsWith("/entities/asns/64500")) return new Response(JSON.stringify({ result: { asn: { asn: 64500, name: "EXAMPLE-NET<b>" } } }));
    return new Response("", { status: 404 });
  };
  assert.deepEqual(await routing("192.0.2.1", "t0k"), { ip: "192.0.2.1", asn: 64500, holder: "EXAMPLE-NETb", prefix: "192.0.2.0/24", rpki: "valid", source: "Cloudflare Radar" });
  assert.equal(await routing("192.0.2.1", ""), null);
});

test("observatory uses Mozilla's stored scan when under a day old, without asking for a new one", async () => {
  const { observatory, latestScan } = await import("../../workers/pq/src/posture.mjs");
  const text = '{"history":[{"id":1,"scanned_at":"2026-12-01T00:00:00Z","grade":"F","score":10},{"id":2,"scanned_at":"2026-12-06T04:00:00Z","grade":"C","score":50}],"tests":{"strict-transport-security":{"result":"hsts-implemented-max-age-at-least-six-months","max_age":63072000}}}';
  assert.deepEqual(latestScan(text), { id: 2, scanned_at: "2026-12-06T04:00:00Z", grade: "C", score: 50 });
  let posted = false;
  globalThis.fetch = async (u, init = {}) => { if (init.method === "POST") posted = true; return new Response(text); };
  const o = await observatory("acme.ca", Date.parse("2026-12-06T05:00:00Z"));
  assert.equal(posted, false); assert.equal(o.grade, "C"); assert.equal(o.hsts.max_age, 63072000);
});
