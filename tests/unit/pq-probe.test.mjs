// Unit tests for the Post-quantum check's posture checks, Radar's answer and the page's rules, and the accuracy fixes of
// 2026-12-10 (post-quantum groups beyond X25519MLKEM768, SPF redirect and duplicates, CAA and DMARC inherited from a parent,
// MTA-STS policies that leave out a mail server, revoked and short-lived certificates, broken DNSSEC, redirect chains).
// The handshake test itself is Rust now (crates/pq-core, tested there and by services/pq-probe/tests/parity.mjs). node --test.
import { test } from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import net from "node:net";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import pq, { shape, pqGroup, DOH } from "../../workers/pq/src/index.mjs";
import { spfPolicy, spfEffective, caaOf, parents, stsMx, stsUncovered, dkimKey, certsOf, caaMismatch, mxHosts, dnssecState, httpChain, posture } from "../../workers/pq/src/posture.mjs";
const sb = { window: {} };
vm.runInNewContext(readFileSync(new URL("../../site/pq-lib.js", import.meta.url), "utf8"), sb);
// results come back as plain copies: objects made inside the sandbox have the sandbox's prototypes
const P = new Proxy(sb.window.CVPQ, { get: (t, k) => (typeof t[k] === "function" ? (...a) => { const v = t[k](...JSON.parse(JSON.stringify(a))); return v && typeof v === "object" ? JSON.parse(JSON.stringify(v)) : v; } : t[k]) });

// ---------- Radar's answer ----------
test("shape counts every post-quantum group, not only the one Radar's flag covers, and marks the Kyber draft", () => {
  const r = (kex, kexName, pqf = false) => shape("a.example.org", { success: true, result: { kex, kexName, pq: pqf, bugs: {} } });
  assert.equal(r(4587, "SecP256r1MLKEM768").pq, true);
  assert.equal(r(4589, "").kex, "SecP384r1MLKEM1024");
  const d = r(25497, "X25519Kyber768Draft00"); assert.equal(d.pq, true); assert.equal(d.draft, true);
  assert.equal(r(29, "X25519").pq, false); assert.equal(r(29, "X25519").draft, undefined);
  assert.deepEqual(pqGroup(4588, ""), { pq: true, draft: false });
});

// ---------- posture helpers ----------
test("spfPolicy and spfEffective: a bare all is +all, a redirect is followed, terms after all are ignored", async () => {
  assert.deepEqual(spfPolicy("v=spf1 include:_spf.google.com -all"), { all: "-all", redirect: "" });
  assert.deepEqual(spfPolicy("v=spf1 mx all"), { all: "+all", redirect: "" });
  assert.deepEqual(spfPolicy("v=spf1 redirect=_spf.Example.com"), { all: "", redirect: "_spf.example.com" });
  assert.deepEqual(spfPolicy("v=spf1 include:spf-all.example.net ~all"), { all: "~all", redirect: "" }, "an include named like all is not the all term");
  const txt = async (d) => (d === "_spf.example.com" ? ["v=spf1 ip4:192.0.2.0/24 -all"] : []);
  assert.deepEqual(await spfEffective("v=spf1 redirect=_spf.example.com", txt), { all: "-all", via: "_spf.example.com" });
  assert.equal((await spfEffective("v=spf1 redirect=missing.example.com", txt)).broken, true);
});

test("CAA: inherited from a parent, a forbid-all record, hex answers, and issuers CAA no longer allows", () => {
  assert.deepEqual(parents("a.b.example.co.uk"), ["b.example.co.uk", "example.co.uk", "co.uk"]);
  assert.deepEqual(parents("example.com"), []);
  assert.deepEqual(caaOf({ Answer: [{ type: 257, data: '0 issue ";"' }] }), { records: 1, issuers: [], forbids_all: true });
  assert.deepEqual(caaOf({ Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }, { type: 257, data: '0 iodef "mailto:x@example.com"' }] }), { records: 2, issuers: ["letsencrypt.org"], forbids_all: false });
  const hexAns = "\\# 9 00 05 69 73 73 75 65 3b";      // 0 issue ";"
  assert.equal(caaOf({ Answer: [{ type: 257, data: hexAns }] }).forbids_all, true);
  assert.deepEqual(caaMismatch(["letsencrypt.org"], [{ issuer: "Google Trust Services", caa: ["pki.goog"] }, { issuer: "Let's Encrypt", caa: ["letsencrypt.org"] }]), ["Google Trust Services"]);
});

test("MTA-STS mx patterns, MX hosts, DKIM revoked keys, DNSSEC states", () => {
  assert.deepEqual(stsMx("version: STSv1\nmode: enforce\nmx: mx1.example.com\nmx: *.mail.example.net\nmax_age: 86400\n"), ["mx1.example.com", "*.mail.example.net"]);
  assert.deepEqual(stsUncovered(["mx1.example.com", "a.mail.example.net", "b.c.mail.example.net", "mx2.example.com"], ["mx1.example.com", "*.mail.example.net"]), ["b.c.mail.example.net", "mx2.example.com"]);
  assert.deepEqual(mxHosts({ Answer: [{ type: 15, data: "10 MX1.Example.com." }, { type: 15, data: "0 ." }] }), ["mx1.example.com"]);
  assert.equal(dkimKey("v=DKIM1; k=rsa; p=MIIBIjAN"), true); assert.equal(dkimKey("v=DKIM1; p="), false);
  assert.equal(dnssecState({ Status: 0, AD: true }), true);
  assert.equal(dnssecState({ Status: 0, AD: false }), false);
  assert.equal(dnssecState({ Status: 2 }, { Status: 0 }), "bogus");
  assert.equal(dnssecState({ Status: 2 }, { Status: 2 }), null, "a resolver failure is not a DNSSEC verdict");
});

test("certsOf leaves out revoked certificates and precertificate twins, and records lifetime, keys and recent issuers", () => {
  const now = Date.parse("2026-12-10T00:00:00Z");
  const c = certsOf([
    { tbs_sha256: "a", not_before: "2026-12-07T00:00:00Z", not_after: "2026-12-13T00:00:00Z", pubkey: { type: "ecdsa", curve: "P-256" }, issuer: { friendly_name: "Let's Encrypt E7", caa_domains: ["letsencrypt.org"] } },
    { tbs_sha256: "a", not_before: "2026-12-07T00:00:00Z", not_after: "2026-12-13T00:00:00Z" },
    { tbs_sha256: "b", revoked: true, not_before: "2026-12-08T00:00:00Z", not_after: "2027-03-08T00:00:00Z", pubkey: { type: "rsa", bit_length: 1024 } },
  ], now);
  assert.equal(c.count, 1); assert.equal(c.newest_days, 6); assert.deepEqual(c.keys, ["ECDSA P-256"]);
  assert.deepEqual(c.recent_caa, [{ issuer: "Let's Encrypt E7", caa: ["letsencrypt.org"] }]);
});

test("httpChain follows http:// -> http://www -> https://www as a redirect to HTTPS", async () => {
  globalThis.fetch = async (u) => {
    const s = String(u);
    if (s === "http://acme.ca/") return new Response(null, { status: 301, headers: { location: "http://www.acme.ca/" } });
    if (s === "http://www.acme.ca/") return new Response(null, { status: 302, headers: { location: "https://www.acme.ca/" } });
    return new Response("plain", { status: 200 });
  };
  assert.deepEqual(await httpChain("acme.ca").then((x) => ({ https: x.https, hops: x.hops })), { https: true, hops: 2 });
  globalThis.fetch = async () => new Response("plain", { status: 200 });
  assert.equal((await httpChain("acme.ca")).https, false);
});

test("posture takes DMARC (with sp=) and CAA from the parent of a subdomain, and checks MTA-STS covers every MX", async () => {
  const ans = (name, type) => {
    if (type === "A") return { Status: 0, AD: false, Answer: [{ type: 1, data: "192.0.2.1" }] };
    if (type === "CAA" && name === "example.org") return { Status: 0, Answer: [{ type: 257, data: '0 issue "pki.goog"' }] };
    if (type === "MX") return { Status: 0, Answer: [{ type: 15, data: "10 mx1.shop.example.org." }, { type: 15, data: "20 backup.other.net." }] };
    if (name === "_dmarc.example.org") return { Status: 0, Answer: [{ type: 16, data: '"v=DMARC1; p=none; sp=reject; rua=mailto:d@example.org"' }] };
    if (name === "_mta-sts.shop.example.org") return { Status: 0, Answer: [{ type: 16, data: '"v=STSv1; id=1"' }] };
    if (name === "shop.example.org" && type === "TXT") return { Status: 0, Answer: [{ type: 16, data: '"v=spf1 -all"' }, { type: 16, data: '"v=spf1 mx -all"' }] };
    return { Status: 0, Answer: [] };
  };
  globalThis.fetch = async (u) => {
    const s = String(u);
    if (s.startsWith(DOH)) { const q = new URL(s); return new Response(JSON.stringify(ans(q.searchParams.get("name"), q.searchParams.get("type")))); }
    if (s.includes("mta-sts.txt")) return new Response("version: STSv1\nmode: enforce\nmx: mx1.shop.example.org\nmax_age: 86400\n");
    if (s.startsWith("https://api.certspotter.com/")) return new Response("[]");
    if (s.startsWith("https://hstspreload.org/")) return new Response('{"status":"unknown"}');
    return new Response("x", { status: 404 });
  };
  const p = await posture("shop.example.org");
  assert.deepEqual(p.caa, ["pki.goog"]); assert.equal(p.caa_at, "example.org");
  assert.equal(p.dmarc.p, "reject", "a subdomain gets the parent's sp="); assert.equal(p.dmarc_at, "example.org");
  assert.deepEqual(p.mta_sts_uncovered, ["backup.other.net"]);
  assert.equal(p.spf_multiple, true);
  const items = Object.fromEntries(P.posture(p).map((x) => [x.key, x]));
  assert.equal(items.spf.state, "bad"); assert.match(items.spf.text, /more than one SPF record/);
  assert.equal(items["mta-sts"].state, "bad"); assert.match(items["mta-sts"].text, /backup\.other\.net/);
  assert.match(items.dmarc.text, /inherited from example\.org/); assert.match(items.caa.text, /set on example\.org/);
});

// ---------- the page's rules ----------
test("grade: a name that answers without TLS 1.3, and a Kyber-draft-only name, count as not post-quantum", () => {
  const rows = [{ host: "acme.ca", port: 443, pq: true, issues: [] }, { host: "www.acme.ca", port: 443, error: "unreachable", reason: "tls" }];
  const g = P.grade("acme.ca", rows);
  assert.equal(g.answered, 2); assert.equal(g.letter, "C");
  assert.equal(P.grade("acme.ca", [{ host: "acme.ca", port: 443, pq: true, draft: true, issues: [] }]).letter, "F");
  assert.equal(P.label({ pq: true, draft: true }).text, "Draft only");
  assert.equal(P.grade("acme.ca", [{ host: "acme.ca", port: 443, error: "unreachable", reason: "timeout" }]).letter, "", "a timeout is still no answer");
});

test("checklist: short-lived certificates are on schedule, a 90-day one near its end is not, keys and broken DNSSEC", () => {
  const day = 864e5, iso = (t) => new Date(t).toISOString().replace(/\.\d+Z$/, "Z");
  const short = P.posture({ domain: "acme.ca", certs: { count: 2, newest_not_after: iso(Date.now() + 3 * day), newest_days: 6, issuers: [], keys: ["ECDSA P-256"] } });
  assert.equal(short.find((x) => x.key === "certs").state, "good");
  assert.equal(short.find((x) => x.key === "cert-keys").state, "info");
  const long = P.posture({ domain: "acme.ca", certs: { count: 1, newest_not_after: iso(Date.now() + 5 * day), newest_days: 90, issuers: [], keys: ["RSA 1024"] } });
  assert.equal(long.find((x) => x.key === "certs").state, "bad");
  assert.equal(long.find((x) => x.key === "cert-keys").state, "bad");
  const part = P.posture({ domain: "acme.ca", certs: { count: 900, newest_not_after: iso(Date.now() + 5 * day), newest_days: 90, complete: false, issuers: [] } });
  assert.equal(part.find((x) => x.key === "certs").state, "good", "an incomplete read never claims there is no replacement");
  assert.equal(P.posture({ domain: "acme.ca", dnssec: "bogus" })[0].state, "bad");
  assert.equal(P.posture({ domain: "acme.ca", spf: { all: "+all" } })[0].state, "bad");
});

test("readiness plan: services by exposure, steps in order, deadlines, Mosca, fixes and the CBOM", () => {
  const rows = [{ host: "acme.ca", port: 443, pq: true, kex: "X25519MLKEM768" }, { host: "vpn.acme.ca", port: 443, pq: false, kex: "X25519" },
    { host: "acme.ca", port: 22, pq: false, kex: "curve25519-sha256" }, { host: "mail.acme.ca", port: 587, pq: true, kex: "X25519MLKEM768", by: "probe", note: "x" },
    { host: "www.acme.ca", port: 443, error: "unreachable", reason: "tls" }, { host: "mail.acme.ca", port: 110, error: "unreachable", reason: "plain" }];
  const svc = P.services(rows);
  assert.deepEqual(svc.map((x) => x.key), ["remote", "ssh", "mail", "web"]);
  assert.deepEqual(svc.find((x) => x.key === "mail").gaps, ["mail.acme.ca:110"]);
  const probe = { tls: { tls: "1.3", chosen: "X25519", chosen_pq: false, supports: "X25519MLKEM768", supports_pq: true, groups: ["X25519MLKEM768"], mlkem1024: false } };
  const plan = P.plan("acme.ca", rows, probe, { server: "nginx/1.25.3", mx: true, certs: { newest_days: 199 } }, "nss");
  const titles = plan.steps.map((x) => x.title);
  assert.equal(titles[0], "Turn on TLS 1.3");
  assert.ok(titles.indexOf("Make remote access (VPN) post-quantum") > 0);
  assert.ok(!titles.includes("Make websites post-quantum"), "a TLS 1.2-only name is only in the TLS 1.3 step");
  assert.ok(titles.includes("Add ML-KEM-1024")); assert.ok(titles.includes("Prefer the post-quantum group on acme.ca"));
  assert.ok(titles.includes("Automate certificate renewal"));
  assert.match(plan.steps.find((x) => x.title === "Make SSH post-quantum").text, /OpenSSH 9\.0/);
  assert.match(plan.steps.find((x) => x.title === "Make remote access (VPN) post-quantum").text, /VPN vendor/, "the main site's nginx says nothing about the VPN");
  const own = P.plan("acme.ca", [{ host: "acme.ca", port: 443, pq: false, kex: "X25519" }], null, { server: "nginx/1.25.3" }, "ca");
  assert.match(own.steps.find((x) => x.title === "Make websites post-quantum").text, /ssl_ecdh_curve/, "the main site gets the advice for its own software");
  assert.ok(!P.plan("acme.ca", rows, probe, {}, "ca").steps.some((x) => x.title === "Add ML-KEM-1024"), "only where the rules require it");
  assert.match(plan.summary, /^2 of 6 tested services/);
  assert.equal(P.fixFor("cloudflare", { provider: "Cloudflare" }).who, "Cloudflare");
  assert.match(P.fixFor("Microsoft-IIS/10.0", null).text, /KB5099536/);
  const d = P.deadlines("ca", Date.parse("2026-12-10T00:00:00Z"));
  assert.deepEqual(d.map((x) => x.date), ["2026-04-30", "2031-12-31", "2035-12-31"]); assert.equal(d[0].past, true);
  const m = P.mosca(10, 3, 2026);
  assert.equal(m.exposed_until, 2039); assert.deepEqual(m.scenarios.map((x) => x.at_risk), [true, false]);
  const bom = P.cbom("acme.ca", rows, { tls: { groups: ["X25519MLKEM768", "SecP384r1MLKEM1024"] } }, { certs: { keys: ["RSA 2048"] } }, "123e4567-e89b-12d3-a456-426614174000", "2026-12-10T19:00:00Z");
  assert.equal(bom.bomFormat, "CycloneDX"); assert.equal(bom.specVersion, "1.6"); assert.match(bom.serialNumber, /^urn:uuid:[0-9a-f-]{36}$/);
  const byRef = Object.fromEntries(bom.components.map((c) => [c["bom-ref"], c]));
  assert.equal(byRef["crypto/algorithm/SecP384r1MLKEM1024"].cryptoProperties.algorithmProperties.nistQuantumSecurityLevel, 5);
  assert.equal(byRef["crypto/algorithm/X25519"].cryptoProperties.algorithmProperties.primitive, "key-agree");
  assert.deepEqual(byRef["crypto/protocol/tls@vpn.acme.ca:443"].cryptoProperties.protocolProperties, { type: "tls", version: "1.3", cryptoRefArray: ["crypto/algorithm/X25519"] });
  assert.equal(byRef["crypto/protocol/ssh@acme.ca:22"].cryptoProperties.protocolProperties.type, "ssh");
  assert.equal(byRef["crypto/algorithm/certificate-key-RSA-2048"].name, "RSA-2048");
  assert.ok(!bom.components.some((c) => /:110$/.test(c.name)), "a port with no TLS at all is not a crypto asset");
  const VALID_PRIM = ["drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash", "pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "other", "unknown"];
  const VALID_FN = ["generate", "keygen", "encrypt", "decrypt", "digest", "tag", "keyderive", "sign", "verify", "encapsulate", "decapsulate", "other", "unknown"];
  for (const c of bom.components) {
    const ap = c.cryptoProperties.algorithmProperties;
    if (!ap) continue;
    assert.ok(VALID_PRIM.includes(ap.primitive), c.name); assert.ok(ap.cryptoFunctions.every((f) => VALID_FN.includes(f)), c.name);
    for (const k of Object.keys(ap)) assert.ok(["primitive", "parameterSetIdentifier", "curve", "cryptoFunctions", "classicalSecurityLevel", "nistQuantumSecurityLevel"].includes(k), k);
  }
});

test("STARTTLS rows: answers, no STARTTLS at all, TLS 1.2 only", () => {
  assert.equal(P.starttlsRow("mail.acme.ca", 587, { tls: { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, groups: ["X25519MLKEM768"] } }).pq, true);
  const plain = P.starttlsRow("mail.acme.ca", 110, { error: "no-starttls" });
  assert.equal(plain.reason, "plain"); assert.equal(P.label(plain).text, "No encryption");
  assert.equal(P.starttlsRow("mail.acme.ca", 143, { tls: { tls: "1.2" } }).reason, "tls");
  assert.equal(P.starttlsRow("mail.acme.ca", 143, { error: "connect" }), null);
  const vpn = P.extraPorts("acme.ca", [{ host: "vpn.acme.ca", port: 443, pq: false }, { host: "acme.ca", port: 443, pq: true }]);
  assert.ok(vpn.some((x) => x.host === "vpn.acme.ca" && x.port === 10443));
});

test("probeNote and sshRow explain CyberView's own handshake test in one line", () => {
  assert.match(P.probeNote({ tls: { tls: "1.3", chosen: "X25519", chosen_pq: false, supports: "X25519MLKEM768", supports_pq: true } }), /supports X25519MLKEM768 but picked X25519/);
  assert.match(P.probeNote({ tls: { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, supports: "X25519MLKEM768", supports_pq: true } }), /picks X25519MLKEM768/);
  assert.match(P.probeNote({ tls: { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, groups: ["X25519MLKEM768", "SecP384r1MLKEM1024"], mlkem1024: true } }), /2 post-quantum groups.*includes ML-KEM-1024/);
  assert.match(P.probeNote({ tls: { tls: "1.2", supports_pq: false } }), /TLS 1\.2/);
  assert.match(P.probeNote({ error: "blocked" }), /Cloudflare/);
  assert.equal(P.probeNote(null), "");
  const r = P.sshRow("acme.ca", { ssh: { software: "OpenSSH_9.6", pq: ["sntrup761x25519-sha512"], first: "sntrup761x25519-sha512" } });
  assert.equal(r.pq, true); assert.equal(r.port, 22); assert.equal(r.kex, "sntrup761x25519-sha512");
  assert.equal(P.sshRow("acme.ca", { ssh: { software: "OpenSSH_8.2", pq: [], first: "curve25519-sha256" } }).pq, false);
  assert.equal(P.sshRow("acme.ca", { error: "connect" }), null);
});

test("two engines: agreement, a server that prefers classical, one that takes the browser's classical share, mixed back ends", () => {
  const r = (pq, own) => ({ host: "acme.ca", port: 443, pq, own });
  assert.equal(P.consensus(r(true, { tls: "1.3", chosen_pq: true, supports_pq: true })).state, "agree");
  assert.equal(P.consensus(r(false, { tls: "1.3", chosen: "X25519", chosen_pq: false, supports_pq: false })).state, "agree");
  assert.equal(P.consensus(r(false, { tls: "1.3", chosen: "X25519", chosen_pq: false, supports: "X25519MLKEM768", supports_pq: true })).state, "prefers-classical");
  const share = P.consensus(r(false, { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, supports_pq: true }));
  assert.equal(share.state, "disagree"); assert.match(share.text, /key share/);
  assert.match(P.consensus(r(true, { tls: "1.3", chosen: "X25519", supports_pq: false })).text, /load balancer/);
  assert.equal(P.consensus(r(true, { error: "blocked" })).state, "single");
  assert.equal(P.consensus({ host: "a.ca", port: 22, pq: true, by: "ssh" }), null);
  assert.deepEqual(P.consensusCount([r(true, { tls: "1.3", chosen_pq: true }), r(true, { error: "blocked" }), r(true, { tls: "1.3", supports_pq: false })]), { agree: 1, differ: 1, single: 1, checked: 3 });
});

test("who gets post-quantum: browsers follow the browser-like reading, Go also has SecP256r1MLKEM768, Schannel is off by default", () => {
  const byName = (list) => Object.fromEntries(list.map((c) => [c.name.split(/[ ,]/)[0], c.result]));
  const p256 = byName(P.clients({ pq: false, issues: [] }, { tls: "1.3", chosen: "X25519", chosen_pq: false, groups: ["SecP256r1MLKEM768"], supports_pq: true }));
  assert.equal(p256.Chrome, "classical"); assert.equal(p256.Go, "classical", "Go also prefers what the server picks"); assert.equal(p256.Windows, "classical");
  const full = byName(P.clients({ pq: true, issues: [] }, { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, groups: ["X25519MLKEM768", "SecP256r1MLKEM768"] }));
  assert.equal(full.Chrome, "pq"); assert.equal(full.Firefox, "pq"); assert.equal(full.Go, "pq"); assert.equal(full.Java, "pq");
  const apple = P.clients({ pq: true, issues: ["splitClientHello"] }, null).find((c) => /Safari/.test(c.name));
  assert.match(apple.why, /iOS 26/);
  assert.ok(P.clients(null, { tls: "1.2" }).every((c) => c.result === "classical"));
});

test("served certificate in the checklist, the plan and the CBOM; ML-DSA and SLH-DSA OIDs are post-quantum", () => {
  const leaf = { subject: "acme.ca", issuer: "R13", key: "EC", curve: "P-256", sig: "sha256WithRSAEncryption", not_before: "2026-12-01T00:00:00Z", not_after: "2099-01-01T00:00:00Z" };
  const inter = { subject: "R13", issuer: "ISRG Root X1", key: "RSA", key_bits: 2048, sig: "sha256WithRSAEncryption" };
  const p = { domain: "acme.ca", served: { tls12: true, chain: [leaf, inter] }, served_host: "acme.ca", certs: { count: 2, newest_not_after: "2099-01-01T00:00:00Z", newest_days: 90, keys: ["ECDSA P-256"], issuers: [] } };
  const items = Object.fromEntries(P.posture(p).map((x) => [x.key, x]));
  assert.equal(items["served-cert"].state, "good"); assert.match(items["served-cert"].text, /ECDSA P-256 key, signed with sha256WithRSAEncryption by R13/);
  assert.equal(items["cert-keys"], undefined, "the served chain replaces the log-based key line");
  assert.equal(items.tls12.state, "info");
  const weak = P.posture({ domain: "acme.ca", served: { tls12: true, chain: [{ ...leaf, key: "RSA", key_bits: 1024, curve: undefined }] } }).find((x) => x.key === "served-cert");
  assert.equal(weak.state, "bad");
  const sha1 = P.posture({ domain: "acme.ca", served: { tls12: true, chain: [{ ...leaf, sig: "sha1WithRSAEncryption" }, inter] } }).find((x) => x.key === "served-cert");
  assert.equal(sha1.state, "bad");
  const plan = P.plan("acme.ca", [], null, p, "ca");
  assert.match(plan.steps.find((x) => x.title === "Plan for post-quantum certificates").text, /^Your certificate uses ECDSA P-256/);
  const bom = P.cbom("acme.ca", [], null, p, "123e4567-e89b-12d3-a456-426614174000", "2026-12-10T19:00:00Z");
  const certs2 = bom.components.filter((c) => c.cryptoProperties.assetType === "certificate");
  assert.equal(certs2.length, 2);
  assert.equal(certs2[0].cryptoProperties.certificateProperties.signatureAlgorithmRef, "crypto/algorithm/sha256WithRSAEncryption");
  assert.equal(bom.components.find((c) => c["bom-ref"] === "crypto/algorithm/sha256WithRSAEncryption").cryptoProperties.algorithmProperties.primitive, "signature");
});


test("scorecard: four areas out of 100, unmeasured areas left out of the mean", () => {
  const rows = [{ host: "acme.ca", port: 443, pq: true, own: { tls: "1.3", chosen_pq: true } }, { host: "vpn.acme.ca", port: 443, pq: false, own: { tls: "1.3", supports_pq: false } }];
  const probe = { tls: { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, groups: ["X25519MLKEM768"], mlkem1024: false } };
  const sc = P.scorecard("acme.ca", rows, probe, { certs: { newest_days: 90 } }, "ca");
  const by = Object.fromEntries(sc.parts.map((x) => [x.key, x.score]));
  assert.equal(by.exposure, 25, "website 1 x1 post-quantum, VPN 1 x3 not: 1 of 4");
  assert.equal(by.config, 100); assert.equal(by.agility, 100); assert.equal(by.rules, 0);
  assert.equal(sc.overall, Math.round((25 + 100 + 100 + 0) / 4));
  const nss = P.scorecard("acme.ca", [rows[0]], probe, {}, "nss");
  assert.equal(Object.fromEntries(nss.parts.map((x) => [x.key, x.score])).rules, 50, "all services post-quantum, but no ML-KEM-1024");
  assert.equal(Object.fromEntries(nss.parts.map((x) => [x.key, x.score])).agility, null);
  assert.equal(P.scorecard("acme.ca", [], null, {}, "ca").overall, null);
});

test("benchmark: share of tracked organizations post-quantum, by group, and whether the domain is tracked", () => {
  const tracker = { updated_at: "2026-12-07T00:00:00Z", groups: [{ name: "Banks", hosts: [{ host: "bank-a.com" }, { host: "bank-b.com" }] }, { name: "Governments", hosts: [{ host: "www.canada.ca" }, { host: "gov.uk" }] }],
    results: { "bank-a.com": { pq: true }, "bank-b.com": { pq: false }, "www.canada.ca": { pq: true }, "gov.uk": { error: "unreachable" } } };
  const bm = P.benchmark(tracker, "canada.ca");
  assert.deepEqual(bm.overall, { pq: 2, tested: 3 }); assert.equal(bm.mine, "Governments");
  assert.deepEqual(bm.groups.map((g) => [g.name, g.pq, g.tested]), [["Banks", 1, 2], ["Governments", 1, 1]]);
  assert.equal(P.benchmark(null, "x.com"), null); assert.equal(P.benchmark({ groups: [], results: {} }, "x.com"), null);
});
