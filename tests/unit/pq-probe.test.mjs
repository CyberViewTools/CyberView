// Unit tests for the Post-quantum check's posture checks and Radar's answer, and the accuracy fixes of
// 2026-12-10 (post-quantum groups beyond X25519MLKEM768, SPF redirect and duplicates, CAA and DMARC inherited from a parent,
// MTA-STS policies that leave out a mail server, revoked and short-lived certificates, broken DNSSEC, redirect chains).
// The handshake test and the page's rules are Rust now (crates/pq-core: its tests, page_cases.jsonl with the answers the
// JavaScript gave, and services/pq-probe/tests/parity.mjs). node --test.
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
  // how the page words these facts (bad SPF, MTA-STS missing a server, inherited DMARC and CAA) is pinned in Rust:
  // crates/pq-core/tests/page_cases.jsonl holds this exact checklist, recorded from the JavaScript before the port
});
