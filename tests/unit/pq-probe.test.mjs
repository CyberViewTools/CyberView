// Unit tests for CyberView's own handshake test (workers/pq/src/probe.mjs, route /api/pq/probe) and the accuracy fixes of
// 2026-12-10 (post-quantum groups beyond X25519MLKEM768, SPF redirect and duplicates, CAA and DMARC inherited from a parent,
// MTA-STS policies that leave out a mail server, revoked and short-lived certificates, broken DNSSEC, redirect chains).
// The TLS test runs against real local OpenSSL servers when this Node can make them (OpenSSL 3.5+ and the openssl tool),
// and is skipped otherwise. node --test.
import { test } from "node:test";
import assert from "node:assert/strict";
import tls from "node:tls";
import net from "node:net";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import vm from "node:vm";
import { clientHello, serverAnswer, tlsVerdict, tlsProbe, sshAnswer, sshVerdict, sshProbe, HRR_RANDOM, MIXED, starttlsOpener, smtpHasStarttls, certProbe, pqSig } from "../../workers/pq/src/probe.mjs";
import pq, { shape, pqGroup, setOpener, DOH } from "../../workers/pq/src/index.mjs";
import { spfPolicy, spfEffective, caaOf, parents, stsMx, stsUncovered, dkimKey, certsOf, caaMismatch, mxHosts, dnssecState, httpChain, posture } from "../../workers/pq/src/posture.mjs";
const sb = { window: {} };
vm.runInNewContext(readFileSync(new URL("../../site/pq-lib.js", import.meta.url), "utf8"), sb);
// results come back as plain copies: objects made inside the sandbox have the sandbox's prototypes
const P = new Proxy(sb.window.CVPQ, { get: (t, k) => (typeof t[k] === "function" ? (...a) => { const v = t[k](...JSON.parse(JSON.stringify(a))); return v && typeof v === "object" ? JSON.parse(JSON.stringify(v)) : v; } : t[k]) });

// ---------- TLS bytes ----------
const bytes = (hexs) => new Uint8Array(hexs.replace(/\s+/g, "").match(/../g).map((x) => parseInt(x, 16)));
const u16 = (n) => [(n >> 8) & 255, n & 255];
function serverHello({ hrr = false, version = 0x0304, group = 0x11ec, legacy = 0x0303 } = {}) {
  const random = hrr ? [...bytes(HRR_RANDOM)] : new Array(32).fill(7);
  const exts = [];
  if (version === 0x0304) exts.push(...u16(0x002b), 0, 2, ...u16(0x0304));
  if (group != null) exts.push(...u16(0x0033), 0, 2, ...u16(group));
  const body = [...u16(legacy), ...random, 0, ...u16(0x1301), 0, ...u16(exts.length), ...exts];
  const hs = [2, 0, ...u16(body.length), ...body];
  return new Uint8Array([22, 3, 3, ...u16(hs.length), ...hs]);
}

test("clientHello names the host, lists the groups asked about and offers no key share", () => {
  const ch = clientHello("example.com", [...MIXED], { tls12: true });
  assert.equal(ch[0], 22); assert.equal((ch[3] << 8) | ch[4], ch.length - 5, "record length");
  assert.equal(ch[5], 1, "a ClientHello");
  const h = Buffer.from(ch).toString("hex");
  assert.ok(h.includes(Buffer.from("example.com").toString("hex")));
  assert.ok(h.includes("00330002" + "0000"), "key_share with an empty list");
  assert.ok(h.includes("11ec001d0017"), "X25519MLKEM768 first, then X25519 and P-256");
  assert.ok(h.includes("002b000504" + "03040303"), "TLS 1.3 and 1.2");
  assert.ok(!Buffer.from(clientHello("example.com", [0x11ec])).toString("hex").includes("c02b"), "no TLS 1.2 suites unless asked");
});

test("serverAnswer reads a HelloRetryRequest, a TLS 1.2 ServerHello, an alert, and waits for more bytes", () => {
  assert.deepEqual(serverAnswer(serverHello({ hrr: true, group: 0x11ec })), { hrr: true, group: 0x11ec, version: "1.3" });
  assert.deepEqual(serverAnswer(serverHello({ version: 0x0303, group: null })), { hrr: false, version: "1.2", group: null });
  assert.deepEqual(serverAnswer(new Uint8Array([21, 3, 3, 0, 2, 2, 40])), { alert: 40 });
  const full = serverHello({ hrr: true, group: 0x001d });
  assert.deepEqual(serverAnswer(full.subarray(0, 20)), { need: true });
  assert.deepEqual(serverAnswer(new Uint8Array([72, 84, 84, 80, 47, 49])), { error: "not-tls" }, "an HTTP answer is not TLS");
});

test("tlsVerdict: chosen when offered both, supported only when asked alone, TLS 1.2 only, and the Kyber draft", () => {
  assert.deepEqual(tlsVerdict({ hrr: true, group: 0x11ec }, null), { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, supports: "X25519MLKEM768", supports_pq: true, draft_only: false,
    groups: ["X25519MLKEM768"], mlkem1024: false, pure_mlkem: false });
  const all = tlsVerdict({ hrr: true, group: 0x11ec }, { hrr: true, group: 0x11ed }, [{ hrr: true, group: 0x0202 }, { alert: 40 }]);
  assert.deepEqual(all.groups, ["X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]); assert.equal(all.mlkem1024, true); assert.equal(all.pure_mlkem, true);
  const pref = tlsVerdict({ hrr: true, group: 0x001d }, { hrr: true, group: 0x11eb });
  assert.equal(pref.chosen, "X25519"); assert.equal(pref.chosen_pq, false); assert.equal(pref.supports, "SecP256r1MLKEM768"); assert.equal(pref.supports_pq, true);
  assert.equal(tlsVerdict({ hrr: true, group: 0x001d }, { alert: 40 }).supports_pq, false);
  assert.equal(tlsVerdict({ hrr: false, version: "1.2" }, null).tls, "1.2");
  assert.equal(tlsVerdict({ hrr: true, group: 0x001d }, { hrr: true, group: 0x6399 }).draft_only, true);
  assert.equal(tlsVerdict({ alert: 40 }, { alert: 40 }).supports_pq, null, "two refusals prove nothing");
});

// a local server opener over node:net, the same shape as socketOpener()
const netOpener = (host, port) => new Promise((ok, no) => {
  const s = net.connect({ host: "127.0.0.1", port }), q = [];
  let wait = null, ended = false;
  const give = (v) => { if (wait) { const w = wait; wait = null; w(v); } else if (v) q.push(v); };
  s.on("data", (d) => give(new Uint8Array(d)));
  s.on("end", () => { ended = true; give(null); });
  s.on("error", (e) => { ended = true; give(null); no(e); });
  s.on("connect", () => ok({ write: (b) => new Promise((r) => s.write(b, r)), read: () => (q.length ? Promise.resolve(q.shift()) : ended ? Promise.resolve(null) : new Promise((r) => (wait = r))), close: () => s.destroy() }));
});

let certs = null, rsa = null;
try {
  const dir = mkdtempSync(join(tmpdir(), "pqprobe-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem"), "-days", "1", "-subj", "/CN=example.com"], { stdio: "ignore" });
  certs = { key: readFileSync(join(dir, "k.pem")), cert: readFileSync(join(dir, "c.pem")) };
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:3072", "-nodes", "-keyout", join(dir, "rk.pem"), "-out", join(dir, "rc.pem"), "-days", "30", "-subj", "/CN=rsa.example.com/O=Example"], { stdio: "ignore" });
  rsa = { key: readFileSync(join(dir, "rk.pem")), cert: readFileSync(join(dir, "rc.pem")) };
  tls.createServer({ ...certs, ecdhCurve: "X25519MLKEM768:X25519" }).close();
} catch { certs = null; }

test("tlsProbe against real OpenSSL servers: prefers, supports, classical only, TLS 1.2 only", { skip: certs ? false : "needs OpenSSL 3.5 and the openssl tool" }, async () => {
  const cases = [
    [{ ecdhCurve: "X25519MLKEM768:X25519" }, { tls: "1.3", chosen: "X25519MLKEM768", supports_pq: true }],
    [{ ecdhCurve: "X25519:X25519MLKEM768" }, { tls: "1.3", chosen: "X25519", supports: "X25519MLKEM768", supports_pq: true }],
    [{ ecdhCurve: "X25519:SecP256r1MLKEM768" }, { chosen: "X25519", supports: "SecP256r1MLKEM768", supports_pq: true }],
    [{ ecdhCurve: "X25519:P-256" }, { tls: "1.3", chosen: "X25519", supports_pq: false }],
    [{ ecdhCurve: "X25519", maxVersion: "TLSv1.2" }, { tls: "1.2", supports_pq: false }],
    [{ ecdhCurve: "X25519MLKEM768:SecP384r1MLKEM1024:MLKEM1024:X25519" }, { chosen: "X25519MLKEM768", mlkem1024: true, pure_mlkem: true }],
  ];
  for (const [opts, want] of cases) {
    const s = tls.createServer({ ...certs, ...opts });
    s.on("tlsClientError", () => {});
    await new Promise((r) => s.listen(0, "127.0.0.1", r));
    const v = await tlsProbe("example.com", s.address().port, netOpener);
    s.close();
    for (const [k, x] of Object.entries(want)) assert.equal(v[k], x, JSON.stringify(opts) + " " + k);
    if (/SecP384r1MLKEM1024/.test(opts.ecdhCurve) && /MLKEM1024:/.test(opts.ecdhCurve)) assert.deepEqual(v.groups, ["X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"], "every group, in the server's order");
  }
});

test("STARTTLS: SMTP, IMAP and POP3 greetings, then the same hellos over the upgraded connection", { skip: certs ? false : "needs OpenSSL 3.5 and the openssl tool" }, async () => {
  const scripts = {
    smtp: { greet: "220-mx.example.com ESMTP\r\n220 ready\r\n", on: (l, w) => (/^EHLO/i.test(l) ? w("250-mx.example.com\r\n250-SIZE 1000\r\n250 STARTTLS\r\n") : /^STARTTLS/i.test(l) ? (w("220 go ahead\r\n"), true) : w("500 no\r\n")) },
    imap: { greet: "* OK IMAP ready\r\n", on: (l, w) => (/^a1 STARTTLS/i.test(l) ? (w("a1 OK begin TLS\r\n"), true) : w("a1 BAD\r\n")) },
    pop3: { greet: "+OK POP3 ready\r\n", on: (l, w) => (/^STLS/i.test(l) ? (w("+OK begin TLS\r\n"), true) : w("-ERR\r\n")) },
  };
  for (const [proto, sc] of Object.entries(scripts)) {
    const srv = net.createServer((sock) => {
      let buf = "";
      sock.write(sc.greet);
      const onData = (d) => {
        buf += d.toString("latin1");
        let i;
        while ((i = buf.indexOf("\n")) >= 0) {
          const line = buf.slice(0, i).trim(); buf = buf.slice(i + 1);
          if (sc.on(line, (t) => { sock.write(t); }) === true) {
            sock.removeListener("data", onData);
            const t = new tls.TLSSocket(sock, { isServer: true, secureContext: tls.createSecureContext({ ...certs, ecdhCurve: "X25519:X25519MLKEM768" }) });
            t.on("error", () => {});
            return;
          }
        }
      };
      sock.on("data", onData); sock.on("error", () => {});
    });
    await new Promise((r) => srv.listen(0, "127.0.0.1", r));
    const v = await tlsProbe("mail.example.com", srv.address().port, starttlsOpener(netOpener, proto));
    srv.close();
    assert.equal(v.tls, "1.3", proto); assert.ok(v.groups.includes("X25519MLKEM768"), proto); assert.equal(v.supports_pq, true, proto);
  }
  // a server that does not offer STARTTLS
  const plain = net.createServer((sock) => { sock.write("220 hi\r\n"); sock.on("data", () => sock.write("250-x\r\n250 SIZE 1\r\n")); sock.on("error", () => {}); });
  await new Promise((r) => plain.listen(0, "127.0.0.1", r));
  assert.deepEqual(await tlsProbe("mail.example.com", plain.address().port, starttlsOpener(netOpener, "smtp")), { error: "no-starttls" });
  plain.close();
  assert.equal(smtpHasStarttls(["250-a", "250 STARTTLS"]), true); assert.equal(smtpHasStarttls(["250 SIZE 1"]), false);
});

// ---------- SSH ----------
function kexinit(kex, hostkeys = "ssh-ed25519,rsa-sha2-512") {
  const str = (s) => { const b = Buffer.from(s, "latin1"); return [...u16(0), ...u16(b.length), ...b]; };
  const payload = [20, ...new Array(16).fill(1), ...str(kex), ...str(hostkeys), ...["aes128-gcm@openssh.com", "aes128-gcm@openssh.com", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""].flatMap(str), 0, 0, 0, 0, 0];
  const pad = 8 - ((payload.length + 5) % 8) + 4;
  const len = 1 + payload.length + pad;
  return Buffer.from([...[(len >>> 24) & 255, (len >> 16) & 255, ...u16(len & 0xffff)], pad, ...payload, ...new Array(pad).fill(0)]);
}
const KEX10 = "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,curve25519-sha256,curve25519-sha256@libssh.org,ecdh-sha2-nistp256,ext-info-s,kex-strict-s-v00@openssh.com";

test("sshAnswer reads the identification line and the KEXINIT, after any lines before it", () => {
  const buf = Buffer.concat([Buffer.from("Welcome\r\nSSH-2.0-OpenSSH_10.0p2 Debian-7\r\n"), kexinit(KEX10)]);
  const a = sshAnswer(new Uint8Array(buf));
  assert.equal(a.banner, "OpenSSH_10.0p2 Debian-7");
  const v = sshVerdict(a);
  assert.deepEqual(v.pq, ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]);
  assert.equal(v.first, "mlkem768x25519-sha256"); assert.ok(!v.kex.includes("ext-info-s"));
  assert.equal(sshAnswer(new Uint8Array(buf.subarray(0, 50))).need, true);
  assert.equal(sshVerdict(sshAnswer(new Uint8Array(Buffer.concat([Buffer.from("SSH-2.0-OpenSSH_8.2\r\n"), kexinit("curve25519-sha256,diffie-hellman-group14-sha256")])))).pq.length, 0);
  assert.equal(sshAnswer(new Uint8Array(Buffer.from("HTTP/1.1 400 Bad\r\n".repeat(30)))).error, "no-banner");
});

test("sshProbe sends its identification only after the server's, and never more", async () => {
  const wrote = [];
  const chunks = [Buffer.from("SSH-2.0-OpenSSH_9.9\r\n"), kexinit(KEX10)];
  const open = async () => ({ write: async (b) => { wrote.push(Buffer.from(b).toString()); }, read: async () => (chunks.length ? new Uint8Array(chunks.shift()) : null), close() {} });
  const v = await sshProbe("example.com", open);
  assert.deepEqual(wrote, ["SSH-2.0-CyberView_pq_check\r\n"]);
  assert.equal(v.software, "OpenSSH_9.9"); assert.equal(v.pq[0], "mlkem768x25519-sha256");
  assert.deepEqual(await sshProbe("example.com", async () => { throw new Error("connections to Cloudflare IPs are prohibited"); }), { error: "blocked" });
});

// ---------- the route ----------
test("/api/pq/probe: listed ports and 22 only, a name with no address is not contacted, nothing of the visitor sent", async () => {
  const dohA = (status) => async (u) => new Response(JSON.stringify({ Status: status, Answer: status ? [] : [{ type: 1 }] }));
  let opened = [];
  setOpener(async (host, port) => { opened.push(host + ":" + port); return { write: async () => {}, read: async () => serverHello({ hrr: true, group: 0x11ec }), close() {} }; });
  // the server answers X25519MLKEM768 to everything, so the second (post-quantum-only, X25519MLKEM768 taken out) hello ends the test
  globalThis.fetch = dohA(0);
  const r = await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=Example.com&port=443", { headers: { cookie: "x=1" } }), {}, { waitUntil() {} });
  const b = await r.json();
  assert.equal(b.tls.chosen, "X25519MLKEM768"); assert.equal(b.error, null); assert.deepEqual(opened, ["example.com:443", "example.com:443"]);
  assert.equal((await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=example.com&port=3389"), {}, {})).status, 400);
  assert.equal((await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=10.0.0.1"), {}, {})).status, 400);
  opened = []; globalThis.fetch = dohA(3);
  const gone = await (await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=nothere.example.org&port=22"), {}, {})).json();
  assert.equal(gone.exists, false); assert.deepEqual(opened, []);
  setOpener(null);
});

test("/api/pq/probe: when the Worker cannot connect (a Cloudflare site), the copy outside Cloudflare answers", async () => {
  setOpener(async () => { throw new Error("proxy request failed, cannot connect to the specified address"); });
  const seen = [];
  globalThis.fetch = async (u, o) => {
    const s = String(u);
    if (s.startsWith("https://cloudflare-dns.com")) return new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1 }] }));
    seen.push({ url: s, auth: o && o.headers && o.headers.authorization });
    return new Response(JSON.stringify({ host: "cfsite.example.org", port: 443, starttls: null, tls: { tls: "1.3", chosen: "X25519MLKEM768", chosen_pq: true, supports: "X25519MLKEM768", supports_pq: true, draft_only: false, groups: ["X25519MLKEM768"], mlkem1024: false, pure_mlkem: false }, error: null, cert: { tls12: true, chain: [] }, checked_at: "x" }));
  };
  const env = { PQ_PROBE_URL: "https://pq-probe-abc.a.run.app/", PQ_PROBE_KEY: "k".repeat(40) };
  const b = await (await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=cfsite.example.org&cert=1"), env, { waitUntil() {} })).json();
  assert.equal(b.via, "outside"); assert.equal(b.error, null); assert.equal(b.tls.chosen, "X25519MLKEM768"); assert.equal(b.cert.tls12, true);
  assert.equal(seen.length, 1); assert.equal(seen[0].url, "https://pq-probe-abc.a.run.app/probe?host=cfsite.example.org&port=443&cert=1");
  assert.equal(seen[0].auth, "Bearer " + "k".repeat(40));
  // without the service configured, the Worker's own answer stands
  const own = await (await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=cfsite2.example.org"), {}, { waitUntil() {} })).json();
  assert.equal(own.error, "connect"); assert.equal(own.via, undefined);
  // a wrong answer from the service (another host) is not used
  globalThis.fetch = async (u) => String(u).startsWith("https://cloudflare-dns.com") ? new Response(JSON.stringify({ Status: 0, Answer: [{ type: 1 }] })) : new Response(JSON.stringify({ host: "other.example.org", port: 443, tls: {}, error: null }));
  const wrong = await (await pq.fetch(new Request("https://cyberview.tools/api/pq/probe?host=cfsite3.example.org"), env, { waitUntil() {} })).json();
  assert.equal(wrong.error, "connect");
  setOpener(null);
});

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

test("the served certificate: read over TLS 1.2 in the clear, TLS 1.3-only servers say so", { skip: certs ? false : "needs OpenSSL 3.5 and the openssl tool" }, async () => {
  const serve = async (o) => { const srv = tls.createServer(o); srv.on("tlsClientError", () => {}); await new Promise((r) => srv.listen(0, "127.0.0.1", r)); return srv; };
  let srv = await serve({ ...certs });
  let c = await certProbe("example.com", srv.address().port, netOpener); srv.close();
  assert.equal(c.tls12, true); assert.equal(c.chain[0].key, "EC"); assert.equal(c.chain[0].curve, "P-256"); assert.equal(c.chain[0].sig, "ecdsa-with-SHA256"); assert.equal(c.chain[0].subject, "example.com");
  srv = await serve({ ...rsa });
  c = await certProbe("example.com", srv.address().port, netOpener); srv.close();
  assert.equal(c.chain[0].key, "RSA"); assert.equal(c.chain[0].key_bits, 3072); assert.equal(c.chain[0].sig, "sha256WithRSAEncryption"); assert.equal(c.chain[0].subject, "rsa.example.com");
  assert.match(c.chain[0].not_after, /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/);
  srv = await serve({ ...certs, minVersion: "TLSv1.3" });
  assert.deepEqual(await certProbe("example.com", srv.address().port, netOpener), { tls12: false }); srv.close();
});

test("served certificate in the checklist, the plan and the CBOM; ML-DSA and SLH-DSA OIDs are post-quantum", () => {
  assert.equal(pqSig("2.16.840.1.101.3.4.3.18"), true); assert.equal(pqSig("2.16.840.1.101.3.4.3.25"), true); assert.equal(pqSig("ML-DSA-87"), true);
  assert.equal(pqSig("ecdsa-with-SHA256"), false); assert.equal(pqSig("2.16.840.1.101.3.4.3.2"), false);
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
