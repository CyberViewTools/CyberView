// Parity: the Rust service (services/pq-probe) and the Worker's probe (workers/pq/src/probe.mjs) must give the same answer
// for the same server. Starts local servers on the probe's ports (a TLS 1.3 OpenSSL server on 443, a TLS 1.2-only one on
// 8443, an SMTP server without STARTTLS on 587, an SSH server on 22; 853 stays closed), runs the Rust service in test mode
// (every name resolves to 127.0.0.1) and compares its JSON with the Worker code's. Needs root (low ports), openssl and a
// release build: cargo build --release && node tests/parity.mjs. Exit 1 on any difference.
import net from "node:net";
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
const here = dirname(fileURLToPath(import.meta.url));
const { tlsProbe, sshProbe, certProbe, starttlsOpener } = await import(join(here, "../../../workers/pq/src/probe.mjs"));

const dir = mkdtempSync(join(tmpdir(), "pqparity-"));
execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=parity.example.org/O=CyberView parity", "-days", "30", "-keyout", join(dir, "k.pem"), "-out", join(dir, "c.pem")], { stdio: "ignore" });
const kids = [];
const serve = (args) => { const p = spawn("openssl", ["s_server", "-quiet", "-cert", join(dir, "c.pem"), "-key", join(dir, "k.pem"), ...args], { stdio: "ignore" }); kids.push(p); };
serve(["-accept", "127.0.0.1:443", "-tls1_3", "-groups", "P-256:X25519", "-naccept", "100"]);
serve(["-accept", "127.0.0.1:8443", "-tls1_2", "-naccept", "100"]);
// SMTP without STARTTLS
const smtp = net.createServer((s) => { s.write("220 mx.parity ESMTP\r\n"); s.on("data", (d) => { if (/^EHLO/i.test(String(d))) s.write("250-mx.parity\r\n250 SIZE 1000\r\n"); }); s.on("error", () => {}); }).listen(587, "127.0.0.1");
// SSH: banner, then a KEXINIT
function kexinit() {
  const lists = ["mlkem768x25519-sha256,curve25519-sha256,ext-info-s", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""];
  const parts = [Buffer.from([20]), Buffer.alloc(16)];
  for (const l of lists) { const b = Buffer.alloc(4); b.writeUInt32BE(l.length); parts.push(b, Buffer.from(l)); }
  parts.push(Buffer.from([0, 0, 0, 0, 0]));
  const payload = Buffer.concat(parts), pad = 4, len = Buffer.alloc(4); len.writeUInt32BE(payload.length + pad + 1);
  return Buffer.concat([len, Buffer.from([pad]), payload, Buffer.alloc(pad)]);
}
// a machine that already runs an SSH server on 22 (some CI machines do) skips the SSH case rather than testing someone else's
const ssh = net.createServer((s) => { s.write("SSH-2.0-OpenSSH_9.9 Parity\r\n"); s.write(kexinit()); s.on("error", () => {}); });
const sshOk = await new Promise((r) => { ssh.once("error", () => r(false)); ssh.listen(22, "127.0.0.1", () => r(true)); });

const netOpener = (host, port) => new Promise((ok, no) => {
  const s = net.connect({ host: "127.0.0.1", port }), q = [];
  let wait = null, ended = false;
  const give = (v) => { if (wait) { const w = wait; wait = null; w(v); } else if (v) q.push(v); };
  s.setTimeout(7000, () => { s.destroy(); give(null); });
  s.on("data", (d) => give(new Uint8Array(d)));
  s.on("end", () => { ended = true; give(null); });
  s.on("error", (e) => { ended = true; give(null); no(e); });
  s.on("connect", () => ok({ write: (b) => new Promise((r) => s.write(b, r)), read: () => (q.length ? Promise.resolve(q.shift()) : ended ? Promise.resolve(null) : new Promise((r) => (wait = r))), close: () => s.destroy() }));
});
const STARTTLS = { 587: "smtp", 143: "imap", 110: "pop3" };
async function worker(host, port, withCert) {
  const opener = STARTTLS[port] ? starttlsOpener(netOpener, STARTTLS[port]) : netOpener;
  let out;
  try { out = port === 22 ? await sshProbe(host, netOpener) : await tlsProbe(host, port, opener); } catch { out = { error: "failed" }; }
  let cert = null;
  if (withCert && out && !/^(blocked|connect|no-starttls)$/.test(String(out.error || ""))) { try { cert = await certProbe(host, port, opener); } catch { cert = { error: "failed" }; } }
  return port === 22 ? { host, port, ssh: out && !out.error ? out : null, error: out && out.error ? String(out.error).slice(0, 20) : null }
    : { host, port, starttls: STARTTLS[port] || null, tls: out && !out.error ? out : null, error: out && out.error ? String(out.error).slice(0, 20) : null, ...(withCert ? { cert } : {}) };
}

const KEY = "parity-key-parity-key-parity-key-0123";
const svc = spawn(join(here, "../target/release/cyberview-pq-probe"), [], { env: { ...process.env, PQ_PROBE_TEST_ADDR: "127.0.0.1", PQ_PROBE_KEY: KEY, PORT: "9787" }, stdio: "ignore" });
kids.push(svc);
await new Promise((r) => setTimeout(r, 1500));
async function rust(host, port, withCert) {
  const r = await fetch(`http://127.0.0.1:9787/probe?host=${host}&port=${port}${withCert ? "&cert=1" : ""}`, { headers: { authorization: "Bearer " + KEY } });
  const j = await r.json(); delete j.checked_at; return j;
}
// keys sorted, so field order does not count; certificate dates are compared as they come
const norm = (v) => JSON.stringify(v, (k, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((y) => [y, x[y]])) : x));
let bad = 0;
for (const [port, withCert, what] of [[443, true, "TLS 1.3 (P-256, X25519), with certificate"], [8443, true, "TLS 1.2 only, with certificate"], [587, false, "SMTP without STARTTLS"], [22, false, "SSH"], [853, false, "closed port"]]) {
  if (port === 22 && !sshOk) { console.log("skip  22 SSH (port 22 is taken on this machine)"); continue; }
  const [a, b] = [await worker("parity.example.org", port, withCert), await rust("parity.example.org", port, withCert)];
  const same = norm(a) === norm(b);
  if (!same) bad++;
  console.log((same ? "same  " : "DIFF  ") + port + " " + what + (same ? "" : "\n  worker: " + norm(a) + "\n  rust:   " + norm(b)));
}
// guards
const unauth = await fetch("http://127.0.0.1:9787/probe?host=parity.example.org&port=443");
const badPort = await fetch("http://127.0.0.1:9787/probe?host=parity.example.org&port=25", { headers: { authorization: "Bearer " + KEY } });
const badHost = await fetch("http://127.0.0.1:9787/probe?host=localhost&port=443", { headers: { authorization: "Bearer " + KEY } });
for (const [ok, what] of [[unauth.status === 401, "no key: 401"], [badPort.status === 400, "port 25: 400"], [badHost.status === 400, "localhost: 400"]]) { if (!ok) bad++; console.log((ok ? "ok    " : "FAIL  ") + what); }
kids.forEach((k) => k.kill()); smtp.close(); if (sshOk) ssh.close();
console.log(bad ? bad + " difference(s)" : "all the same");
process.exit(bad ? 1 : 0);
