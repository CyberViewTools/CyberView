// CyberView's own handshake tests for the Post-quantum check (owner, 2026-12-10): GET /api/pq/probe?host=<name>[&port=<n>].
// A second, independent reading beside Cloudflare Radar's test, made from the Worker with a raw TCP socket.
//
// TLS (any listed port): the Worker sends one TLS ClientHello that lists the groups it is asking about and offers NO key
// share (an empty key_share, allowed by RFC 8446 4.2.8). A TLS 1.3 server must then answer with a HelloRetryRequest that
// names the one group it picks from the list, or refuse. No key is ever exchanged and the connection is closed after that
// first answer, so the test needs no cryptography and sends nothing but public protocol bytes. Up to two hellos per test:
//   1. "mixed": X25519MLKEM768 and the classical groups, with TLS 1.2 allowed too. The answer says which TLS version the
//      server speaks and which group it picks when a client offers both kinds (its preference).
//   2. "pq only": only post-quantum groups (the standard hybrids, pure ML-KEM and the obsolete Kyber drafts), sent when the
//      first answer was not post-quantum. A HelloRetryRequest here proves the server supports that group even though it
//      prefers a classical one; a refusal means it supports none of them.
// SSH (port 22): the Worker reads the server's identification line, sends its own, and reads the server's KEXINIT, the list
// of key exchanges it offers (RFC 4253 7.1). It never sends a KEXINIT of its own, never starts a key exchange, never logs in.
// Post-quantum SSH key exchanges: mlkem768x25519-sha256 (OpenSSH 9.9+, the default since 10.0) and sntrup761x25519-sha512.
//
// Workers cannot open sockets to Cloudflare's own addresses or to private networks: such a host answers { error: "blocked" }
// and the page keeps Radar's answer. Only the hostname and port are used; nothing of the visitor is sent.

const enc = new TextEncoder();
export const HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c";
export const GROUPS = Object.freeze({
  0x11ec: "X25519MLKEM768", 0x11eb: "SecP256r1MLKEM768", 0x11ed: "SecP384r1MLKEM1024",
  0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
  0x6399: "X25519Kyber768Draft00", 0x639a: "SecP256r1Kyber768Draft00",
  0x001d: "X25519", 0x001e: "X448", 0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
  0x0100: "ffdhe2048", 0x0101: "ffdhe3072",
});
export const PQ = Object.freeze([0x11ec, 0x11eb, 0x11ed, 0x0200, 0x0201, 0x0202, 0x6399, 0x639a]);
export const DRAFT = Object.freeze([0x6399, 0x639a]);
export const MIXED = Object.freeze([0x11ec, 0x001d, 0x0017, 0x0018, 0x001e, 0x0019, 0x0100, 0x0101]);
export const PQ_ONLY = Object.freeze([0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202, 0x0200, 0x6399, 0x639a]);
export const SSH_PQ = Object.freeze(["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384",
  "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"]);
const TIMEOUT_MS = 7000, MAX_READ = 32768;

const u16 = (n) => [(n >> 8) & 255, n & 255];
const vec8 = (b) => [b.length, ...b];
const vec16 = (b) => [...u16(b.length), ...b];
const ext = (type, data) => [...u16(type), ...vec16(data)];
const hex = (b) => Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
const rnd = (n) => { const b = new Uint8Array(n); crypto.getRandomValues(b); return [...b]; };

/** Pure (but for its random bytes): a TLS ClientHello record asking about `groups`, with an empty key_share so the server
 *  must name its pick in a HelloRetryRequest. tls12: also offer TLS 1.2 (to tell a TLS 1.2-only server apart). */
export function clientHello(host, groups, { tls12 = false, alpn = true } = {}) {
  const name = [...enc.encode(host)];
  const suites = [0x1301, 0x1302, 0x1303].concat(tls12 ? [0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013] : []);
  const sigs = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201];
  const exts = [
    ...ext(0x0000, vec16([0x00, ...vec16(name)])),                     // server_name
    ...ext(0x000a, vec16(groups.flatMap(u16))),                         // supported_groups
    ...ext(0x000b, vec8([0x00])),                                       // ec_point_formats (TLS 1.2)
    ...ext(0x000d, vec16(sigs.flatMap(u16))),                           // signature_algorithms
    ...(alpn ? ext(0x0010, vec16([...vec8([...enc.encode("h2")]), ...vec8([...enc.encode("http/1.1")])])) : []),
    ...ext(0x0017, []),                                                 // extended_master_secret
    ...ext(0x002b, vec8((tls12 ? [0x0304, 0x0303] : [0x0304]).flatMap(u16))), // supported_versions
    ...ext(0x002d, vec8([0x01])),                                       // psk_key_exchange_modes
    ...ext(0x0033, vec16([])),                                          // key_share: none offered
    ...ext(0xff01, [0x00]),                                             // renegotiation_info
  ];
  const body = [0x03, 0x03, ...rnd(32), ...vec8(rnd(32)), ...vec16(suites.flatMap(u16)), ...vec8([0x00]), ...vec16(exts)];
  const hs = [0x01, (body.length >> 16) & 255, ...u16(body.length & 0xffff), ...body];
  return new Uint8Array([0x16, 0x03, 0x01, ...vec16(hs)]);
}

/** Pure: bytes received after a ClientHello -> { need: true } (more bytes needed), { alert: <description code> },
 *  { hrr: true, group, version: "1.3" }, { hrr: false, version: "1.3" | "1.2" | ..., group? } or { error }. */
export function serverAnswer(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(0);
  let i = 0, hs = [];
  while (i + 5 <= b.length) {
    const type = b[i], len = (b[i + 3] << 8) | b[i + 4];
    if (i + 5 + len > b.length) break;
    const frag = b.subarray(i + 5, i + 5 + len);
    if (type === 21) return frag.length >= 2 ? { alert: frag[1] } : { error: "short-alert" };
    if (type !== 22) return { error: "unexpected-record-" + type };
    hs = hs.concat(Array.from(frag));
    i += 5 + len;
    if (hs.length >= 4) break;
  }
  if (b.length >= 5 && b[0] !== 21 && b[0] !== 22) return { error: "not-tls" };
  if (hs.length < 4) return { need: true };
  if (hs[0] !== 2) return { error: "not-server-hello" };
  const mlen = (hs[1] << 16) | (hs[2] << 8) | hs[3];
  if (hs.length < 4 + mlen) {
    // the ServerHello spans further records: keep reading them
    let j = i;
    while (j + 5 <= b.length) { const len = (b[j + 3] << 8) | b[j + 4]; if (j + 5 + len > b.length || b[j] !== 22) break; hs = hs.concat(Array.from(b.subarray(j + 5, j + 5 + len))); j += 5 + len; }
    if (hs.length < 4 + mlen) return { need: true };
  }
  const m = hs.slice(4, 4 + mlen);
  let p = 0;
  const legacy = (m[p] << 8) | m[p + 1]; p += 2;
  const random = hex(m.slice(p, p + 32)); p += 32;
  const sid = m[p]; p += 1 + sid;
  p += 2 + 1;                                     // cipher suite, compression method
  let version = legacy === 0x0303 ? "1.2" : legacy === 0x0302 ? "1.1" : legacy === 0x0301 ? "1.0" : "other", group = null;
  if (p + 2 <= m.length) {
    const end = Math.min(m.length, p + 2 + ((m[p] << 8) | m[p + 1]));
    p += 2;
    while (p + 4 <= end) {
      const t = (m[p] << 8) | m[p + 1], l = (m[p + 2] << 8) | m[p + 3], d = m.slice(p + 4, p + 4 + l);
      if (t === 0x002b && d.length >= 2) version = ((d[0] << 8) | d[1]) === 0x0304 ? "1.3" : version;
      if (t === 0x0033 && d.length >= 2) group = (d[0] << 8) | d[1];
      p += 4 + l;
    }
  }
  const hrr = random === HRR_RANDOM;
  return hrr ? { hrr: true, group, version: "1.3" } : { hrr: false, version, group };
}

const groupName = (g) => (g == null ? "" : GROUPS[g] || "0x" + g.toString(16).padStart(4, "0"));

/** One hello on a fresh connection. open(host, port) -> { write(Uint8Array), read() -> Uint8Array | null, close() }. */
async function hello(open, host, port, groups, opts) {
  let s;
  try { s = await open(host, port); } catch (e) { return { error: /cloudflare|prohibit|not allowed|blocked/i.test(String(e && e.message)) ? "blocked" : "connect" }; }
  try {
    await s.write(clientHello(host, groups, opts));
    let buf = new Uint8Array(0);
    for (;;) {
      const chunk = await s.read();
      if (!chunk) return buf.length ? serverAnswer(buf).need ? { error: "closed" } : serverAnswer(buf) : { error: "closed" };
      const nb = new Uint8Array(buf.length + chunk.length); nb.set(buf); nb.set(chunk, buf.length); buf = nb;
      const a = serverAnswer(buf);
      if (!a.need) return a;
      if (buf.length > MAX_READ) return { error: "too-long" };
    }
  } catch (e) { return { error: /timeout/i.test(String(e && e.message)) ? "timeout" : "read" }; } finally { try { s.close(); } catch {} }
}

/** Pure: the two hello answers -> what the page shows. */
export function tlsVerdict(mixed, pqOnly) {
  const out = { tls: null, chosen: "", chosen_pq: false, supports: "", supports_pq: null, draft_only: false };
  if (mixed && mixed.hrr) { out.tls = "1.3"; out.chosen = groupName(mixed.group); out.chosen_pq = PQ.includes(mixed.group) && !DRAFT.includes(mixed.group); }
  else if (mixed && mixed.version === "1.2") { out.tls = "1.2"; out.supports_pq = false; return out; }
  else if (mixed && mixed.version === "1.3") out.tls = "1.3";
  if (out.chosen_pq) { out.supports = out.chosen; out.supports_pq = true; return out; }
  if (pqOnly && pqOnly.hrr && PQ.includes(pqOnly.group)) {
    out.tls = "1.3"; out.supports = groupName(pqOnly.group); out.supports_pq = true; out.draft_only = DRAFT.includes(pqOnly.group);
  } else if (pqOnly && (pqOnly.alert != null || (pqOnly.hrr && !PQ.includes(pqOnly.group)))) out.supports_pq = out.tls ? false : null;
  return out;
}

/** The TLS test: up to two hellos. -> tlsVerdict(...) with an `error` code when nothing usable came back. */
export async function tlsProbe(host, port, open) {
  const alpn = port === 443 || port === 8443;
  const mixed = await hello(open, host, port, [...MIXED], { tls12: true, alpn });
  if (mixed.error === "blocked" || mixed.error === "connect") return { error: mixed.error };
  const first = tlsVerdict(mixed, null);
  if (first.tls === "1.2" || first.chosen_pq) return first;
  const pqOnly = await hello(open, host, port, [...PQ_ONLY], { tls12: false, alpn });
  const v = tlsVerdict(mixed, pqOnly);
  if (!v.tls && v.supports_pq == null) return { ...v, error: mixed.error || (mixed.alert != null ? "alert-" + mixed.alert : "no-answer") };
  return v;
}

/** Pure: bytes from an SSH port -> { need } | { error } | { banner, kex: [...], hostkeys: [...] }. Lines before the
 *  "SSH-" line are allowed (RFC 4253 4.2); the KEXINIT packet follows the identification line. */
export function sshAnswer(buf) {
  const b = buf instanceof Uint8Array ? buf : new Uint8Array(0);
  let i = 0, banner = "";
  for (let lines = 0; lines < 20; lines++) {
    const nl = b.indexOf(10, i);
    if (nl < 0) return b.length > 8192 ? { error: "no-banner" } : { need: true };
    const line = new TextDecoder("latin1").decode(b.subarray(i, nl)).replace(/\r$/, "");
    i = nl + 1;
    if (line.startsWith("SSH-")) { banner = line; break; }
  }
  if (!banner) return { error: "no-banner" };
  if (!/^SSH-(2\.0|1\.99)-/.test(banner)) return { error: "not-ssh2", banner: cleanBanner(banner) };
  if (b.length < i + 6) return { need: true, banner: cleanBanner(banner) };
  const plen = ((b[i] << 24) >>> 0) + (b[i + 1] << 16) + (b[i + 2] << 8) + b[i + 3];
  if (plen < 2 || plen > 35000) return { error: "bad-packet" };
  if (b.length < i + 4 + plen) return { need: true, banner: cleanBanner(banner) };
  const pad = b[i + 4], payload = b.subarray(i + 5, i + 4 + plen - pad);
  if (payload[0] !== 20) return { error: "not-kexinit" };
  let p = 17;
  const list = () => {
    if (p + 4 > payload.length) return null;
    const n = ((payload[p] << 24) >>> 0) + (payload[p + 1] << 16) + (payload[p + 2] << 8) + payload[p + 3];
    if (n > 4096 || p + 4 + n > payload.length) return null;
    const s = new TextDecoder("latin1").decode(payload.subarray(p + 4, p + 4 + n)); p += 4 + n;
    return s ? s.split(",").filter((x) => /^[\w@.+-]{1,64}$/.test(x)).slice(0, 64) : [];
  };
  const kex = list(), hostkeys = list();
  if (!kex || !hostkeys) return { error: "bad-kexinit" };
  return { banner: cleanBanner(banner), kex, hostkeys };
}
function cleanBanner(s) { return String(s).replace(/^SSH-[\d.]+-/, "").replace(/[^\w .+~-]/g, "").slice(0, 60); }

/** Pure: an SSH answer -> { software, pq: [offered post-quantum key exchanges], first: the server's first-listed kex }. */
export function sshVerdict(a) {
  if (!a || !Array.isArray(a.kex)) return null;
  const kex = a.kex.filter((x) => !/^ext-info-|^kex-strict-/.test(x));
  return { software: a.banner || "", pq: kex.filter((x) => SSH_PQ.includes(x)), first: kex[0] || "", kex: kex.slice(0, 20) };
}

/** The SSH test: read the identification and KEXINIT. */
export async function sshProbe(host, open) {
  let s;
  try { s = await open(host, 22); } catch (e) { return { error: /cloudflare|prohibit|not allowed|blocked/i.test(String(e && e.message)) ? "blocked" : "connect" }; }
  try {
    let buf = new Uint8Array(0), sent = false;
    for (;;) {
      const chunk = await s.read();
      if (!chunk) return { error: "closed" };
      const nb = new Uint8Array(buf.length + chunk.length); nb.set(buf); nb.set(chunk, buf.length); buf = nb;
      const a = sshAnswer(buf);
      if (a.error) return { error: a.error };
      if (!sent && (a.banner || !a.need)) { await s.write(enc.encode("SSH-2.0-CyberView_pq_check\r\n")); sent = true; }
      if (!a.need) return sshVerdict(a);
      if (buf.length > MAX_READ) return { error: "too-long" };
    }
  } catch (e) { return { error: /timeout/i.test(String(e && e.message)) ? "timeout" : "read" }; } finally { try { s.close(); } catch {} }
}

/** An opener over Cloudflare's connect() (cloudflare:sockets): reads time out after TIMEOUT_MS in all. */
export function socketOpener(connect, ms = TIMEOUT_MS) {
  return async (host, port) => {
    const sock = connect({ hostname: host, port }, { secureTransport: "off", allowHalfOpen: false });
    const deadline = Date.now() + ms;
    const race = (p) => Promise.race([p, new Promise((_, no) => setTimeout(() => no(new Error("timeout")), Math.max(1, deadline - Date.now())))]);
    await race(sock.opened);
    const w = sock.writable.getWriter(), r = sock.readable.getReader();
    return {
      write: (bytes) => race(w.write(bytes)),
      read: async () => { const { value, done } = await race(r.read()); return done ? null : value instanceof Uint8Array ? value : new Uint8Array(value); },
      close: () => { try { r.releaseLock(); w.releaseLock(); } catch {} try { sock.close(); } catch {} },
    };
  };
}
