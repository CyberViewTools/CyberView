// Web Bot Auth: CyberView's no-AI collectors sign their requests, so a site (or Cloudflare's verified bots programme) can
// check that a request naming CyberView really is CyberView (docs/bot-auth.md). It only ever says more about who is
// asking: same user-agents, same addresses, same retry, back-off and refusal handling.
// HTTP Message Signatures (RFC 9421) as Cloudflare reads them: components @authority and signature-agent, parameters
// created, expires, keyid (the key's RFC 8037 JWK thumbprint), alg, nonce and tag="web-bot-auth"; Signature-Agent as a
// quoted https URL (the string form: Cloudflare rejects the dictionary form of later drafts).
// The private key is read only from CYBERVIEW_BOT_KEY and never logged, printed or written. Without it, or on any fault,
// the request goes out unsigned: a signing fault never stops a collection. The algorithm is Ed25519 because the standard
// fixes it; it is not post-quantum.
import { createHash, createPrivateKey, createPublicKey, randomBytes, sign as cSign } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

export const KEY_ENV = "CYBERVIEW_BOT_KEY";
export const CONFIG_PATH = join(import.meta.dirname, "..", "..", "config", "bot-auth.json");
export const TAG = "web-bot-auth";
export const LIFETIME_S = 60;

/** Pure: the RFC 7638 / RFC 8037 thumbprint of an Ed25519 public JWK (the keyid). */
export const thumbprint = (jwk) => createHash("sha256").update(JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x })).digest("base64url");

/** Pure: the public JWK of a private KeyObject (never the private member). */
export function publicJwk(privateKey) {
  const { kty, crv, x } = createPublicKey(privateKey).export({ format: "jwk" });
  return { kty, crv, x };
}

/** The private key in a secret's text. Throws a message about the shape only, never the key. */
export function readPrivateKey(raw) {
  // the PKCS#8 bytes, whatever a pasted secret did to the PEM's line breaks and BEGIN/END lines
  const der = Buffer.from(String(raw).replace(/\\[nr]/g, "").replace(/-----[^-]+-----/g, "").replace(/[\s"']/g, ""), "base64");
  let key;
  try { key = createPrivateKey({ key: der, format: "der", type: "pkcs8" }); } catch { throw new Error("the key could not be read as a private key"); }
  if (key.asymmetricKeyType !== "ed25519") throw new Error(`the private key is ${key.asymmetricKeyType}, not ed25519`);
  return key;
}

/** Pure: the RFC 9421 signature base. components: [[name, value], ...]; params: the serialized @signature-params value. */
export function signatureBase(components, params) {
  return [...components.map(([n, v]) => `"${n}": ${v}`), `"@signature-params": ${params}`].join("\n");
}

/** Pure: the three headers for one request. created is in Unix seconds. */
export function signatureHeaders({ url, created, expires = created + LIFETIME_S, nonce, privateKey, keyid, agent }) {
  const sfAgent = `"${agent}"`;
  if (!/^"https:\/\/[\x21\x23-\x5b\x5d-\x7e]+"$/.test(sfAgent)) throw new Error("the Signature-Agent must be an https URL");
  if (!/^[\w+\/=-]+$/.test(nonce) || !/^[\w-]+$/.test(keyid)) throw new Error("bad nonce or key id");
  const components = [["@authority", new URL(url).host], ["signature-agent", sfAgent]];
  const params = `(${components.map(([n]) => `"${n}"`).join(" ")});created=${created};expires=${expires};keyid="${keyid}";alg="ed25519";nonce="${nonce}";tag="${TAG}"`;
  const sig = cSign(null, Buffer.from(signatureBase(components, params)), privateKey).toString("base64");
  return { "signature-agent": sfAgent, "signature-input": `sig1=${params}`, signature: `sig1=:${sig}:` };
}

let warned = false, cached = null;
function warnOnce(why, log = console.warn) {
  if (warned) return;
  warned = true;
  log(`bot-auth: requests go out unsigned: ${why}`);
}

/** For tests: forget the cached signer and the warn-once latch. */
export const resetBotAuth = () => { warned = false; cached = null; };

/** The signer for this process, or null. It signs only with a key whose public half is listed in config/bot-auth.json:
 *  a signature nobody can check would be worse than none. */
function signer({ env = process.env, config, log } = {}) {
  const raw = env[KEY_ENV];
  if (!raw) return null;
  if (cached && cached.raw === raw && cached.config === config) return cached.signer;
  let out = null;
  try {
    const doc = config || JSON.parse(readFileSync(CONFIG_PATH, "utf8"));
    const privateKey = readPrivateKey(raw), keyid = thumbprint(publicJwk(privateKey));
    if (!(doc.keys || []).some((k) => thumbprint(k) === keyid)) warnOnce(`the key in ${KEY_ENV} is not listed in config/bot-auth.json`, log);
    else out = { privateKey, keyid, agent: doc.agent };
  } catch (e) { warnOnce(String((e && e.message) || "signing fault").slice(0, 200), log); }
  cached = { raw, config, signer: out };
  return out;
}

/** The signature headers for url, or {} (no key, plain http, or any fault). A new nonce and time on every call. */
export function botHeaders(url, o = {}) {
  try {
    if (new URL(url).protocol !== "https:") return {};
    const s = signer(o);
    if (!s) return {};
    return signatureHeaders({ url, created: Math.floor(Date.now() / 1000), nonce: randomBytes(64).toString("base64url"), ...s });
  } catch (e) { warnOnce(String((e && e.message) || "signing fault").slice(0, 200), o.log); return {}; }
}

const REDIRECTS = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 20;                                   // fetch's own limit

/** fetch() for the no-AI collectors. Without a key it IS fetch(url, init). With one, each request is signed, and redirects
 *  are followed here, because a signature names one host: every hop gets its own. o.beforeHop(url) (the robots gate,
 *  scripts/lib/robots.mjs) is awaited before every hop, redirects followed here too; o.timeoutMs starts after it. */
export async function botFetch(url, init = {}, o = {}) {
  const doFetch = o.fetchImpl || globalThis.fetch;
  const signing = !!signer(o);
  if (!signing && !o.beforeHop) return doFetch(url, init);
  const follow = !init.redirect || init.redirect === "follow";
  let at = String(url), method = String(init.method || "GET").toUpperCase(), body = init.body;
  const headers = new Headers(init.headers || {});
  for (let hop = 0; ; hop++) {
    let h = hop === 0 ? init.headers || {} : headers;           // unsigned, the first request carries the caller's own headers
    if (signing) { h = new Headers(headers); for (const [k, v] of Object.entries(botHeaders(at, o))) h.set(k, v); }
    if (o.beforeHop) await o.beforeHop(at);
    const signal = o.timeoutMs ? AbortSignal.timeout(o.timeoutMs) : init.signal;
    const r = await doFetch(at, { ...init, method, body, headers: h, ...(signal ? { signal } : {}), ...(follow ? { redirect: "manual" } : {}) });
    const to = follow && REDIRECTS.has(r.status) ? r.headers.get("location") : null;
    if (!to) return r;
    const next = new URL(to, at);
    if (hop >= MAX_REDIRECTS || !/^https?:$/.test(next.protocol)) throw new TypeError("fetch failed", { cause: new Error("redirect could not be followed") });
    try { await r.body?.cancel(); } catch { /* nothing to free */ }
    if ((r.status === 303 && method !== "GET" && method !== "HEAD") || ((r.status === 301 || r.status === 302) && method === "POST")) {
      method = "GET"; body = undefined;
      for (const k of ["content-type", "content-length", "content-encoding", "content-language"]) headers.delete(k);
    }
    // what fetch itself drops when a redirect leaves the origin
    if (next.origin !== new URL(at).origin) for (const k of ["authorization", "cookie", "proxy-authorization"]) headers.delete(k);
    at = next.href;
  }
}
