// CyberView's Web Bot Auth key directory: GET /.well-known/http-message-signatures-directory (wrangler.toml route),
// served by the Worker because GitHub Pages cannot set this content type. The public keys are config/bot-auth.json; the
// response is signed with the Worker secret CYBERVIEW_BOT_KEY (the deploy copies the repository secret), over the request's
// authority, tag "http-message-signatures-directory". A missing or wrong secret sends the keys unsigned, never a bad
// signature. Nothing about the visitor is read, stored or logged.
import config from "../../../config/bot-auth.json" with { type: "json" };

export const PATH = "/.well-known/http-message-signatures-directory";
const TYPE = "application/http-message-signatures-directory+json";
const TAG = "http-message-signatures-directory";
const enc = new TextEncoder();
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes)));
const b64url = (bytes) => b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const thumbprint = async (k) => b64url(await crypto.subtle.digest("SHA-256", enc.encode(JSON.stringify({ crv: k.crv, kty: k.kty, x: k.x }))));

// the PKCS#8 bytes of a PEM secret (its BEGIN/END lines and line breaks optional, as pasted secrets lose them)
const der = (pem) => Uint8Array.from(atob(String(pem).replace(/\\[nr]/g, "").replace(/-----[^-]+-----/g, "").replace(/[\s"']/g, "")), (c) => c.charCodeAt(0));

async function signHeaders(secret, keys, authority, now) {
  const key = await crypto.subtle.importKey("pkcs8", der(secret), { name: "Ed25519" }, true, ["sign"]);
  const { x } = await crypto.subtle.exportKey("jwk", key);
  const match = keys.find((k) => k.x === x);
  if (!match) return {};
  const created = Math.floor(now / 1000);
  const params = `("@authority";req);alg="ed25519";keyid="${match.kid}";tag="${TAG}";created=${created};expires=${created + 86400}`;
  const sig = await crypto.subtle.sign({ name: "Ed25519" }, key, enc.encode(`"@authority";req: ${authority}\n"@signature-params": ${params}`));
  return { "signature-input": `sig1=${params}`, signature: `sig1=:${b64(sig)}:` };
}

export async function directory(req, env, doc = config, now = Date.now()) {
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("Method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  // only the public members are ever copied out of the config
  const keys = await Promise.all((doc.keys || []).filter((k) => k && k.kty === "OKP" && k.crv === "Ed25519" && k.x)
    .map(async (k) => ({ kty: k.kty, crv: k.crv, x: k.x, kid: await thumbprint(k), use: "sig" })));
  if (!keys.length) return new Response("Not found", { status: 404 });
  let signed = {};
  if (env && env.CYBERVIEW_BOT_KEY) { try { signed = await signHeaders(env.CYBERVIEW_BOT_KEY, keys, new URL(req.url).host, now); } catch { /* unsigned */ } }
  return new Response(req.method === "HEAD" ? null : JSON.stringify({ keys }), {
    status: 200, headers: { "content-type": TYPE, "cache-control": "public, max-age=3600", "x-content-type-options": "nosniff", ...signed },
  });
}
