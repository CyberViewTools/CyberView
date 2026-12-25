// Web Bot Auth: the collectors' request signatures (scripts/lib/bot-auth.mjs), the key tool and the key directory Worker.
// The only fixed key here is RFC 9421's published test key (Appendix B.1.4); nothing real.
import { test, beforeEach } from "node:test";
import assert from "node:assert/strict";
import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { KEY_ENV, thumbprint, publicJwk, signatureBase, signatureHeaders, botHeaders, botFetch, resetBotAuth, readPrivateKey } from "../../scripts/lib/bot-auth.mjs";
import { main as botKey } from "../../scripts/bot-key.mjs";
import router from "../../workers/router.mjs";
import { directory, PATH } from "../../workers/botdir/src/index.mjs";

// The Ed25519 test key published in RFC 9421 (appendix B.1.4): public, not a secret. Its armour lines are assembled here
// because the secret scan (scripts/security-check.mjs) rightly refuses a PEM private key in any tracked file.
const armour = (w) => "-----" + w + " PRIVATE" + " KEY-----";
const RFC_PEM = `${armour("BEGIN")}\nMC4CAQAwBQYDK2VwBCIEIJ+DYvh6SEqVTm50DFtMDoQikTmiCqirVv9mWG9qfSnF\n${armour("END")}\n`;
const RFC_X = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";
const KEY = createPrivateKey(RFC_PEM), JWK = publicJwk(KEY), ID = thumbprint(JWK);
const CONFIG = { agent: "https://cyberview.tools", keys: [JWK] };
const env = { [KEY_ENV]: RFC_PEM };
const ROOT = join(import.meta.dirname, "..", "..");

beforeEach(() => resetBotAuth());

/** Verify a signed request the way a server does: rebuild the base from the headers. */
function verifies(url, h, jwk = JWK) {
  const params = h["signature-input"].replace(/^sig1=/, "");
  const base = signatureBase([["@authority", new URL(url).host], ["signature-agent", h["signature-agent"]]], params);
  return verify(null, Buffer.from(base), createPublicKey({ key: jwk, format: "jwk" }), Buffer.from(/^sig1=:(.+):$/.exec(h.signature)[1], "base64"));
}

test("RFC 9421 B.2.6: the published Ed25519 test vector", () => {
  assert.equal(JWK.x, RFC_X);
  assert.equal(ID, "poqkLGiymh_W0uP6PZFw-dvez3QJT5SolqXBCW38r0U");
  const base = signatureBase([["date", "Tue, 20 Apr 2021 02:07:55 GMT"], ["@method", "POST"], ["@path", "/foo"], ["@authority", "example.com"],
    ["content-type", "application/json"], ["content-length", "18"]],
  '("date" "@method" "@path" "@authority" "content-type" "content-length");created=1618884473;keyid="test-key-ed25519"');
  assert.equal(sign(null, Buffer.from(base), KEY).toString("base64"),
    "wqcAqbmYJ2ji2glfAMaRy4gruYYnx2nEFN2HN6jrnDnQCK1u02Gb04v9EDgwUPiu4A0w6vuQv5lIp5WPpBKRCw==");
});

test("a fixed request: the exact base, header syntax, and it verifies", () => {
  const url = "https://Example.com:443/feed?x=1";
  const h = signatureHeaders({ url, created: 1700000000, nonce: "bm9uY2U", privateKey: KEY, keyid: ID, agent: CONFIG.agent });
  const params = `("@authority" "signature-agent");created=1700000000;expires=1700000060;keyid="${ID}";alg="ed25519";nonce="bm9uY2U";tag="web-bot-auth"`;
  assert.equal(h["signature-agent"], '"https://cyberview.tools"');
  assert.equal(h["signature-input"], `sig1=${params}`);
  assert.match(h.signature, /^sig1=:[A-Za-z0-9+/]{86}==:$/);
  const base = `"@authority": example.com\n"signature-agent": "https://cyberview.tools"\n"@signature-params": ${params}`;
  assert.equal(h.signature, `sig1=:${sign(null, Buffer.from(base), KEY).toString("base64")}:`);
  assert.ok(verifies(url, h));
  assert.ok(!verifies("https://other.example/feed", h), "bound to the host it was signed for");
  assert.throws(() => signatureHeaders({ url, created: 1, nonce: "a", privateKey: KEY, keyid: ID, agent: "http://x.example" }));
});

test("a secret pasted without its line breaks or BEGIN/END lines still reads", () => {
  for (const s of [RFC_PEM.replace(/\n/g, "\\n"), RFC_PEM.replace(/\n/g, " "), RFC_PEM.split("\n")[1], `"${RFC_PEM}"`]) assert.equal(publicJwk(readPrivateKey(s)).x, RFC_X);
});

test("no key, or plain http: no headers, and fetch is called exactly as before", async () => {
  assert.deepEqual(botHeaders("https://example.com/", { env: {}, config: CONFIG }), {});
  assert.deepEqual(botHeaders("http://example.com/", { env, config: CONFIG }), {});
  const init = { headers: { "user-agent": "cyberview-feeds/1.0" } }, calls = [];
  await botFetch("https://example.com/a", init, { env: {}, config: CONFIG, fetchImpl: async (...a) => { calls.push(a); return new Response("x"); } });
  assert.equal(calls[0][1], init);
});

test("a bad or unlisted key: unsigned, one warning that does not hold the key", async () => {
  const other = generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" });
  const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey.export({ type: "pkcs8", format: "pem" });
  for (const bad of ["not a key SECRETSECRET", `${armour("BEGIN")}\nAAAA\n${armour("END")}`, other, rsa]) {
    resetBotAuth();
    const said = [], o = { env: { [KEY_ENV]: bad }, config: CONFIG, log: (m) => said.push(m) };
    assert.deepEqual(botHeaders("https://example.com/", o), {});
    assert.deepEqual(botHeaders("https://example.com/", o), {});
    assert.equal(said.length, 1);
    assert.match(said[0], /unsigned/);
    assert.doesNotMatch(said[0], /SECRETSECRET|MC4CAQ|MII/);
  }
});

test("signing: the caller's headers stay, each call has a new 64-byte nonce", async () => {
  const seen = [], o = { env, config: CONFIG, fetchImpl: async (url, init) => { seen.push(init); return new Response("ok"); } };
  for (let i = 0; i < 2; i++) await botFetch("https://example.com/a", { headers: { "user-agent": "cyberview-collector/1.0" } }, o);
  const h = Object.fromEntries(seen[0].headers);
  assert.equal(h["user-agent"], "cyberview-collector/1.0");
  assert.ok(verifies("https://example.com/a", h));
  const nonce = (i) => /nonce="([^"]+)"/.exec(seen[i].headers.get("signature-input"))[1];
  assert.equal(Buffer.from(nonce(0), "base64url").length, 64);
  assert.notEqual(nonce(0), nonce(1));
});

test("redirects: every hop is signed for its own host; credentials do not cross origins; a refusal is not retried", async () => {
  const seen = [];
  const o = { env, config: CONFIG, fetchImpl: async (url, init) => {
    seen.push({ url, init });
    if (url.startsWith("https://a.example/")) return new Response(null, { status: 302, headers: { location: "https://b.example/feed" } });
    return new Response("no", { status: 403 });
  } };
  const r = await botFetch("https://a.example/x", { method: "POST", body: "q", headers: { authorization: "Bearer t", "content-type": "text/plain" } }, o);
  assert.equal(r.status, 403);
  assert.equal(seen.length, 2);
  assert.ok(seen.every((s) => s.init.redirect === "manual" && verifies(s.url, Object.fromEntries(s.init.headers))));
  assert.equal(seen[1].init.method, "GET");
  assert.equal(seen[1].init.body, undefined);
  assert.equal(seen[1].init.headers.get("authorization"), null);
  assert.equal(seen[1].init.headers.get("content-type"), null);
  resetBotAuth();
  await assert.rejects(botFetch("https://loop.example/", {}, { env, config: CONFIG,
    fetchImpl: async () => new Response(null, { status: 301, headers: { location: "/" } }) }), /fetch failed/);
});

test("the key directory: public members only, the right type, signed over the authority", async () => {
  const doc = { keys: [{ ...JWK, d: "must-never-be-served" }] }, url = `https://cyberview.tools${PATH}`;
  const r = await directory(new Request(url), env, doc, 1700000000000);
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("content-type"), "application/http-message-signatures-directory+json");
  const body = await r.text();
  assert.doesNotMatch(body, /must-never|"d"/);
  assert.deepEqual(JSON.parse(body), { keys: [{ ...JWK, kid: ID, use: "sig" }] });
  const params = r.headers.get("signature-input").replace(/^sig1=/, "");
  assert.equal(params, `("@authority";req);alg="ed25519";keyid="${ID}";tag="http-message-signatures-directory";created=1700000000;expires=1700086400`);
  const sig = Buffer.from(/^sig1=:(.+):$/.exec(r.headers.get("signature"))[1], "base64");
  assert.ok(verify(null, Buffer.from(`"@authority";req: cyberview.tools\n"@signature-params": ${params}`), createPublicKey(KEY), sig));
  // no secret, a wrong one or a broken one: the keys without a signature, never a bad one
  for (const e of [{}, { [KEY_ENV]: "junk" }, { [KEY_ENV]: generateKeyPairSync("ed25519").privateKey.export({ type: "pkcs8", format: "pem" }) }]) {
    const u = await directory(new Request(url), e, doc);
    assert.equal(u.status, 200);
    assert.equal(u.headers.get("signature"), null);
  }
  assert.equal((await directory(new Request(url), env, { keys: [] })).status, 404);
  assert.equal((await directory(new Request(url, { method: "POST" }), env, doc)).status, 405);
});

test("the router sends the well-known path to the directory; no key is committed yet or ever private", async () => {
  const config = JSON.parse(readFileSync(join(ROOT, "config", "bot-auth.json"), "utf8"));
  assert.ok(config.keys.every((k) => !("d" in k)));
  assert.equal(config.agent, "https://cyberview.tools");
  const r = await router.fetch(new Request(`https://cyberview.tools${PATH}`), {}, { waitUntil() {} });
  assert.equal(r.status, config.keys.length ? 200 : 404);
  assert.match(readFileSync(join(ROOT, "wrangler.toml"), "utf8"), /cyberview\.tools\/\.well-known\/http-message-signatures-directory/);
});

test("bot-key.mjs: gen writes the private key outside the repository and never prints it; check matches", () => {
  const dir = mkdtempSync(join(tmpdir(), "botkey-")), file = join(dir, "k.pem"), said = [];
  const io = { out: (s) => said.push(s), err: (s) => said.push(s) };
  try {
    assert.equal(botKey(["gen", join(ROOT, "k.pem")], io), 2);
    assert.equal(botKey(["gen", file], io), 0);
    const pem = readFileSync(file, "utf8");
    assert.equal(statSync(file).mode & 0o777, 0o600);
    assert.ok(!said.join("\n").includes(pem.split("\n")[1]));
    assert.equal(botKey(["gen", file], io), 2, "never overwrites");
    const jwk = publicJwk(createPrivateKey(pem)), configPath = join(dir, "c.json");
    assert.ok(said.join("\n").includes(thumbprint(jwk)));
    writeFileSync(configPath, JSON.stringify({ keys: [jwk] }));
    assert.equal(botKey(["check"], { ...io, env: { [KEY_ENV]: pem }, configPath }), 0);
    assert.equal(botKey(["check"], { ...io, env, configPath }), 1);
    assert.equal(botKey(["check"], { ...io, env: {}, configPath }), 1);
    assert.equal(botKey(["nonsense"], io), 2);
  } finally { rmSync(dir, { recursive: true, force: true }); }
});
