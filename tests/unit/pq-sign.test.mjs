// Unit tests for the post-quantum signatures (scripts/pq-sign.mjs, ML-DSA-65). The signing tests need Node 24+ and are
// skipped on an older Node (CI runs Node 22 for the unit tests; the deploy signs on Node 24). node --test
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { createHash, generateKeyPairSync } from "node:crypto";
import { supported, keyId, signBytes, verifyBytes, manifestProblems, PUB_PATH } from "../../scripts/pq-sign.mjs";

const ON = supported();
const sha = (b) => createHash("sha256").update(b).digest("hex");

test("manifestProblems names missing, changed and unsafe files", () => {
  const files = { "a.json": Buffer.from("{}"), "b/c.jsonl": Buffer.from("x\n") };
  const m = { files: { "a.json": { bytes: 2, sha256: sha(files["a.json"]) }, "b/c.jsonl": { bytes: 2, sha256: sha(Buffer.from("y\n")) },
    "gone.json": { bytes: 1, sha256: "0" }, "../etc/passwd": { bytes: 1, sha256: "0" } } };
  const read = (n) => { if (!files[n]) throw new Error("ENOENT"); return files[n]; };
  assert.deepEqual(manifestProblems(m, read).sort(), ["../etc/passwd: not a plain relative path", "b/c.jsonl: does not match its SHA-256", "gone.json: missing"]);
  assert.deepEqual(manifestProblems({ files: {} }, read), []);
});

test("the published public key is a PEM with a stable 16-hex id (any Node)", () => {
  const pub = readFileSync(PUB_PATH, "utf8");
  assert.match(pub, /^-----BEGIN PUBLIC KEY-----/);
  assert.match(keyId(pub), /^[0-9a-f]{16}$/);
  assert.throws(() => keyId("not a key"), /not a PEM public key/);
});

test("the published public key is an ML-DSA-65 key whose id matches its DER form", { skip: !ON && "needs Node 24+" }, async () => {
  const { createPublicKey } = await import("node:crypto");
  const pub = readFileSync(PUB_PATH, "utf8"), k = createPublicKey(pub);
  assert.equal(k.asymmetricKeyType, "ml-dsa-65");
  assert.equal(keyId(pub), sha(k.export({ type: "spki", format: "der" })).slice(0, 16));
});

test("sign then verify; a changed byte or another key fails; a mismatched key signs nothing", { skip: !ON && "needs Node 24+" }, () => {
  const a = generateKeyPairSync("ml-dsa-65"), b = generateKeyPairSync("ml-dsa-65");
  const priv = a.privateKey.export({ type: "pkcs8", format: "pem" }), pub = a.publicKey.export({ type: "spki", format: "pem" });
  const other = b.publicKey.export({ type: "spki", format: "pem" });
  const msg = Buffer.from(JSON.stringify({ files: { "x.json": { bytes: 2, sha256: "ab" } } }));
  const sig = signBytes(msg, priv, pub);
  assert.equal(verifyBytes(msg, sig, pub), true);
  assert.equal(verifyBytes(Buffer.concat([msg, Buffer.from(" ")]), sig, pub), false);
  assert.equal(verifyBytes(msg, sig, other), false);
  assert.throws(() => signBytes(msg, priv, other), /does not match the published public key/);
});
