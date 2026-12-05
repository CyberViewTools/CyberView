// Post-quantum signatures on what CyberView publishes (owner, 2026-12-05), no AI model.
// Run: node scripts/pq-sign.mjs sign site/data/manifest.json     sign a file with the private key in CYBERVIEW_MLDSA_KEY
//      node scripts/pq-sign.mjs verify site/data/manifest.json   check <file>.sig against the published public key and,
//                                                                for a manifest, every file it lists (--files <dir>)
//      node scripts/pq-sign.mjs keygen <private-key-out.pem>     make a new key pair (the owner, once); writes the public
//                                                                key to config/pq/mldsa-65.pem, the private key to the path
//      node scripts/pq-sign.mjs status                           whether this Node can sign and which key is published
//
// The algorithm is ML-DSA-65 (FIPS 204), needs Node 24 or later (node:crypto "ml-dsa-65"). The deploy (pages.yml) signs
// site/data/manifest.json, which already holds the SHA-256 of every data file the site publishes (scripts/build.mjs), so one
// signature covers the whole data set; the scanner release signs its SHA256SUMS the same way. The public key is committed
// (config/pq/mldsa-65.pem) and published at /.well-known/cyberview-mldsa-65.pem by scripts/pages.mjs; the Tools page says
// how to check. The private key lives only in the repository secret CYBERVIEW_MLDSA_KEY: never in the repository, never
// logged or printed. Signing first checks that the key matches the published public key, so a wrong key signs nothing.
// Without the secret, or on an older Node, `sign` says so and exits 0: a deploy is never held back by its signature.
import { readFileSync, writeFileSync, existsSync, mkdirSync } from "node:fs";
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign as cSign, verify as cVerify } from "node:crypto";
import { join, dirname, resolve } from "node:path";
import { pathToFileURL, fileURLToPath } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const ALG = "ml-dsa-65";
export const PUB_PATH = join(ROOT, "config", "pq", "mldsa-65.pem");
export const WELL_KNOWN = ".well-known/cyberview-mldsa-65.pem";

/** Can this Node make and check ML-DSA-65 signatures? */
export function supported() {
  try { generateKeyPairSync(ALG); return true; } catch { return false; }
}

/** Pure: a short, stable id for a public key: the first 16 hex of the SHA-256 of its DER (SPKI) form, read straight from
 *  the PEM so it works on any Node (the page shows it; scripts/pages.mjs). */
export function keyId(pem) {
  const m = /-----BEGIN PUBLIC KEY-----([\s\S]+?)-----END PUBLIC KEY-----/.exec(String(pem));
  if (!m) throw new Error("not a PEM public key");
  return createHash("sha256").update(Buffer.from(m[1].replace(/\s+/g, ""), "base64")).digest("hex").slice(0, 16);
}

/** Sign bytes with a private key PEM; refuses a key that does not match the published public key. Returns the signature. */
export function signBytes(bytes, privPem, pubPem) {
  const priv = createPrivateKey(String(privPem));
  if (priv.asymmetricKeyType !== ALG) throw new Error(`the private key is ${priv.asymmetricKeyType}, not ${ALG}`);
  const sig = cSign(null, bytes, priv);
  if (!cVerify(null, bytes, createPublicKey(String(pubPem)), sig)) throw new Error("the private key does not match the published public key; nothing was signed");
  return sig;
}

/** Check a signature against a public key PEM. */
export function verifyBytes(bytes, sig, pubPem) {
  try { return cVerify(null, bytes, createPublicKey(String(pubPem)), sig); } catch { return false; }
}

/** Pure: the files a manifest (scripts/build.mjs: { files: { name: { bytes, sha256 } } }) lists whose bytes on disk differ. */
export function manifestProblems(manifest, readFile) {
  const out = [];
  for (const [name, meta] of Object.entries((manifest && manifest.files) || {})) {
    if (name.includes("..") || name.startsWith("/")) { out.push(`${name}: not a plain relative path`); continue; }
    let buf; try { buf = readFile(name); } catch { out.push(`${name}: missing`); continue; }
    if (buf.length !== meta.bytes || createHash("sha256").update(buf).digest("hex") !== meta.sha256) out.push(`${name}: does not match its SHA-256`);
  }
  return out;
}

function flag(args, name) { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : null; }

function main(argv) {
  const [cmd, ...args] = argv;
  if (cmd === "status") {
    const pub = existsSync(PUB_PATH) ? readFileSync(PUB_PATH, "utf8") : null;
    console.log(`node ${process.version}: ML-DSA-65 ${supported() ? "available" : "not available (needs Node 24+)"}`);
    console.log(pub ? `published key: config/pq/mldsa-65.pem, id ${keyId(pub)}` : "no public key committed yet: run keygen");
    console.log(`signing key (CYBERVIEW_MLDSA_KEY): ${process.env.CYBERVIEW_MLDSA_KEY ? "present" : "not set"}`);
    return 0;
  }
  if (cmd === "keygen") {
    const out = args[0];
    if (!out) { console.error("usage: node scripts/pq-sign.mjs keygen <private-key-out.pem>"); return 2; }
    if (!supported()) { console.error("ML-DSA-65 needs Node 24 or later"); return 2; }
    if (existsSync(out)) { console.error(`${out} exists; refusing to overwrite a private key`); return 2; }
    const { publicKey, privateKey } = generateKeyPairSync(ALG);
    writeFileSync(out, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600 });
    mkdirSync(dirname(PUB_PATH), { recursive: true });
    const pub = publicKey.export({ type: "spki", format: "pem" });
    writeFileSync(PUB_PATH, pub);
    console.log(`public key written to config/pq/mldsa-65.pem (id ${keyId(pub)}); private key written to ${out}. Store the private key as the repository secret CYBERVIEW_MLDSA_KEY, then delete the file.`);
    return 0;
  }
  if (cmd === "sign") {
    const file = args[0];
    if (!file) { console.error("usage: node scripts/pq-sign.mjs sign <file>"); return 2; }
    const key = process.env.CYBERVIEW_MLDSA_KEY;
    if (!key) { console.log("::notice::CYBERVIEW_MLDSA_KEY is not set; " + file + " was published without a post-quantum signature."); return 0; }
    if (!supported()) { console.log("::warning::this Node (" + process.version + ") has no ML-DSA-65; " + file + " was not signed (needs Node 24+)."); return 0; }
    if (!existsSync(PUB_PATH)) { console.log("::warning::config/pq/mldsa-65.pem is missing; nothing was signed."); return 0; }
    const sig = signBytes(readFileSync(file), key, readFileSync(PUB_PATH, "utf8"));
    writeFileSync(file + ".sig", sig);
    console.log(`signed ${file} with ML-DSA-65 key ${keyId(readFileSync(PUB_PATH, "utf8"))} -> ${file}.sig (${sig.length} bytes)`);
    return 0;
  }
  if (cmd === "verify") {
    const file = args[0];
    if (!file) { console.error("usage: node scripts/pq-sign.mjs verify <file> [--sig <file.sig>] [--key <public.pem>] [--files <dir>]"); return 2; }
    if (!supported()) { console.error("ML-DSA-65 needs Node 24 or later"); return 2; }
    const pub = readFileSync(flag(args, "--key") || PUB_PATH, "utf8"), bytes = readFileSync(file);
    if (!verifyBytes(bytes, readFileSync(flag(args, "--sig") || file + ".sig"), pub)) { console.error(`BAD SIGNATURE: ${file} was not signed by key ${keyId(pub)}, or was changed after signing`); return 1; }
    console.log(`good signature: ${file}, ML-DSA-65 key ${keyId(pub)}`);
    const dir = flag(args, "--files");
    if (dir) {
      const bad = manifestProblems(JSON.parse(bytes.toString("utf8")), (n) => readFileSync(join(dir, n)));
      if (bad.length) { console.error(`${bad.length} file(s) do not match the signed manifest:\n- ` + bad.slice(0, 40).join("\n- ")); return 1; }
      console.log(`every file the manifest lists matches its signed SHA-256 (${Object.keys(JSON.parse(bytes.toString("utf8")).files || {}).length} files)`);
    }
    return 0;
  }
  console.error("usage: node scripts/pq-sign.mjs status | keygen <out.pem> | sign <file> | verify <file> [--files <dir>]");
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(main(process.argv.slice(2)));
