// The owner's tool for CyberView's Web Bot Auth key (docs/bot-auth.md), no AI model.
// Run: node scripts/bot-key.mjs gen <private-key-out.pem>   a new Ed25519 pair: the private key goes to the file (outside
//                                                          the repository, never to the screen); the public JWK and its
//                                                          thumbprint are printed for config/bot-auth.json
//      node scripts/bot-key.mjs check                      does the key in CYBERVIEW_BOT_KEY match config/bot-auth.json?
import { generateKeyPairSync } from "node:crypto";
import { writeFileSync, readFileSync, realpathSync } from "node:fs";
import { dirname, join, resolve, sep, basename } from "node:path";
import { pathToFileURL } from "node:url";
import { KEY_ENV, CONFIG_PATH, thumbprint, publicJwk, readPrivateKey } from "./lib/bot-auth.mjs";

const ROOT = resolve(import.meta.dirname, "..");
const USAGE = "usage: node scripts/bot-key.mjs gen <private-key-out.pem> | check";

export function main(argv, { env = process.env, out = console.log, err = console.error, configPath = CONFIG_PATH } = {}) {
  const [cmd, file, ...rest] = argv;
  if (cmd === "gen" && file && !rest.length) {
    let target;
    try { target = join(realpathSync(dirname(resolve(file))), basename(file)); } catch { err("that folder does not exist"); return 2; }
    if ((target + sep).startsWith(realpathSync(ROOT) + sep)) { err("that path is inside the repository; write the private key somewhere else"); return 2; }
    const { privateKey } = generateKeyPairSync("ed25519");
    // "wx": never overwrite a key, never write through an existing link
    try { writeFileSync(target, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" }); }
    catch (e) { err(e.code === "EEXIST" ? "that file exists; refusing to overwrite it" : `could not write the file (${e.code})`); return 2; }
    const jwk = publicJwk(privateKey);
    out(`Add this to "keys" in config/bot-auth.json:\n${JSON.stringify(jwk)}\nThumbprint (keyid): ${thumbprint(jwk)}`);
    out(`Private key written to ${target}. Store it as the repository secret ${KEY_ENV}, then delete the file.`);
    return 0;
  }
  if (cmd === "check" && !file) {
    if (!env[KEY_ENV]) { err(`${KEY_ENV} is not set`); return 1; }
    let id;
    try { id = thumbprint(publicJwk(readPrivateKey(env[KEY_ENV]))); } catch (e) { err(String(e.message).slice(0, 200)); return 1; }
    const keys = JSON.parse(readFileSync(configPath, "utf8")).keys || [];
    if (!keys.some((k) => thumbprint(k) === id)) { err(`no match: the key in ${KEY_ENV} (thumbprint ${id}) is not listed in config/bot-auth.json`); return 1; }
    out(`match: config/bot-auth.json lists this key (thumbprint ${id})`);
    return 0;
  }
  err(USAGE);
  return 2;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) process.exit(main(process.argv.slice(2)));
