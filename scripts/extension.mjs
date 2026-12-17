// The CyberView Subscription Scanner, the browser extension in extension/ (owner 2026-12-16). No AI model.
//   node scripts/extension.mjs check   the security rules below; fails, naming each fault (in npm run ci)
//   node scripts/extension.mjs build   copies site/tool-subs-lib.js into extension/lib/ and writes dist/cyberview-scanner.zip
//                                      (the file the owner uploads to the Chrome Web Store and Firefox Add-ons)
// Rules the check enforces:
//   - permissions are exactly "scripting" and "storage"; no host_permissions; optional_host_permissions are exactly the
//     sites in ALLOWED_HOSTS; the one content script runs only on the tracker page
//   - the extension pages' CSP allows only the extension's own scripts and no network (connect-src 'none')
//   - no innerHTML-style sinks, eval, new Function, fetch, XMLHttpRequest, WebSocket or sendBeacon, and no http(s) URL
//     outside ALLOWED_URLS, in any extension script
//   - extension/lib/tool-subs-lib.js is identical to site/tool-subs-lib.js, so the extension's guard and redaction
//     are the tracker's own
import { readFileSync, readdirSync, statSync, writeFileSync, mkdirSync, copyFileSync } from "node:fs";
import { join, relative } from "node:path";
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";

const ROOT = join(import.meta.dirname, "..");
const EXT = join(ROOT, "extension");
export const ALLOWED_HOSTS = ["https://apps.apple.com/*", "https://reportaproblem.apple.com/*", "https://mail.google.com/*"];
export const ALLOWED_URLS = ["https://apps.apple.com/account/subscriptions", "https://reportaproblem.apple.com/", "https://mail.google.com/mail/u/0/#search/",
  "https://cyberview.tools", "https://cyberview.tools/tool-subs.html", "https://cyberview.tools/tool-subs.html#find", "https://cyberview.tools/tool-subs.html*"];
const SINKS = /\.(innerHTML|outerHTML)\s*=|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function\s*\(|\bfetch\s*\(|XMLHttpRequest|WebSocket|sendBeacon|importScripts\s*\(\s*["']https?:/;

function files(dir) { return readdirSync(dir).flatMap((f) => { const p = join(dir, f); return statSync(p).isDirectory() ? files(p) : [p]; }); }

/** Returns a list of faults (empty when the extension follows every rule). */
export function check(root = ROOT) {
  const ext = join(root, "extension"), fails = [];
  const m = JSON.parse(readFileSync(join(ext, "manifest.json"), "utf8"));
  if (m.manifest_version !== 3) fails.push("manifest: must be Manifest V3");
  if (JSON.stringify([...(m.permissions || [])].sort()) !== JSON.stringify(["scripting", "storage"])) fails.push(`manifest: permissions must be exactly scripting and storage (is ${JSON.stringify(m.permissions)})`);
  if (m.host_permissions && m.host_permissions.length) fails.push("manifest: no host_permissions; every site is optional and asked for by the person");
  if (JSON.stringify([...(m.optional_host_permissions || [])].sort()) !== JSON.stringify([...ALLOWED_HOSTS].sort())) fails.push(`manifest: optional_host_permissions must be exactly ${ALLOWED_HOSTS.join(", ")}`);
  const cs = m.content_scripts || [];
  if (cs.length !== 1 || JSON.stringify(cs[0].matches) !== JSON.stringify(["https://cyberview.tools/tool-subs.html*"]) || JSON.stringify(cs[0].js) !== JSON.stringify(["handoff.js"])) fails.push("manifest: the only content script is handoff.js on https://cyberview.tools/tool-subs.html");
  const csp = (m.content_security_policy || {}).extension_pages || "";
  if (!/script-src 'self'(;|$)/.test(csp) || !/connect-src 'none'/.test(csp) || /unsafe-|https?:/.test(csp)) fails.push("manifest: extension_pages CSP must be script-src 'self' with connect-src 'none'");
  if (m.externally_connectable || m.web_accessible_resources) fails.push("manifest: no externally_connectable or web_accessible_resources");
  for (const f of files(ext).filter((p) => /\.(js|html)$/.test(p))) {
    const rel = relative(ext, f), text = readFileSync(f, "utf8");
    if (rel === join("lib", "tool-subs-lib.js")) continue;
    if (SINKS.test(text)) fails.push(`${rel}: uses an HTML sink, eval, or a network call`);
    for (const u of text.match(/https?:\/\/[^\s"'`)<>]+/g) || []) if (![...ALLOWED_URLS, ...ALLOWED_HOSTS].includes(u.replace(/[",;.]+$/, ""))) fails.push(`${rel}: URL not allowed: ${u}`);
    if (/\.html$/.test(f) && /<script(?![^>]*\ssrc=)[^>]*>|\son[a-z]+=/i.test(text)) fails.push(`${rel}: inline script or event handler`);
  }
  if (readFileSync(join(ext, "lib", "tool-subs-lib.js"), "utf8") !== readFileSync(join(root, "site", "tool-subs-lib.js"), "utf8")) fails.push("extension/lib/tool-subs-lib.js differs from site/tool-subs-lib.js: run node scripts/extension.mjs build");
  return fails;
}

function build() {
  copyFileSync(join(ROOT, "site", "tool-subs-lib.js"), join(EXT, "lib", "tool-subs-lib.js"));
  const fails = check(); if (fails.length) { console.error(fails.join("\n")); process.exit(1); }
  mkdirSync(join(ROOT, "dist"), { recursive: true });
  const out = join(ROOT, "dist", "cyberview-scanner.zip");
  try { execFileSync("rm", ["-f", out]); } catch {}
  execFileSync("zip", ["-qrX", out, "."], { cwd: EXT });
  console.log("Built " + relative(ROOT, out));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const cmd = process.argv[2];
  if (cmd === "build") build();
  else if (cmd === "check") { const f = check(); if (f.length) { console.error("Extension check failed:\n" + f.join("\n")); process.exit(1); } console.log("Extension check passed."); }
  else { console.error("usage: node scripts/extension.mjs check|build"); process.exit(2); }
}
