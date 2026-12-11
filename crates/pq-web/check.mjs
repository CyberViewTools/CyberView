// Checks a WebAssembly build of the Post-quantum page engine (crates/pq-web, wasm-bindgen --target no-modules) before it
// is published: loads it the way the page does (a classic script defining wasm_bindgen), checks the interface version,
// and runs every pinned case in crates/pq-core/tests/page_cases.jsonl through it. node crates/pq-web/check.mjs <out dir>
import vm from "node:vm";
import { readFileSync } from "node:fs";
import { join } from "node:path";
const dir = process.argv[2] || "crates/pq-web/out";
const ctx = { console, TextEncoder, TextDecoder, WebAssembly, URL, self: {} };
ctx.window = ctx; ctx.globalThis = ctx;
vm.createContext(ctx);
// as in the browser: the build declares `let wasm_bindgen`, a global name that later scripts see but not a property of
// window, so nothing is copied onto the global object here (that hid a loader bug once)
vm.runInContext(readFileSync(join(dir, "pq_web.js"), "utf8"), ctx);
const w = vm.runInContext("wasm_bindgen", ctx);
if (ctx.wasm_bindgen !== undefined) { console.error("the build now puts wasm_bindgen on window: check site/pq-lib.js still finds it"); process.exit(1); }
// the argument is made inside the sandbox: wasm-bindgen tells its options object from raw bytes by its prototype, and an
// object made out here has this realm's Object.prototype, so it would be taken for the bytes themselves
ctx.__bytes = readFileSync(join(dir, "pq_web_bg.wasm"));
vm.runInContext("wasm_bindgen.initSync({ module: __bytes }); delete globalThis.__bytes;", ctx);
const EXPECT_ABI = 1;
if (w.abi() !== EXPECT_ABI) { console.error("interface version " + w.abi() + ", expected " + EXPECT_ABI); process.exit(1); }
const norm = (v) => JSON.stringify(v, (k, x) => (x && typeof x === "object" && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map((y) => [y, x[y]])) : x));
const cases = readFileSync("crates/pq-core/tests/page_cases.jsonl", "utf8").trim().split("\n").map((l) => JSON.parse(l));
let bad = 0;
for (const c of cases) {
  const r = JSON.parse(w.call(c.fn, JSON.stringify(c.args), c.now));
  if (!("ok" in r) || norm(r.ok) !== norm(c.res)) { if (++bad <= 3) console.error("DIFF " + c.fn + "\n  want " + norm(c.res).slice(0, 300) + "\n  got  " + JSON.stringify(r).slice(0, 300)); }
}
// the page's loader (site/pq-lib.js) over this build: window.CVPQ as the page uses it, undefined arguments included
vm.runInContext(readFileSync("site/pq-lib.js", "utf8"), ctx);
const P = await ctx.CVPQReady;
const g = P.grade("www.acme.ca", [{ host: "acme.ca", port: 443, pq: true }, { host: "mail.acme.ca", port: 993, pq: false }]);
if (g.letter !== "C" || P.base("https://WWW.Acme.ca/x") !== "acme.ca" || P.toHash("acme.ca", true, undefined) !== "#d=acme.ca&s=1&p=0" || P.SUBS.length !== 17 || P.retryable(undefined) !== null) { console.error("the page's loader gives wrong answers"); bad++; }
const consts = JSON.parse(w.consts());
if (!Array.isArray(consts.SUBS) || consts.MAX_BULK !== 25) { console.error("constants wrong"); bad++; }
console.log(bad ? bad + " of " + cases.length + " differ" : "WebAssembly build: all " + cases.length + " pinned cases the same, interface " + w.abi());
process.exit(bad ? 1 : 0);
