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
vm.runInContext(readFileSync(join(dir, "pq_web.js"), "utf8") + "\nglobalThis.wasm_bindgen = wasm_bindgen;", ctx);
const w = ctx.wasm_bindgen;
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
const consts = JSON.parse(w.consts());
if (!Array.isArray(consts.SUBS) || consts.MAX_BULK !== 25) { console.error("constants wrong"); bad++; }
console.log(bad ? bad + " of " + cases.length + " differ" : "WebAssembly build: all " + cases.length + " pinned cases the same, interface " + w.abi());
process.exit(bad ? 1 : 0);
