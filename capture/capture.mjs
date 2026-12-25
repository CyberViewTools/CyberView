// One-off source capture, run on GitHub's network from the capture branch only (never merged to main).
// Reads capture/urls.json ([{ key, url, meta_only? }]), asks each host's robots.txt first, and fetches each
// allowed https URL once with an identifying User-Agent. Saves the reply and a meta line under capture/out/.
// Reads only. A refusal (401, 403, 429, robots disallow) is recorded and never retried or worked around.
import fs from "node:fs";
import path from "node:path";

const UA = "CyberView source probe (+https://cyberview.tools)";
const MAX = 8 * 1024 * 1024, TIMEOUT = 40000;
const OUT = "capture/out";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** Pure: is `p` (path + query) allowed by robots.txt text for our token or "*"? Longest match wins, Allow on a tie. */
export function robotsAllows(text, p, token = "cyberview") {
  const groups = []; let cur = null, lastWasAgent = false;
  for (const raw of String(text || "").split(/\r?\n/)) {
    const line = raw.replace(/#.*$/, "").trim(); if (!line) continue;
    const i = line.indexOf(":"); if (i < 0) continue;
    const k = line.slice(0, i).trim().toLowerCase(), v = line.slice(i + 1).trim();
    if (k === "user-agent") { if (!lastWasAgent) { cur = { agents: [], rules: [] }; groups.push(cur); } cur.agents.push(v.toLowerCase()); lastWasAgent = true; continue; }
    lastWasAgent = false;
    if (cur && (k === "allow" || k === "disallow")) cur.rules.push({ allow: k === "allow", pat: v });
  }
  const mine = groups.filter((g) => g.agents.some((a) => a !== "*" && a && token.includes(a.replace(/[^a-z0-9]/g, "")) && a.replace(/[^a-z0-9]/g, "").length > 2));
  const use = mine.length ? mine : groups.filter((g) => g.agents.includes("*"));
  let best = null;
  for (const g of use) for (const r of g.rules) {
    if (!r.pat) continue;
    const re = new RegExp("^" + r.pat.replace(/[.+?^${}()|[\]\\]/g, (c) => (c === "$" ? "$" : "\\" + c)).replace(/\*/g, ".*").replace(/\\\$$/, "$"));
    if (re.test(p)) { const len = r.pat.length; if (!best || len > best.len || (len === best.len && r.allow)) best = { len, allow: r.allow }; }
  }
  return best ? best.allow : true;
}

function okUrl(u) {
  try { const x = new URL(u); return x.protocol === "https:" && !x.username && /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(x.hostname) && !/^\d+\.\d+\.\d+\.\d+$/.test(x.hostname) && !/(^|\.)(localhost|local|internal)$/i.test(x.hostname); } catch { return false; }
}
async function get(url, max = MAX) {
  const ctl = new AbortController(), t = setTimeout(() => ctl.abort(), TIMEOUT), t0 = Date.now();
  try {
    const res = await fetch(url, { headers: { "user-agent": UA, accept: "*/*" }, signal: ctl.signal, redirect: "follow" });
    const chunks = []; let n = 0, cut = false;
    if (res.body) for await (const c of res.body) { n += c.length; if (n > max) { cut = true; ctl.abort(); break; } chunks.push(c); }
    return { status: res.status, type: res.headers.get("content-type") || "", final_url: res.url, bytes: Math.min(n, max), cut, ms: Date.now() - t0, body: Buffer.concat(chunks) };
  } catch (e) { return { status: 0, error: String(e && (e.cause?.code || e.name || e.message)).slice(0, 80), ms: Date.now() - t0, body: Buffer.alloc(0) }; }
  finally { clearTimeout(t); }
}

async function main() {
  const list = JSON.parse(fs.readFileSync("capture/urls.json", "utf8"));
  fs.mkdirSync(OUT, { recursive: true });
  const robots = new Map(), lastHit = new Map(), meta = [];
  for (const it of list) {
    const key = String(it.key || "").replace(/[^a-z0-9._-]/gi, "_").slice(0, 80), url = String(it.url || "");
    const row = { key, url };
    if (!key || !okUrl(url)) { meta.push({ ...row, skipped: "not a public https URL" }); continue; }
    const u = new URL(url), host = u.host;
    if (!robots.has(host)) {
      const r = await get(`https://${host}/robots.txt`, 512 * 1024);
      robots.set(host, { status: r.status, text: r.status === 200 && !/html/i.test(r.type) ? r.body.toString("utf8") : "" });
      fs.writeFileSync(path.join(OUT, `robots.${host.replace(/[^a-z0-9.-]/gi, "_")}.txt`), `# status ${r.status} ${r.type}\n` + robots.get(host).text);
    }
    const rb = robots.get(host);
    row.robots_status = rb.status;
    if (!robotsAllows(rb.text, u.pathname + u.search)) { meta.push({ ...row, skipped: "robots.txt disallows this path" }); continue; }
    const wait = 1500 - (Date.now() - (lastHit.get(host) || 0)); if (wait > 0) await sleep(wait);
    const r = await get(url, it.meta_only ? 256 * 1024 : MAX); lastHit.set(host, Date.now());
    Object.assign(row, { status: r.status, type: r.type, final_url: r.final_url, bytes: r.bytes, cut: r.cut || undefined, ms: r.ms, error: r.error });
    if (r.status === 200 && !it.meta_only) fs.writeFileSync(path.join(OUT, key + ".body"), r.body);
    if (it.meta_only && r.body.length) row.magic = r.body.subarray(0, 4).toString("hex");
    meta.push(row);
    console.log(`${row.status || row.error} ${row.bytes || 0}b ${key} ${url}`);
  }
  fs.writeFileSync(path.join(OUT, "meta.json"), JSON.stringify(meta, null, 1));
}
if (process.argv[1] && process.argv[1].endsWith("capture.mjs")) main();
