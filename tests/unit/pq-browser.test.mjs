// Unit tests for the Post-quantum check's real-browser scan (workers/pq/src/browser.mjs): what is kept from a Cloudflare
// URL Scanner result, and the submit-and-poll flow. node --test; fetch stubbed.
import { test } from "node:test";
import assert from "node:assert/strict";
import { fromScan, pickHeaders, browserScan, URLSCAN } from "../../workers/pq/src/browser.mjs";

const ACCOUNT = "0123456789abcdef0123456789abcdef";
const result = {
  task: { time: "2026-12-06T07:00:00Z" },
  page: { url: "https://www.acme.ca/", history: [{}, {}] },
  data: {
    requests: [
      { response: { response: { url: "https://acme.ca/", status: 301, headers: {} } } },
      { response: { response: { url: "https://www.acme.ca/", status: 200, mimeType: "text/html",
        headers: { "Strict-Transport-Security": "max-age=47474747; includeSubDomains; preload", "X-Frame-Options": "SAMEORIGIN", "Set-Cookie": "secret=1", Server: "Server" },
        securityDetails: { protocol: "TLS 1.3", keyExchangeGroup: "X25519MLKEM768", cipher: "AES_128_GCM", issuer: "Amazon RSA 2048 M02", validTo: 1798761599 } } } },
    ],
    cookies: [{ name: "a", secure: true, httpOnly: true }, { name: "b", secure: false, httpOnly: false }],
  },
  verdicts: { overall: { malicious: false } },
};

test("pickHeaders keeps only the security headers, lower-cased; never cookies", () => {
  assert.deepEqual(pickHeaders({ "X-Frame-Options": "DENY", "Set-Cookie": "x", "Content-Security-Policy": ["a", "b"] }), { "x-frame-options": "DENY", "content-security-policy": "a, b" });
});

test("fromScan reads the main page: final address, headers, TLS key exchange, cookies", () => {
  const f = fromScan(result, "acme.ca");
  assert.equal(f.final_host, "www.acme.ca"); assert.equal(f.on_domain, true); assert.equal(f.redirects, 2); assert.equal(f.status, 200);
  assert.equal(f.headers["strict-transport-security"], "max-age=47474747; includeSubDomains; preload");
  assert.equal(f.headers["set-cookie"], undefined);
  assert.deepEqual(f.tls, { protocol: "TLS 1.3", kex: "X25519MLKEM768", pq: true, cipher: "AES_128_GCM", issuer: "Amazon RSA 2048 M02", valid_to: "2026-12-31T23:59:59Z" });
  assert.deepEqual(f.cookies, { total: 2, insecure: 1, no_httponly: 1 });
  assert.equal(f.malicious, false); assert.equal(f.scanned_at, "2026-12-06T07:00:00Z");
  assert.equal(fromScan({ page: {}, data: { requests: [] } }, "acme.ca"), null);
});

test("browserScan submits an Unlisted scan, waits for it, and needs its token", async () => {
  assert.deepEqual(await browserScan("acme.ca", {}), { domain: "acme.ca", error: "not-configured" });
  const id = "11111111-2222-3333-4444-555555555555";
  let polls = 0, body = null;
  globalThis.fetch = async (u, init = {}) => {
    const s = String(u);
    assert.equal(init.headers.authorization, "Bearer tok");
    if (s === URLSCAN(ACCOUNT) + "scan") { body = JSON.parse(init.body); return new Response(JSON.stringify({ uuid: id })); }
    if (s === URLSCAN(ACCOUNT) + "result/" + id) return ++polls < 3 ? new Response("{}", { status: 404 }) : new Response(JSON.stringify(result));
    throw new Error(s);
  };
  const out = await browserScan("acme.ca", { URLSCAN_API_TOKEN: "tok", CF_ACCOUNT_ID: ACCOUNT }, async () => {});
  assert.deepEqual(body, { url: "https://acme.ca/", visibility: "Unlisted" });
  assert.equal(polls, 3); assert.equal(out.browser.tls.pq, true);
  globalThis.fetch = async (u) => (String(u).endsWith("/scan") ? new Response(JSON.stringify({ uuid: id })) : new Response("{}", { status: 404 }));
  assert.equal((await browserScan("acme.ca", { URLSCAN_API_TOKEN: "tok", CF_ACCOUNT_ID: ACCOUNT }, async () => {})).error, "still-scanning");
});

test("a bot challenge or the scanner's own certificate is not reported as the site's", () => {
  const ch = JSON.parse(JSON.stringify(result));
  const m = ch.data.requests[1].response.response;
  m.status = 202; m.headers = { Server: "CloudFront" }; m.securityDetails = { protocol: "TLS 1.3", keyExchangeGroup: "X25519MLKEM768", issuer: "", validTo: 1830000000 };
  const f = fromScan(ch, "acme.ca");
  assert.equal(f.challenged, true); assert.deepEqual(f.headers, {}); assert.equal(f.tls, null);
  assert.equal(fromScan(result, "acme.ca").challenged, false);
});
