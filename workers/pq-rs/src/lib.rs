//! CyberView's post-quantum handshake test on Cloudflare, in Rust (owner, 2026-12-10): the Worker "cyberview-pq-probe" on
//! the route cyberview.tools/api/pq/probe*, which is more specific than the JavaScript Worker's /api/pq/* and so takes that
//! one path over. GET /api/pq/probe?host=<name>[&port=<n>][&cert=1][&fresh=1] -> the same JSON the page has always read.
//! All the test logic is crates/pq-core; this file only gives it Cloudflare's sockets (connect()), cache, DNS over HTTPS
//! and the call to the copy outside Cloudflare (services/pq-probe on Cloud Run, Worker secrets PQ_PROBE_URL and
//! PQ_PROBE_KEY) for the sites Cloudflare will not let a Worker connect to. Blind: nothing of the visitor is sent on or
//! logged (observability is off in wrangler.toml); only the hostname and port leave this Worker.

use futures_util::future::{select, Either};
use pq_core::net::{Conn, Net};
use pq_core::route;
use serde_json::{json, Value};
use std::future::Future;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use worker::*;

const CONNECT_MS: f64 = 7000.0;
const DOH: &str = "https://cloudflare-dns.com/dns-query";

fn now_ms() -> f64 { Date::now().as_millis() as f64 }
fn iso(ms: f64) -> String { String::from(js_sys::Date::new(&ms.into()).to_iso_string()).chars().take(19).collect::<String>() + "Z" }
fn parse_iso(s: &str) -> Option<f64> { let d = js_sys::Date::parse(s); if d.is_nan() { None } else { Some(d) } }

/// Runs `f` until `deadline` (ms since the epoch); None on time out.
async fn until<F: Future>(deadline: f64, f: F) -> Option<F::Output> {
    let left = deadline - now_ms();
    if left <= 0.0 { return None; }
    let d = Delay::from(Duration::from_millis(left as u64));
    futures_util::pin_mut!(f);
    match select(f, d).await { Either::Left((v, _)) => Some(v), Either::Right(_) => None }
}

struct CfConn { s: Option<Socket>, deadline: f64 }
impl Conn for CfConn {
    async fn write(&mut self, b: &[u8]) -> std::result::Result<(), String> {
        let Some(s) = self.s.as_mut() else { return Err("read".into()) };
        match until(self.deadline, s.write_all(b)).await { None => Err("timeout".into()), Some(Err(_)) => Err("read".into()), Some(Ok(())) => Ok(()) }
    }
    async fn read(&mut self) -> std::result::Result<Option<Vec<u8>>, String> {
        let Some(s) = self.s.as_mut() else { return Ok(None) };
        let mut buf = vec![0u8; 16384];
        match until(self.deadline, s.read(&mut buf)).await {
            None => Err("timeout".into()),
            Some(Err(_)) | Some(Ok(0)) => Ok(None),
            Some(Ok(n)) => { buf.truncate(n); Ok(Some(buf)) }
        }
    }
}
impl Drop for CfConn {
    fn drop(&mut self) {
        if let Some(mut s) = self.s.take() { wasm_bindgen_futures::spawn_local(async move { let _ = s.close().await; }); }
    }
}

/// Cloudflare's connect(): plain TCP, closed with the request. Cloudflare's own addresses are refused by the runtime.
struct CfNet;
impl Net for CfNet {
    type C = CfConn;
    async fn connect(&self, host: &str, port: u16) -> std::result::Result<CfConn, String> {
        let deadline = now_ms() + CONNECT_MS;
        let why = |e: &str| { let m = e.to_ascii_lowercase(); if ["cloudflare", "prohibit", "not allowed", "blocked"].iter().any(|w| m.contains(w)) { "blocked" } else if m.contains("timeout") { "timeout" } else { "connect" }.to_string() };
        let s = Socket::builder().secure_transport(SecureTransport::Off).allow_half_open(false).connect(host, port).map_err(|e| why(&e.to_string()))?;
        match until(deadline, s.opened()).await {
            None => Err("timeout".into()),
            Some(Err(e)) => Err(why(&e.to_string())),
            Some(Ok(_)) => Ok(CfConn { s: Some(s), deadline }),
        }
    }
}

fn reply(status: u16, v: &Value, cache: &str) -> Result<Response> {
    let h = Headers::new();
    h.set("content-type", "application/json; charset=utf-8")?;
    h.set("cache-control", cache)?;
    h.set("x-content-type-options", "nosniff")?;
    h.set("cross-origin-resource-policy", "same-origin")?;
    h.set("referrer-policy", "no-referrer")?;
    h.set("x-cyberview-engine", "rust")?;
    Ok(Response::ok(v.to_string())?.with_status(status).with_headers(h))
}

async fn get_json(url: &str, headers: &[(&str, &str)], deadline: f64) -> Option<(u16, Value)> {
    let h = Headers::new();
    for (k, v) in headers { h.set(k, v).ok()?; }
    let mut init = RequestInit::new();
    init.with_method(Method::Get).with_headers(h);
    let req = Request::new_with_init(url, &init).ok()?;
    let mut r = until(deadline, Fetch::Request(req).send()).await?.ok()?;
    let code = r.status_code();
    let v = until(deadline, r.json::<Value>()).await?.unwrap_or(Value::Null);
    Some((code, v))
}

/// Does the name have an address? (A, then AAAA, at Cloudflare's resolver) None when unknown.
async fn resolves(host: &str) -> Option<bool> {
    let one = |t: &'static str| { let u = format!("{DOH}?name={host}&type={t}"); async move { get_json(&u, &[("accept", "application/dns-json")], now_ms() + 5000.0).await.and_then(|(c, v)| if (200..300).contains(&c) { route::has_address(&v) } else { None }) } };
    let a = one("A").await;
    if a == Some(true) { return Some(true); }
    route::resolves(a, one("AAAA").await)
}

/// The copy outside Cloudflare, asked only when this Worker could not connect.
async fn outside(env: &Env, host: &str, port: u16, with_cert: bool) -> Option<Value> {
    let base = env.secret("PQ_PROBE_URL").ok()?.to_string();
    let key = env.secret("PQ_PROBE_KEY").ok()?.to_string();
    let base = base.trim_end_matches('/');
    if !base.starts_with("https://") || base[8..].is_empty() || !base[8..].chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') || key.len() < 32 { return None; }
    let url = format!("{base}/probe?host={host}&port={port}{}", if with_cert { "&cert=1" } else { "" });
    let auth = format!("Bearer {key}");
    let (code, v) = get_json(&url, &[("authorization", &auth), ("accept", "application/json")], now_ms() + 55_000.0).await?;
    if code != 200 { return None; }
    route::take_outside(&v, host, port, with_cert)
}

#[event(fetch)]
async fn fetch(req: Request, env: Env, ctx: Context) -> Result<Response> {
    if req.method() != Method::Get { return reply(405, &json!({ "error": "method-not-allowed" }), "no-store"); }
    let url = req.url()?;
    if url.path() != "/api/pq/probe" { return reply(404, &json!({ "error": "not-found" }), "no-store"); }
    let q = |k: &str| url.query_pairs().find(|(n, _)| n == k).map(|(_, v)| v.into_owned());
    let Some(host) = q("host").as_deref().and_then(route::clean_input) else { return reply(400, &json!({ "error": "bad-host" }), "no-store") };
    let Some(port) = route::clean_port(q("port").as_deref()) else { return reply(400, &json!({ "error": "bad-port" }), "no-store") };
    let with_cert = q("cert").as_deref() == Some("1") && port != 22;
    let fresh = q("fresh").as_deref() == Some("1");
    let origin = url.origin().ascii_serialization();
    let key = route::cache_key(&origin, &host, port, with_cert);
    let cache = Cache::default();
    if let Ok(Some(mut hit)) = cache.get(key.as_str(), false).await {
        if !fresh { return Ok(hit); }
        let body: Value = hit.cloned()?.json().await.unwrap_or(Value::Null);
        if route::fresh_enough(&body, now_ms(), parse_iso) { return Ok(hit); }
    }
    if resolves(&host).await == Some(false) {
        return reply(200, &json!({ "host": host, "port": port, "exists": false, "checked_at": iso(now_ms()) }), "public, max-age=600");
    }
    let mut body = pq_core::probe(&CfNet, &host, port, with_cert).await;
    if route::needs_outside(&body) {
        if let Some(o) = outside(&env, &host, port, with_cert).await { body = o; }
    }
    body["checked_at"] = json!(iso(now_ms()));
    let ttl = if body.get("error").is_some_and(|e| !e.is_null()) { route::ERROR_TTL_SECS } else { route::TTL_SECS };
    let mut res = reply(200, &body, &format!("public, max-age={ttl}"))?;
    let copy = res.cloned()?;
    ctx.wait_until(async move { let _ = Cache::default().put(key.as_str(), copy).await; });
    Ok(res)
}
