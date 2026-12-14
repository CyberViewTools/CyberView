//! CyberView's own post-quantum handshake test, run on Google Cloud Run so it can also read sites on Cloudflare's network,
//! which the Cloudflare Worker (workers/pq-rs) may not connect to (Cloudflare blocks Workers' TCP sockets to its own
//! addresses). Both run crates/pq-core. The Worker calls this only when its own connection fails; visitors never call it.
//!
//! GET /probe?host=<name>&port=<n>[&cert=1] with "Authorization: Bearer <PQ_PROBE_KEY>" -> the same JSON body as the
//! Worker's /api/pq/probe. GET /healthz -> "ok".
//! Guards: the key (a Cloud Run secret, compared in constant time; with no key every probe is refused), public hostnames
//! only, the Worker's port list only, one public address per request (private, loopback, link-local, metadata and other
//! non-public addresses are refused, so it cannot be turned on a network from inside), 16 tests at a time, a time limit per
//! connection and per request. Nothing is logged but the start-up line; nothing is stored.

mod net;

use axum::{extract::{Query, State}, http::{header, HeaderMap, StatusCode}, response::{IntoResponse, Response}, routing::get, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::sync::Semaphore;

use pq_core::{clean_host, PORTS};

struct App { key: Option<String>, slots: Semaphore, test_addr: Option<IpAddr> }

#[derive(Deserialize)]
struct Q { host: Option<String>, port: Option<String>, cert: Option<String> }

fn same(a: &[u8], b: &[u8]) -> bool { a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0 }
fn now() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let (days, rem) = (s.div_euclid(86400), s.rem_euclid(86400));
    // civil from days (Howard Hinnant's algorithm)
    let z = days + 719468; let era = z.div_euclid(146097); let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153; let d = doy - (153 * mp + 2) / 5 + 1; let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, m, d, rem / 3600, rem % 3600 / 60, rem % 60)
}
fn reply(code: StatusCode, v: Value) -> Response {
    (code, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store")], v.to_string()).into_response()
}

/// The one public address a request uses: the first public IPv4 address of the name, else the first public IPv6 address.
async fn address(host: &str, port: u16, test: Option<IpAddr>) -> Result<IpAddr, &'static str> {
    if let Some(a) = test { return Ok(a); }
    let addrs: Vec<IpAddr> = match tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((host, port))).await {
        Ok(Ok(it)) => it.map(|s| s.ip()).collect(),
        _ => return Err("dns"),
    };
    if addrs.is_empty() { return Err("dns"); }
    addrs.iter().copied().find(|a| a.is_ipv4() && pq_core::net::public(*a)).or_else(|| addrs.iter().copied().find(|a| pq_core::net::public(*a))).ok_or("private")
}

async fn probe(State(app): State<Arc<App>>, headers: HeaderMap, Query(q): Query<Q>) -> Response {
    let Some(key) = app.key.as_deref() else { return reply(StatusCode::SERVICE_UNAVAILABLE, json!({ "error": "not-configured" })) };
    let given = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).unwrap_or("");
    if !same(given.as_bytes(), key.as_bytes()) { return reply(StatusCode::UNAUTHORIZED, json!({ "error": "unauthorized" })); }
    let Some(host) = q.host.as_deref().and_then(clean_host) else { return reply(StatusCode::BAD_REQUEST, json!({ "error": "bad-host" })) };
    let port: u16 = match q.port.as_deref() { None | Some("") => 443, Some(p) => match p.parse() { Ok(n) if PORTS.contains(&n) => n, _ => return reply(StatusCode::BAD_REQUEST, json!({ "error": "bad-port" })) } };
    let with_cert = q.cert.as_deref() == Some("1") && port != 22;
    let Ok(_slot) = tokio::time::timeout(Duration::from_secs(3), app.slots.acquire()).await else { return reply(StatusCode::TOO_MANY_REQUESTS, json!({ "error": "busy" })) };
    let starttls = pq_core::net::starttls_of(port);
    let addr = match address(&host, port, app.test_addr).await {
        Ok(a) => a,
        Err(e) => {
            let body = if port == 22 { json!({ "host": host, "port": port, "ssh": null, "error": e, "checked_at": now() }) }
                else { json!({ "host": host, "port": port, "starttls": starttls, "tls": null, "error": e, "checked_at": now() }) };
            return reply(StatusCode::OK, body);
        }
    };
    let pinned = net::Pinned { addr };
    let work = async {
        let mut body = pq_core::probe(&pinned, &host, port, with_cert).await;
        body["checked_at"] = json!(now());
        body
    };
    match tokio::time::timeout(Duration::from_secs(50), work).await {
        Ok(v) => reply(StatusCode::OK, v),
        Err(_) => reply(StatusCode::OK, json!({ "host": host, "port": port, "starttls": starttls, "tls": null, "error": "timeout", "checked_at": now() })),
    }
}

#[tokio::main]
async fn main() {
    // PQ_PROBE_TEST_ADDR (tests only, never set on Cloud Run): every name resolves to this address and the server listens on
    // loopback only, so tests/parity.mjs can compare this service with the Worker's code against a local OpenSSL server.
    let test_addr: Option<IpAddr> = std::env::var("PQ_PROBE_TEST_ADDR").ok().and_then(|s| s.parse().ok());
    let key = std::env::var("PQ_PROBE_KEY").ok().filter(|k| k.len() >= 32);
    let app = Arc::new(App { key, slots: Semaphore::new(16), test_addr });
    let router = Router::new()
        .route("/probe", get(probe))
        .route("/healthz", get(|| async { "ok" }))
        .with_state(app.clone());
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let bind = if test_addr.is_some() { "127.0.0.1" } else { "0.0.0.0" };
    let listener = tokio::net::TcpListener::bind((bind, port)).await.expect("bind");
    eprintln!("cyberview-pq-probe listening on {bind}:{port}{}{}", if app.key.is_none() { " (no PQ_PROBE_KEY: every probe is refused)" } else { "" }, if test_addr.is_some() { " (test mode)" } else { "" });
    axum::serve(listener, router).with_graceful_shutdown(async { let _ = tokio::signal::ctrl_c().await; }).await.expect("serve");
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn time_format() { let n = now(); assert_eq!(n.len(), 20); assert!(n.ends_with('Z') && n.starts_with("20")); }
}
