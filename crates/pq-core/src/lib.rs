//! CyberView's post-quantum check, one Rust library for every place it runs (owner, 2026-12-10): the Cloud Run service
//! (services/pq-probe), the Cloudflare Worker and the website. The handshake test (tls, ssh, cert) talks to servers only
//! through the `Net` and `Conn` traits in `net`, so each place plugs in its own sockets and the answers are the same code.

pub mod cert;
pub mod net;
pub mod route;
pub mod ssh;
pub mod tls;

use serde_json::{json, Value};

/// The ports the handshake test may open: TLS ports, SSH, and the STARTTLS mail ports.
pub const PORTS: [u16; 12] = [443, 8443, 853, 993, 995, 465, 10443, 4443, 22, 587, 143, 110];
const BLOCKED_SUFFIXES: [&str; 12] = ["localhost", "local", "internal", "intranet", "lan", "home", "corp", "test", "example", "invalid", "onion", "arpa"];

/// A plain public hostname, lowercased, or None (the Worker's cleanHost rule for a name already stripped of scheme and path).
pub fn clean_host(s: &str) -> Option<String> {
    let s = s.trim().trim_end_matches('.').to_ascii_lowercase();
    if s.is_empty() || s.len() > 253 { return None; }
    let labels: Vec<&str> = s.split('.').collect();
    if labels.len() < 2 { return None; }
    for (i, l) in labels.iter().enumerate() {
        let last = i == labels.len() - 1;
        if l.is_empty() || l.len() > 63 || l.starts_with('-') || l.ends_with('-') || !l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') { return None; }
        if last && (l.len() < 2 || !l.starts_with(|c: char| c.is_ascii_lowercase())) { return None; }
    }
    if BLOCKED_SUFFIXES.contains(labels.last().unwrap()) { return None; }
    Some(s)
}

fn short(e: &str) -> String { e.chars().take(20).collect() }

/// The whole test for one name and port -> the JSON body the website reads (without `checked_at`, which the caller adds
/// from its own clock): { host, port, ssh, error } on 22, else { host, port, starttls, tls, error, cert? }.
/// `with_cert` adds the served certificate (a TLS 1.2-only hello), skipped when the connection itself failed.
pub async fn probe<N: net::Net>(n: &N, host: &str, port: u16, with_cert: bool) -> Value {
    if port == 22 {
        return match ssh::ssh_probe(n, host).await {
            Ok(v) => json!({ "host": host, "port": port, "ssh": v, "error": null }),
            Err(e) => json!({ "host": host, "port": port, "ssh": null, "error": short(&e) }),
        };
    }
    let starttls = net::starttls_of(port);
    let out = tls::tls_probe(n, host, port).await;
    let mut body = match &out {
        Ok(v) => json!({ "host": host, "port": port, "starttls": starttls, "tls": v.to_json(), "error": null }),
        Err(e) => json!({ "host": host, "port": port, "starttls": starttls, "tls": null, "error": short(e) }),
    };
    if with_cert && port != 22 {
        let skip = matches!(&out, Err(e) if e == "blocked" || e == "connect" || e == "no-starttls");
        body["cert"] = if skip { Value::Null } else { cert::cert_probe(n, host, port).await };
    }
    body
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosts_match_the_worker_rule() {
        assert_eq!(clean_host("Example.COM.").as_deref(), Some("example.com"));
        for bad in ["localhost", "a.local", "x.internal", "10.0.0.1", "exa mple.com", "-a.com", "a.b", "", "example"] { assert!(clean_host(bad).is_none(), "{bad}"); }
        assert!(clean_host("mail.cyberview.tools").is_some());
    }
}
