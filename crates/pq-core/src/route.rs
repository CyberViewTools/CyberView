//! The website's /api/pq/probe rules, kept here so they are tested natively and the Worker's Rust code only wires them to
//! Cloudflare: what a visitor may ask (a public name, a listed port), the cache key, reading a DNS-over-HTTPS answer, and
//! when an answer from the copy outside Cloudflare (services/pq-probe on Cloud Run) is used.

use serde_json::Value;

/// Raise to stop serving cached answers of an older shape.
pub const ANSWER_V: u32 = 17;
/// An answer is cached an hour; an error five minutes; a Retest skips a cached answer older than this.
pub const TTL_SECS: u32 = 3600;
pub const ERROR_TTL_SECS: u32 = 300;
pub const FRESH_FLOOR_MS: f64 = 300_000.0;

/// A visitor's text -> a lowercase public hostname, or None. Takes "https://Example.com/x" as example.com; refuses a user,
/// password or port in a URL, IP addresses, internal names (the Worker's cleanHost).
pub fn clean_input(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() || s.len() > 300 { return None; }
    let rest = match s.find("://") {
        Some(i) if i > 0 && s[..i].chars().enumerate().all(|(k, c)| if k == 0 { c.is_ascii_lowercase() } else { c.is_ascii_alphanumeric() || "+.-".contains(c) }) => {
            let after = &s[i + 3..];
            let auth = after.split(['/', '?', '#']).next().unwrap_or("");
            if auth.contains('@') || auth.contains(':') { return None; }
            auth.to_string()
        }
        _ => s.split(['/', '?', '#']).next().unwrap_or("").to_string(),
    };
    crate::clean_host(&rest)
}

/// The port asked for: 443 when not given, a listed port, else None.
pub fn clean_port(raw: Option<&str>) -> Option<u16> {
    match raw { None | Some("") => Some(443), Some(p) => p.parse::<u16>().ok().filter(|n| crate::PORTS.contains(n)) }
}

/// The edge cache key for an answer.
pub fn cache_key(origin: &str, host: &str, port: u16, with_cert: bool) -> String {
    format!("{origin}/api/pq/probe?host={host}&port={port}{}&v={ANSWER_V}", if with_cert { "&cert=1" } else { "" })
}

/// A DNS-over-HTTPS JSON answer -> Some(true) (has an address), Some(false) (no such name, or no address), None (unknown).
pub fn has_address(doh: &Value) -> Option<bool> {
    let st = doh.get("Status")?.as_i64()?;
    if st == 3 { return Some(false); }
    if st != 0 { return None; }
    Some(doh.get("Answer").and_then(|a| a.as_array()).is_some_and(|a| a.iter().any(|x| matches!(x.get("type").and_then(|t| t.as_i64()), Some(1) | Some(28)))))
}
/// The A answer, then the AAAA answer (None when not asked or unknown) -> does the name resolve? (resolves() in the Worker)
pub fn resolves(a: Option<bool>, aaaa: Option<bool>) -> Option<bool> {
    if a == Some(true) || aaaa == Some(true) { return Some(true); }
    if a == Some(false) || aaaa == Some(false) { Some(false) } else { None }
}

/// Did the Worker's own test fail to connect (so the copy outside Cloudflare should be asked)?
pub fn needs_outside(body: &Value) -> bool { matches!(body.get("error").and_then(|e| e.as_str()), Some("blocked") | Some("connect")) }

/// The outside copy's answer, checked and reduced to the fields the page reads, marked `via: "outside"`; None when it is
/// for another name or port, or failed the same way.
pub fn take_outside(o: &Value, host: &str, port: u16, with_cert: bool) -> Option<Value> {
    if o.get("host").and_then(|h| h.as_str()) != Some(host) || o.get("port").and_then(|p| p.as_u64()) != Some(port as u64) || needs_outside(o) { return None; }
    let obj = |k: &str| o.get(k).filter(|v| v.is_object()).cloned().unwrap_or(Value::Null);
    let err = o.get("error").and_then(|e| e.as_str()).map(|e| Value::String(e.chars().take(20).collect())).unwrap_or(Value::Null);
    let mut m = serde_json::Map::new();
    m.insert("host".into(), Value::String(host.into()));
    m.insert("port".into(), Value::from(port));
    if port == 22 { m.insert("ssh".into(), obj("ssh")); }
    else {
        m.insert("starttls".into(), crate::net::starttls_of(port).map_or(Value::Null, |s| Value::String(s.into())));
        m.insert("tls".into(), obj("tls"));
    }
    m.insert("error".into(), err);
    if with_cert && port != 22 { m.insert("cert".into(), obj("cert")); }
    m.insert("via".into(), Value::String("outside".into()));
    Some(Value::Object(m))
}

/// Is a cached answer recent enough to serve to a Retest? (checked_at within five minutes)
pub fn fresh_enough(cached: &Value, now_ms: f64, parse_iso_ms: impl Fn(&str) -> Option<f64>) -> bool {
    cached.get("checked_at").and_then(|c| c.as_str()).and_then(parse_iso_ms).is_some_and(|at| now_ms - at < FRESH_FLOOR_MS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn input_rules_match_the_worker() {
        assert_eq!(clean_input("https://WWW.Acme.ca/x?y").as_deref(), Some("www.acme.ca"));
        assert_eq!(clean_input(" Example.com ").as_deref(), Some("example.com"));
        assert_eq!(clean_input("example.com/path#a").as_deref(), Some("example.com"));
        for bad in ["https://u:p@example.com", "https://example.com:8443/", "10.0.0.1", "localhost", "x.internal", "", "a.b"] { assert!(clean_input(bad).is_none(), "{bad}"); }
        assert_eq!(clean_port(None), Some(443)); assert_eq!(clean_port(Some("22")), Some(22)); assert_eq!(clean_port(Some("3389")), None); assert_eq!(clean_port(Some("x")), None);
    }
    #[test]
    fn dns_answers() {
        assert_eq!(has_address(&json!({"Status":0,"Answer":[{"type":5},{"type":1}]})), Some(true));
        assert_eq!(has_address(&json!({"Status":0,"Answer":[{"type":5}]})), Some(false));
        assert_eq!(has_address(&json!({"Status":3})), Some(false));
        assert_eq!(has_address(&json!({"Status":2})), None);
        assert_eq!(has_address(&json!(null)), None);
        assert_eq!(resolves(Some(false), Some(true)), Some(true));
        assert_eq!(resolves(Some(false), Some(false)), Some(false));
        assert_eq!(resolves(None, None), None);
    }
    #[test]
    fn outside_answers_are_checked() {
        let tls = json!({"tls":"1.3","chosen":"X25519MLKEM768"});
        let o = json!({"host":"a.ca","port":443,"tls":tls,"error":null,"cert":{"tls12":false},"checked_at":"x","extra":1});
        let t = take_outside(&o, "a.ca", 443, true).unwrap();
        assert_eq!(t, json!({"host":"a.ca","port":443,"starttls":null,"tls":tls,"error":null,"cert":{"tls12":false},"via":"outside"}));
        assert!(take_outside(&o, "b.ca", 443, true).is_none());
        assert!(take_outside(&json!({"host":"a.ca","port":443,"tls":null,"error":"connect"}), "a.ca", 443, false).is_none());
        assert!(needs_outside(&json!({"error":"blocked"})) && !needs_outside(&json!({"error":"timeout"})) && !needs_outside(&json!({"error":null})));
        assert_eq!(cache_key("https://cyberview.tools", "a.ca", 587, false), "https://cyberview.tools/api/pq/probe?host=a.ca&port=587&v=17");
    }
}
