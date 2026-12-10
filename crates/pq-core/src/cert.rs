//! The certificate a server serves: one TLS 1.2-only hello (in TLS 1.2 the certificate is sent in the clear), read up to
//! the Certificate message, and a minimal DER reader for each certificate. A port of certAnswer, parseCert and certProbe.

use crate::net::{open, Conn, Net, MAX_READ};
use crate::tls::{client_hello, HelloOpts, HRR_RANDOM};
use serde_json::{json, Map, Value};

fn oid_name(o: &str) -> Option<&'static str> {
    Some(match o {
        "1.2.840.113549.1.1.1" => "RSA", "1.2.840.10045.2.1" => "EC", "1.3.101.112" => "Ed25519", "1.3.101.113" => "Ed448",
        "1.2.840.10045.3.1.7" => "P-256", "1.3.132.0.34" => "P-384", "1.3.132.0.35" => "P-521",
        "1.2.840.113549.1.1.5" => "sha1WithRSAEncryption", "1.2.840.113549.1.1.11" => "sha256WithRSAEncryption", "1.2.840.113549.1.1.12" => "sha384WithRSAEncryption",
        "1.2.840.113549.1.1.13" => "sha512WithRSAEncryption", "1.2.840.113549.1.1.10" => "RSASSA-PSS", "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256", "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384", "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44", "2.16.840.1.101.3.4.3.18" => "ML-DSA-65", "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => return None,
    })
}
/// Is an algorithm name or OID post-quantum (ML-DSA or SLH-DSA)?
pub fn pq_sig(s: &str) -> bool {
    if s.starts_with("ML-DSA") || s.starts_with("SLH-DSA") { return true; }
    s.strip_prefix("2.16.840.1.101.3.4.3.").and_then(|n| n.parse::<u32>().ok()).is_some_and(|n| (17..=31).contains(&n))
}

#[derive(Clone, Copy)]
struct Tlv { tag: u8, start: usize, end: usize }
fn tlv(b: &[u8], at: usize) -> Option<Tlv> {
    if at + 2 > b.len() { return None; }
    let tag = b[at]; let mut len = b[at + 1] as usize; let mut p = at + 2;
    if len & 0x80 != 0 {
        let n = len & 0x7f;
        if !(1..=4).contains(&n) || p + n > b.len() { return None; }
        len = 0; for i in 0..n { len = len * 256 + b[p + i] as usize; } p += n;
    }
    if p + len > b.len() { return None; }
    Some(Tlv { tag, start: p, end: p + len })
}
fn kids(b: &[u8], n: Tlv) -> Vec<Tlv> { let mut out = vec![]; let mut p = n.start; while p < n.end { match tlv(b, p) { Some(k) => { p = k.end; out.push(k); } None => break } } out }
fn oid(b: &[u8], n: Tlv) -> String {
    let v = &b[n.start..n.end];
    if v.is_empty() { return String::new(); }
    let mut parts: Vec<u64> = vec![(v[0] / 40) as u64, (v[0] % 40) as u64];
    let mut x: u64 = 0;
    for c in &v[1..] { x = x.wrapping_mul(128) + (c & 0x7f) as u64; if c & 0x80 == 0 { parts.push(x); x = 0; } }
    parts.iter().map(|p| p.to_string()).collect::<Vec<_>>().join(".")
}
fn text(b: &[u8], n: Tlv) -> String {
    String::from_utf8_lossy(&b[n.start..n.end]).chars().filter(|c| c.is_ascii_alphanumeric() || " _.,&()'@-".contains(*c)).take(80).collect()
}
fn name_of(b: &[u8], n: Tlv) -> String {
    let (mut cn, mut o) = (String::new(), String::new());
    for set in kids(b, n) { for atv in kids(b, set) {
        let k = kids(b, atv);
        if k.len() < 2 || k[0].tag != 6 { continue; }
        match oid(b, k[0]).as_str() { "2.5.4.3" => cn = text(b, k[1]), "2.5.4.10" => o = text(b, k[1]), _ => {} }
    } }
    if cn.is_empty() { o } else { cn }
}
fn time(b: &[u8], n: Tlv) -> Value {
    let t: String = b[n.start..n.end].iter().map(|c| *c as char).collect();
    let utc = n.tag == 0x17;
    let digits = if utc { 12 } else { 14 };
    if t.len() != digits + 1 || !t.ends_with('Z') || !t[..digits].chars().all(|c| c.is_ascii_digit()) { return Value::Null; }
    let num = |a: usize, l: usize| t[a..a + l].parse::<u32>().unwrap_or(0);
    let (y, rest) = if utc { let yy = num(0, 2); (if yy >= 50 { 1900 + yy } else { 2000 + yy }, 2) } else { (num(0, 4), 4) };
    Value::String(format!("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z", y, num(rest, 2), num(rest + 2, 2), num(rest + 4, 2), num(rest + 6, 2), num(rest + 8, 2)))
}

/// A DER certificate -> { subject, issuer, not_before, not_after, key, sig, curve?, key_bits?, pq_key, pq_sig } or None.
pub fn parse_cert(b: &[u8]) -> Option<Value> {
    let cert = tlv(b, 0)?; if cert.tag != 0x30 { return None; }
    let ck = kids(b, cert); let (tbs, sig_alg) = (*ck.first()?, *ck.get(1)?);
    let mut f = kids(b, tbs);
    if f.first().map(|x| x.tag) == Some(0xa0) { f.remove(0); }
    let (issuer, validity, subject, spki) = (*f.get(2)?, *f.get(3)?, *f.get(4)?, *f.get(5)?);
    let sig_oid = oid(b, *kids(b, sig_alg).first()?);
    let sk = kids(b, spki); let (alg, bits) = (*sk.first()?, *sk.get(1)?);
    let alg_k = kids(b, alg); let key_oid = oid(b, *alg_k.first()?);
    let key = oid_name(&key_oid).map(String::from).unwrap_or(key_oid.clone());
    let sig = oid_name(&sig_oid).map(String::from).unwrap_or(sig_oid.clone());
    let v = kids(b, validity);
    let mut m = Map::new();
    m.insert("subject".into(), json!(name_of(b, subject)));
    m.insert("issuer".into(), json!(name_of(b, issuer)));
    m.insert("not_before".into(), v.first().map_or(Value::Null, |x| time(b, *x)));
    m.insert("not_after".into(), v.get(1).map_or(Value::Null, |x| time(b, *x)));
    m.insert("key".into(), json!(key));
    m.insert("sig".into(), json!(sig));
    if key_oid == "1.2.840.10045.2.1" { if let Some(c) = alg_k.get(1).filter(|c| c.tag == 6) { let co = oid(b, *c); m.insert("curve".into(), json!(oid_name(&co).map(String::from).unwrap_or(co))); } }
    if key_oid == "1.2.840.113549.1.1.1" {
        if let Some(md) = tlv(b, bits.start + 1).and_then(|rsa| kids(b, rsa).first().copied()) {
            let mut st = md.start; while st < md.end && b[st] == 0 { st += 1; }
            if st < md.end { m.insert("key_bits".into(), json!((md.end - st) * 8 - b[st].leading_zeros() as usize)); }
        }
    }
    m.insert("pq_key".into(), json!(pq_sig(&key)));
    m.insert("pq_sig".into(), json!(pq_sig(&sig)));
    Some(Value::Object(m))
}

enum CertAns { Need, Alert, Error(String), Chain(Vec<Vec<u8>>) }
fn cert_answer(b: &[u8]) -> CertAns {
    let (mut i, mut hs) = (0usize, Vec::<u8>::new());
    while i + 5 <= b.len() {
        let typ = b[i]; let len = ((b[i + 3] as usize) << 8) | b[i + 4] as usize;
        if i + 5 + len > b.len() { break; }
        if typ == 21 { return CertAns::Alert; }
        if typ != 22 { return CertAns::Error(format!("unexpected-record-{}", typ)); }
        hs.extend_from_slice(&b[i + 5..i + 5 + len]); i += 5 + len;
    }
    let mut p = 0usize;
    while p + 4 <= hs.len() {
        let t = hs[p]; let l = ((hs[p + 1] as usize) << 16) | ((hs[p + 2] as usize) << 8) | hs[p + 3] as usize;
        if p + 4 + l > hs.len() { return CertAns::Need; }
        let m = &hs[p + 4..p + 4 + l];
        if t == 2 && m.get(2..34) == Some(&HRR_RANDOM[..]) { return CertAns::Error("hrr".into()); }
        if t == 11 && m.len() >= 3 {
            let total = ((m[0] as usize) << 16) | ((m[1] as usize) << 8) | m[2] as usize;
            let (mut q, mut chain) = (3usize, Vec::new());
            while q + 3 <= m.len().min(3 + total) && chain.len() < 5 {
                let cl = ((m[q] as usize) << 16) | ((m[q + 1] as usize) << 8) | m[q + 2] as usize;
                chain.push(m[(q + 3).min(m.len())..(q + 3 + cl).min(m.len())].to_vec()); q += 3 + cl;
            }
            return CertAns::Chain(chain);
        }
        p += 4 + l;
    }
    if b.len() > MAX_READ * 2 { CertAns::Error("too-long".into()) } else { CertAns::Need }
}

/// The served-certificate test -> { tls12, chain } | { tls12: false } | { tls12: null, error } | { error }.
pub async fn cert_probe<N: Net>(net: &N, host: &str, port: u16) -> Value {
    let mut s = match open(net, host, port).await { Ok(s) => s, Err(e) => return json!({ "error": crate::tls::open_error(&e) }) };
    let alpn = port == 443 || port == 8443;
    if s.write(&client_hello(host, &[0x001d, 0x0017, 0x0018], HelloOpts { tls12: false, alpn, only12: true })).await.is_err() { return json!({ "error": "read" }); }
    let mut buf = Vec::new();
    loop {
        match s.read().await {
            Err(e) => return json!({ "error": if e == "timeout" { "timeout" } else { "read" } }),
            Ok(None) => return json!({ "tls12": null, "error": "closed" }),
            Ok(Some(c)) => buf.extend(c),
        }
        match cert_answer(&buf) {
            CertAns::Need => { if buf.len() > MAX_READ * 2 { return json!({ "error": "too-long" }); } }
            CertAns::Alert => return json!({ "tls12": false }),
            CertAns::Error(e) => return json!({ "error": e }),
            CertAns::Chain(ch) => return json!({ "tls12": true, "chain": ch.iter().filter_map(|d| parse_cert(d)).collect::<Vec<_>>() }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn post_quantum_signature_names() {
        assert!(pq_sig("ML-DSA-65") && pq_sig("2.16.840.1.101.3.4.3.20") && !pq_sig("2.16.840.1.101.3.4.3.2") && !pq_sig("sha256WithRSAEncryption"));
    }
}
