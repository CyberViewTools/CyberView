//! The CBOM download: a CycloneDX 1.6 bill of materials of the cryptography found, made in the browser (site/pq-lib.js L.cbom).

use super::js::*;
use super::plan::service_of;
use serde_json::{json, Value};
use std::collections::BTreeMap;

/// (name, primitive, parameter set, curve, NIST quantum level, classical level)
type Kex = (&'static str, &'static str, Option<&'static str>, Option<&'static str>, u32, u32);
const KEX: [Kex; 14] = [
    ("X25519MLKEM768", "kem", Some("768"), Some("x25519"), 3, 128), ("SecP256r1MLKEM768", "kem", Some("768"), Some("secp256r1"), 3, 128),
    ("SecP384r1MLKEM1024", "kem", Some("1024"), Some("secp384r1"), 5, 192), ("MLKEM512", "kem", Some("512"), None, 1, 128),
    ("MLKEM768", "kem", Some("768"), None, 3, 192), ("MLKEM1024", "kem", Some("1024"), None, 5, 256),
    ("X25519Kyber768Draft00", "kem", Some("768"), Some("x25519"), 3, 128),
    ("X25519", "key-agree", None, Some("x25519"), 0, 128), ("secp256r1", "key-agree", None, Some("secp256r1"), 0, 128),
    ("secp384r1", "key-agree", None, Some("secp384r1"), 0, 192), ("P256", "key-agree", None, Some("secp256r1"), 0, 128),
    ("mlkem768x25519-sha256", "kem", Some("768"), Some("x25519"), 3, 128), ("sntrup761x25519-sha512", "kem", Some("761"), Some("x25519"), 1, 128),
    ("curve25519-sha256", "key-agree", None, Some("x25519"), 0, 128),
];

pub fn cbom(domain: Option<&Value>, rows: &[Value], probe: &Value, p: &Value, serial: Option<&Value>, now: Option<&Value>) -> Value {
    let b = base(domain);
    let mut algs: BTreeMap<String, Value> = BTreeMap::new();
    let mut comps: Vec<Value> = vec![];
    fn alg(algs: &mut BTreeMap<String, Value>, name: &str) -> String {
        let n = take(&keep(name, "@.-"), 60);
        if n.is_empty() { return String::new(); }
        let r = format!("crypto/algorithm/{n}");
        if !algs.contains_key(&r) {
            let key = n.split('@').next().unwrap_or("");
            let k = KEX.iter().find(|k| k.0 == n).or_else(|| KEX.iter().find(|k| k.0 == key));
            let mut ap = json!({ "primitive": k.map_or("unknown", |k| k.1), "cryptoFunctions": if k.is_some_and(|k| k.1 == "kem") { json!(["keygen", "encapsulate", "decapsulate"]) } else { json!(["keygen", "keyderive"]) } });
            if let Some(k) = k {
                if let Some(ps) = k.2 { ap["parameterSetIdentifier"] = json!(ps); }
                if let Some(c) = k.3 { ap["curve"] = json!(c); }
                ap["classicalSecurityLevel"] = json!(k.5); ap["nistQuantumSecurityLevel"] = json!(k.4);
            }
            algs.insert(r.clone(), json!({ "type": "cryptographic-asset", "name": n, "bom-ref": r, "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": ap } }));
        }
        r
    }
    for r in rows {
        if is_false(g(r, "exists")) || !(g(r, "pq").is_boolean() || g(r, "reason").as_str() == Some("tls")) { continue; }
        let ssh = num(at(r, "port")) == 22.0;
        let a = if truthy(g(r, "kex")) { alg(&mut algs, &s(at(r, "kex"))) } else { String::new() };
        let mut props = vec![json!({ "name": "cyberview:host", "value": g(r, "host") }), json!({ "name": "cyberview:port", "value": s(at(r, "port")) }),
            json!({ "name": "cyberview:post-quantum", "value": if is_true(g(r, "pq")) && !truthy(g(r, "draft")) { "true" } else { "false" } }),
            json!({ "name": "cyberview:service", "value": service_of(r) }),
            json!({ "name": "cyberview:source", "value": if ssh { "CyberView SSH key exchange offer" } else if g(r, "by").as_str() == Some("probe") { "CyberView handshake test" } else { "Cloudflare Radar post-quantum TLS test" } })];
        if g(r, "reason").as_str() == Some("tls") { props.push(json!({ "name": "cyberview:note", "value": "no TLS 1.3" })); }
        let mut pp = json!({ "type": if ssh { "ssh" } else { "tls" } });
        if !ssh && g(r, "reason").as_str() != Some("tls") { pp["version"] = json!("1.3"); }
        if !a.is_empty() { pp["cryptoRefArray"] = json!([a]); }
        let kind = if ssh { "ssh" } else { "tls" };
        comps.push(json!({ "type": "cryptographic-asset", "name": format!("{} {}:{}", if ssh { "SSH" } else { "TLS" }, s(at(r, "host")), s(at(r, "port"))), "bom-ref": format!("crypto/protocol/{kind}@{}:{}", s(at(r, "host")), s(at(r, "port"))),
            "cryptoProperties": { "assetType": "protocol", "protocolProperties": pp }, "properties": props }));
    }
    let t = g(probe, "tls");
    if truthy(t) && is_obj(t) { if let Some(gs) = g(t, "groups").as_array() { for x in gs { alg(&mut algs, &s(Some(x))); } } }
    let c = g(p, "certs");
    if truthy(c) && is_obj(c) {
        for k in g(c, "keys").as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            let ks = s(Some(k));
            let r = format!("crypto/algorithm/certificate-key-{}", ks.chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' { ch } else { '-' }).collect::<String>());
            let rsa = ks.strip_prefix("RSA ").filter(|b| !b.is_empty() && b.chars().all(|ch| ch.is_ascii_digit()));
            let ec = ks.strip_prefix("ECDSA P-").filter(|b| !b.is_empty() && b.chars().all(|ch| ch.is_ascii_digit())).map(|b| format!("P-{b}"));
            if (rsa.is_none() && ec.is_none()) || algs.contains_key(&r) { continue; }
            let mut ap = json!({ "primitive": "signature", "cryptoFunctions": ["sign", "verify"], "nistQuantumSecurityLevel": 0 });
            let name = if let Some(bits) = rsa { ap["parameterSetIdentifier"] = json!(bits); format!("RSA-{bits}") } else { let cv = ec.unwrap(); ap["curve"] = json!(match cv.as_str() { "P-256" => "secp256r1", "P-384" => "secp384r1", o => o }); format!("ECDSA-{cv}") };
            algs.insert(r.clone(), json!({ "type": "cryptographic-asset", "name": name, "bom-ref": r, "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": ap },
                "properties": [{ "name": "cyberview:use", "value": "certificate key (from public certificate transparency logs)" }] }));
        }
    }
    let chain: Vec<Value> = g(g(p, "served"), "chain").as_array().cloned().unwrap_or_default();
    for (i, x) in chain.iter().enumerate() {
        let sig_name: String = s_or(at(x, "sig")).chars().map(|ch| if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' { ch } else { '-' }).collect();
        let sig_ref = alg(&mut algs, &sig_name);
        if let Some(a) = algs.get_mut(&sig_ref) {
            let ap = &mut a["cryptoProperties"]["algorithmProperties"];
            ap["primitive"] = json!("signature"); ap["cryptoFunctions"] = json!(["sign", "verify"]); ap["nistQuantumSecurityLevel"] = json!(if truthy(g(x, "pq_sig")) { 2 } else { 0 });
            if let Some(o) = ap.as_object_mut() { o.remove("parameterSetIdentifier"); o.remove("curve"); o.remove("classicalSecurityLevel"); }
        }
        let mut cp = json!({ "subjectName": format!("CN={}", take(&s_or(at(x, "subject")), 80)), "issuerName": format!("CN={}", take(&s_or(at(x, "issuer")), 80)), "certificateFormat": "X.509" });
        if truthy(g(x, "not_before")) { cp["notValidBefore"] = g(x, "not_before").clone(); }
        if truthy(g(x, "not_after")) { cp["notValidAfter"] = g(x, "not_after").clone(); }
        if !sig_ref.is_empty() { cp["signatureAlgorithmRef"] = json!(sig_ref); }
        let pk = match g(x, "key").as_str() { Some("RSA") => format!("RSA {}", s_or(at(x, "key_bits"))), Some("EC") => format!("ECDSA {}", s_or(at(x, "curve"))), _ => s_or(at(x, "key")) };
        let host = if truthy(g(p, "served_host")) { s(at(p, "served_host")) } else { b.clone() };
        comps.push(json!({ "type": "cryptographic-asset", "name": format!("{}{}", if i > 0 { format!("Certificate {} in chain: ", i + 1) } else { "Certificate: ".to_string() }, take(&s_or(at(x, "subject")), 80)),
            "bom-ref": format!("crypto/certificate/{}/{i}", if b.is_empty() { "domain" } else { &b }), "cryptoProperties": { "assetType": "certificate", "certificateProperties": cp },
            "properties": [{ "name": "cyberview:public-key", "value": pk }, { "name": "cyberview:source", "value": format!("served by {host} (CyberView TLS 1.2 handshake)") }] }));
    }
    // the algorithms first, each added in front in sorted order (so the last in order comes first), as the page did
    for (_, a) in algs { comps.insert(0, a); }
    let serial: String = s_or(serial).chars().filter(|ch| ch.is_ascii_hexdigit() || *ch == '-').collect();
    let dom = if b.is_empty() { "domain".to_string() } else { b.clone() };
    json!({ "bomFormat": "CycloneDX", "specVersion": "1.6", "serialNumber": format!("urn:uuid:{serial}"), "version": 1,
        "metadata": { "timestamp": s_or(now), "tools": { "components": [{ "type": "application", "name": "CyberView Post-quantum check", "publisher": "CyberView Tools" }] },
            "component": { "type": "application", "name": dom, "bom-ref": format!("domain/{dom}") } },
        "components": comps })
}
