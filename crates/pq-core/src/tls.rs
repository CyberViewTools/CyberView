//! The TLS handshake test: a ClientHello with an empty key_share, so a TLS 1.3 server must answer with a HelloRetryRequest
//! that names the group it picks. A port of workers/pq/src/probe.mjs (clientHello, serverAnswer, tlsVerdict, tlsProbe):
//! the two must give the same answers, which services/pq-probe/tests/parity.mjs checks against a local OpenSSL server.

use crate::net::{open, Conn, Net, MAX_READ};
use serde_json::{json, Value};

pub const HRR_RANDOM: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91, 0xc2, 0xa2, 0x11, 0x16,
    0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];
pub const PQ: [u16; 8] = [0x11ec, 0x11eb, 0x11ed, 0x0200, 0x0201, 0x0202, 0x6399, 0x639a];
pub const DRAFT: [u16; 2] = [0x6399, 0x639a];
pub const MIXED: [u16; 8] = [0x11ec, 0x001d, 0x0017, 0x0018, 0x001e, 0x0019, 0x0100, 0x0101];
pub const PQ_ONLY: [u16; 8] = [0x11ec, 0x11eb, 0x11ed, 0x0201, 0x0202, 0x0200, 0x6399, 0x639a];
const MAX_PQ_HELLOS: usize = 5;

pub fn group_name(g: Option<u16>) -> String {
    let Some(g) = g else { return String::new() };
    match g {
        0x11ec => "X25519MLKEM768", 0x11eb => "SecP256r1MLKEM768", 0x11ed => "SecP384r1MLKEM1024",
        0x0200 => "MLKEM512", 0x0201 => "MLKEM768", 0x0202 => "MLKEM1024",
        0x6399 => "X25519Kyber768Draft00", 0x639a => "SecP256r1Kyber768Draft00",
        0x001d => "X25519", 0x001e => "X448", 0x0017 => "secp256r1", 0x0018 => "secp384r1", 0x0019 => "secp521r1",
        0x0100 => "ffdhe2048", 0x0101 => "ffdhe3072",
        _ => return format!("0x{:04x}", g),
    }
    .to_string()
}
fn is_pq(g: Option<u16>) -> bool { g.is_some_and(|g| PQ.contains(&g)) }
fn is_draft(g: Option<u16>) -> bool { g.is_some_and(|g| DRAFT.contains(&g)) }

fn u16b(n: u16) -> [u8; 2] { [(n >> 8) as u8, n as u8] }
fn vec8(b: &[u8]) -> Vec<u8> { let mut v = vec![b.len() as u8]; v.extend_from_slice(b); v }
fn vec16(b: &[u8]) -> Vec<u8> { let mut v = u16b(b.len() as u16).to_vec(); v.extend_from_slice(b); v }
fn ext(t: u16, data: &[u8]) -> Vec<u8> { let mut v = u16b(t).to_vec(); v.extend(vec16(data)); v }
fn flat(gs: &[u16]) -> Vec<u8> { gs.iter().flat_map(|g| u16b(*g)).collect() }
fn rnd<const N: usize>() -> [u8; N] { let mut b = [0u8; N]; let _ = getrandom::getrandom(&mut b); b }

#[derive(Clone, Copy, Default)]
pub struct HelloOpts { pub tls12: bool, pub alpn: bool, pub only12: bool }

/// A TLS ClientHello record asking about `groups`, with an empty key_share (RFC 8446 4.2.8).
pub fn client_hello(host: &str, groups: &[u16], o: HelloOpts) -> Vec<u8> {
    let mut suites: Vec<u16> = if o.only12 { vec![] } else { vec![0x1301, 0x1302, 0x1303] };
    if o.tls12 || o.only12 { suites.extend([0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9, 0xcca8, 0xc009, 0xc013, 0x009c, 0x009d, 0x002f, 0x0035]); }
    let sigs: [u16; 13] = [0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0808, 0x0401, 0x0501, 0x0601, 0x0203, 0x0201];
    let mut sni = vec![0u8]; sni.extend(vec16(host.as_bytes()));
    let mut exts = Vec::new();
    exts.extend(ext(0x0000, &vec16(&sni)));
    exts.extend(ext(0x000a, &vec16(&flat(groups))));
    exts.extend(ext(0x000b, &vec8(&[0])));
    exts.extend(ext(0x000d, &vec16(&flat(&sigs))));
    if o.alpn { let mut a = vec8(b"h2"); a.extend(vec8(b"http/1.1")); exts.extend(ext(0x0010, &vec16(&a))); }
    exts.extend(ext(0x0017, &[]));
    let versions: Vec<u16> = if o.only12 { vec![0x0303] } else if o.tls12 { vec![0x0304, 0x0303] } else { vec![0x0304] };
    exts.extend(ext(0x002b, &vec8(&flat(&versions))));
    exts.extend(ext(0x002d, &vec8(&[1])));
    exts.extend(ext(0x0033, &vec16(&[])));
    exts.extend(ext(0xff01, &[0]));
    let mut body = vec![3, 3]; body.extend(rnd::<32>()); body.extend(vec8(&rnd::<32>()));
    body.extend(vec16(&flat(&suites))); body.extend(vec8(&[0])); body.extend(vec16(&exts));
    let l = body.len();
    let mut hs = vec![1, (l >> 16) as u8, (l >> 8) as u8, l as u8]; hs.extend(body);
    let mut rec = vec![0x16, 3, 1]; rec.extend(vec16(&hs));
    rec
}

/// What came back after a hello (serverAnswer in probe.mjs).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ans { pub need: bool, pub alert: Option<u8>, pub hrr: Option<bool>, pub group: Option<u16>, pub version: Option<String>, pub error: Option<String> }
impl Ans {
    fn err(e: &str) -> Self { Ans { error: Some(e.into()), ..Default::default() } }
    fn need() -> Self { Ans { need: true, ..Default::default() } }
}
fn at(b: &[u8], i: usize) -> u16 { *b.get(i).unwrap_or(&0) as u16 }

pub fn server_answer(b: &[u8]) -> Ans {
    let (mut i, mut hs) = (0usize, Vec::<u8>::new());
    while i + 5 <= b.len() {
        let typ = b[i]; let len = ((b[i + 3] as usize) << 8) | b[i + 4] as usize;
        if i + 5 + len > b.len() { break; }
        let frag = &b[i + 5..i + 5 + len];
        if typ == 21 { return if frag.len() >= 2 { Ans { alert: Some(frag[1]), ..Default::default() } } else { Ans::err("short-alert") }; }
        if typ != 22 { return Ans::err(&format!("unexpected-record-{}", typ)); }
        hs.extend_from_slice(frag); i += 5 + len;
        if hs.len() >= 4 { break; }
    }
    if b.len() >= 5 && b[0] != 21 && b[0] != 22 { return Ans::err("not-tls"); }
    if hs.len() < 4 { return Ans::need(); }
    if hs[0] != 2 { return Ans::err("not-server-hello"); }
    let mlen = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs.len() < 4 + mlen {
        let mut j = i;
        while j + 5 <= b.len() {
            let len = ((b[j + 3] as usize) << 8) | b[j + 4] as usize;
            if j + 5 + len > b.len() || b[j] != 22 { break; }
            hs.extend_from_slice(&b[j + 5..j + 5 + len]); j += 5 + len;
        }
        if hs.len() < 4 + mlen { return Ans::need(); }
    }
    let m = &hs[4..4 + mlen];
    let mut p = 0usize;
    let legacy = (at(m, p) << 8) | at(m, p + 1); p += 2;
    let random = m.get(p..p + 32).map(|r| r.to_vec()).unwrap_or_default(); p += 32;
    let sid = at(m, p) as usize; p += 1 + sid;
    p += 3;
    let mut version = match legacy { 0x0303 => "1.2", 0x0302 => "1.1", 0x0301 => "1.0", _ => "other" }.to_string();
    let mut group = None;
    if p + 2 <= m.len() {
        let end = m.len().min(p + 2 + (((at(m, p) as usize) << 8) | at(m, p + 1) as usize));
        p += 2;
        while p + 4 <= end {
            let t = (at(m, p) << 8) | at(m, p + 1); let l = (((at(m, p + 2)) << 8) | at(m, p + 3)) as usize;
            let d = &m[(p + 4).min(m.len())..(p + 4 + l).min(m.len())];
            if t == 0x002b && d.len() >= 2 && (((d[0] as u16) << 8) | d[1] as u16) == 0x0304 { version = "1.3".into(); }
            if t == 0x0033 && d.len() >= 2 { group = Some(((d[0] as u16) << 8) | d[1] as u16); }
            p += 4 + l;
        }
    }
    if random[..] == HRR_RANDOM[..] { Ans { hrr: Some(true), group, version: Some("1.3".into()), ..Default::default() } }
    else { Ans { hrr: Some(false), version: Some(version), group, ..Default::default() } }
}

/// Maps an opening error to the code the page knows (hello() in probe.mjs).
pub fn open_error(msg: &str) -> String {
    if msg.contains("no-starttls") { "no-starttls" } else if msg.contains("blocked") { "blocked" } else if msg.contains("timeout") { "timeout" } else { "connect" }.into()
}

/// One hello on a fresh connection.
pub async fn hello<N: Net>(net: &N, host: &str, port: u16, groups: &[u16], o: HelloOpts) -> Ans {
    let mut s = match open(net, host, port).await { Ok(s) => s, Err(e) => return Ans::err(&open_error(&e)) };
    if let Err(e) = s.write(&client_hello(host, groups, o)).await { return Ans::err(if e == "timeout" { "timeout" } else { "read" }); }
    let mut buf: Vec<u8> = Vec::new();
    loop {
        match s.read().await {
            Err(e) => return Ans::err(if e == "timeout" { "timeout" } else { "read" }),
            Ok(None) => { return if buf.is_empty() { Ans::err("closed") } else { let a = server_answer(&buf); if a.need { Ans::err("closed") } else { a } }; }
            Ok(Some(c)) => {
                buf.extend_from_slice(&c);
                let a = server_answer(&buf);
                if !a.need { return a; }
                if buf.len() > MAX_READ { return Ans::err("too-long"); }
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Verdict {
    pub tls: Option<String>, pub chosen: String, pub chosen_pq: bool, pub supports: String, pub supports_pq: Option<bool>, pub draft_only: bool,
    pub groups: Vec<String>, pub mlkem1024: bool, pub pure_mlkem: bool,
}
impl Verdict {
    pub fn to_json(&self) -> Value {
        json!({ "tls": self.tls, "chosen": self.chosen, "chosen_pq": self.chosen_pq, "supports": self.supports, "supports_pq": self.supports_pq,
          "draft_only": self.draft_only, "groups": self.groups, "mlkem1024": self.mlkem1024, "pure_mlkem": self.pure_mlkem })
    }
}

fn verdict1(mixed: Option<&Ans>, pq_only: Option<&Ans>) -> Verdict {
    let mut o = Verdict::default();
    if let Some(m) = mixed {
        if m.hrr == Some(true) { o.tls = Some("1.3".into()); o.chosen = group_name(m.group); o.chosen_pq = is_pq(m.group) && !is_draft(m.group); }
        else if m.version.as_deref() == Some("1.2") { o.tls = Some("1.2".into()); o.supports_pq = Some(false); return o; }
        else if m.version.as_deref() == Some("1.3") { o.tls = Some("1.3".into()); }
    }
    if o.chosen_pq { o.supports = o.chosen.clone(); o.supports_pq = Some(true); return o; }
    if let Some(p) = pq_only {
        if p.hrr == Some(true) && is_pq(p.group) {
            o.tls = Some("1.3".into()); o.supports = group_name(p.group); o.supports_pq = Some(true); o.draft_only = is_draft(p.group);
        } else if p.alert.is_some() || (p.hrr == Some(true) && !is_pq(p.group)) {
            o.supports_pq = if o.tls.is_some() { Some(false) } else { None };
        }
    }
    o
}

/// The answers -> what the page shows (tlsVerdict in probe.mjs).
pub fn tls_verdict(mixed: Option<&Ans>, pq_only: Option<&Ans>, more: &[Ans]) -> Verdict {
    let mut o = verdict1(mixed, pq_only);
    let mut found: Vec<u16> = Vec::new();
    if o.chosen_pq { if let Some(g) = mixed.and_then(|m| m.group) { found.push(g); } }
    for a in pq_only.into_iter().chain(more.iter()) {
        if a.hrr == Some(true) && is_pq(a.group) { let g = a.group.unwrap(); if !found.contains(&g) { found.push(g); } }
    }
    o.groups = found.iter().map(|g| group_name(Some(*g))).collect();
    o.mlkem1024 = found.iter().any(|g| *g == 0x11ed || *g == 0x0202);
    o.pure_mlkem = found.iter().any(|g| (0x0200..=0x0202).contains(g));
    o.draft_only = !found.is_empty() && found.iter().all(|g| DRAFT.contains(g));
    if !found.is_empty() && o.supports.is_empty() { o.supports = group_name(Some(found[0])); o.supports_pq = Some(true); }
    o
}

/// The TLS test: one mixed hello, then post-quantum-only hellos until refused or every group is found.
/// Ok(verdict) or Err(error code).
pub async fn tls_probe<N: Net>(net: &N, host: &str, port: u16) -> Result<Verdict, String> {
    let alpn = port == 443 || port == 8443;
    let mixed = hello(net, host, port, &MIXED, HelloOpts { tls12: true, alpn, only12: false }).await;
    if let Some(e) = &mixed.error { if e == "blocked" || e == "connect" || e == "no-starttls" { return Err(e.clone()); } }
    if verdict1(Some(&mixed), None).tls.as_deref() == Some("1.2") { return Ok(tls_verdict(Some(&mixed), None, &[])); }
    let mut found: Vec<u16> = if mixed.hrr == Some(true) && is_pq(mixed.group) { vec![mixed.group.unwrap()] } else { vec![] };
    let mut answers: Vec<Ans> = Vec::new();
    for _ in 0..MAX_PQ_HELLOS {
        let left: Vec<u16> = PQ_ONLY.iter().copied().filter(|g| !found.contains(g)).collect();
        if left.is_empty() { break; }
        let a = hello(net, host, port, &left, HelloOpts { tls12: false, alpn, only12: false }).await;
        let ok = a.hrr == Some(true) && a.group.is_some_and(|g| left.contains(&g));
        let g = a.group;
        answers.push(a);
        if !ok { break; }
        found.push(g.unwrap());
    }
    let v = tls_verdict(Some(&mixed), answers.first(), answers.get(1..).unwrap_or(&[]));
    if v.tls.is_none() && v.supports_pq.is_none() {
        return Err(mixed.error.clone().unwrap_or_else(|| mixed.alert.map(|a| format!("alert-{}", a)).unwrap_or_else(|| "no-answer".into())));
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn hex(s: &str) -> Vec<u8> { (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect() }
    fn server_hello(hrr: bool, version: u16, group: Option<u16>, legacy: u16) -> Vec<u8> {
        let random: Vec<u8> = if hrr { HRR_RANDOM.to_vec() } else { vec![7; 32] };
        let mut exts = Vec::new();
        if version == 0x0304 { exts.extend([0x00, 0x2b, 0, 2, 3, 4]); }
        if let Some(g) = group { exts.extend([0x00, 0x33, 0, 2]); exts.extend(u16b(g)); }
        let mut body = u16b(legacy).to_vec(); body.extend(random); body.push(0); body.extend([0x13, 0x01]); body.push(0);
        body.extend(u16b(exts.len() as u16)); body.extend(exts);
        let mut hs = vec![2, 0]; hs.extend(u16b(body.len() as u16)); hs.extend(body);
        let mut r = vec![22, 3, 3]; r.extend(u16b(hs.len() as u16)); r.extend(hs); r
    }
    fn hrr(g: u16) -> Ans { Ans { hrr: Some(true), group: Some(g), version: Some("1.3".into()), ..Default::default() } }
    fn alert(a: u8) -> Ans { Ans { alert: Some(a), ..Default::default() } }

    #[test]
    fn hello_names_host_lists_groups_and_offers_no_key_share() {
        let ch = client_hello("example.com", &MIXED, HelloOpts { tls12: true, alpn: true, only12: false });
        assert_eq!(ch[0], 22);
        assert_eq!(((ch[3] as usize) << 8) | ch[4] as usize, ch.len() - 5);
        assert_eq!(ch[5], 1);
        let h: String = ch.iter().map(|b| format!("{:02x}", b)).collect();
        assert!(h.contains(&"example.com".bytes().map(|b| format!("{:02x}", b)).collect::<String>()));
        assert!(h.contains("003300020000"), "key_share with an empty list");
        assert!(h.contains("11ec001d0017"));
        assert!(h.contains("002b00050403040303"));
        let plain: String = client_hello("example.com", &[0x11ec], HelloOpts::default()).iter().map(|b| format!("{:02x}", b)).collect();
        assert!(!plain.contains("c02b"));
    }

    #[test]
    fn server_answer_reads_hrr_tls12_alert_and_waits() {
        assert_eq!(server_answer(&server_hello(true, 0x0304, Some(0x11ec), 0x0303)), hrr(0x11ec));
        assert_eq!(server_answer(&server_hello(false, 0x0303, None, 0x0303)), Ans { hrr: Some(false), version: Some("1.2".into()), ..Default::default() });
        assert_eq!(server_answer(&[21, 3, 3, 0, 2, 2, 40]), alert(40));
        let full = server_hello(true, 0x0304, Some(0x001d), 0x0303);
        assert!(server_answer(&full[..20]).need);
        assert_eq!(server_answer(b"HTTP/1").error.as_deref(), Some("not-tls"));
        let _ = hex("00");
    }

    #[test]
    fn verdicts_match_the_worker() {
        let v = tls_verdict(Some(&hrr(0x11ec)), None, &[]);
        assert_eq!(v.to_json(), json!({"tls":"1.3","chosen":"X25519MLKEM768","chosen_pq":true,"supports":"X25519MLKEM768","supports_pq":true,"draft_only":false,"groups":["X25519MLKEM768"],"mlkem1024":false,"pure_mlkem":false}));
        let all = tls_verdict(Some(&hrr(0x11ec)), Some(&hrr(0x11ed)), &[hrr(0x0202), alert(40)]);
        assert_eq!(all.groups, vec!["X25519MLKEM768", "SecP384r1MLKEM1024", "MLKEM1024"]); assert!(all.mlkem1024); assert!(all.pure_mlkem);
        let pref = tls_verdict(Some(&hrr(0x001d)), Some(&hrr(0x11eb)), &[]);
        assert_eq!(pref.chosen, "X25519"); assert!(!pref.chosen_pq); assert_eq!(pref.supports, "SecP256r1MLKEM768"); assert_eq!(pref.supports_pq, Some(true));
        assert_eq!(tls_verdict(Some(&hrr(0x001d)), Some(&alert(40)), &[]).supports_pq, Some(false));
        let t12 = Ans { hrr: Some(false), version: Some("1.2".into()), ..Default::default() };
        assert_eq!(tls_verdict(Some(&t12), None, &[]).tls.as_deref(), Some("1.2"));
        assert!(tls_verdict(Some(&hrr(0x001d)), Some(&hrr(0x6399)), &[]).draft_only);
        assert_eq!(tls_verdict(Some(&alert(40)), Some(&alert(40)), &[]).supports_pq, None, "two refusals prove nothing");
        assert_eq!(group_name(Some(0x1234)), "0x1234");
    }
}
