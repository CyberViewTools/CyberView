//! The SSH test on port 22: read the server's identification line and its KEXINIT (the key exchanges it offers). It never
//! sends a KEXINIT, never starts a key exchange, never logs in. A port of sshAnswer, sshVerdict and sshProbe in probe.mjs.

use crate::net::{open, Conn, Net, MAX_READ};
use serde_json::{json, Value};

pub const SSH_PQ: [&str; 5] = ["mlkem768x25519-sha256", "mlkem768nistp256-sha256", "mlkem1024nistp384-sha384", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com"];

#[derive(Debug, Default, PartialEq)]
pub struct SshAns { pub need: bool, pub error: Option<String>, pub banner: String, pub kex: Option<Vec<String>>, pub hostkeys: Option<Vec<String>> }

fn latin1(b: &[u8]) -> String { b.iter().map(|c| *c as char).collect() }
fn clean_banner(s: &str) -> String {
    let rest = match s.strip_prefix("SSH-") { Some(r) => match r.find('-') { Some(i) if r[..i].chars().all(|c| c.is_ascii_digit() || c == '.') => &r[i + 1..], _ => s }, None => s };
    rest.chars().filter(|c| c.is_ascii_alphanumeric() || " _.+~-".contains(*c)).take(60).collect()
}
fn word_list(s: &str) -> Vec<String> {
    if s.is_empty() { return vec![]; }
    s.split(',').filter(|x| !x.is_empty() && x.len() <= 64 && x.chars().all(|c| c.is_ascii_alphanumeric() || "_@.+-".contains(c))).take(64).map(String::from).collect()
}

pub fn ssh_answer(b: &[u8]) -> SshAns {
    let mut i = 0usize; let mut banner = String::new();
    for _ in 0..20 {
        let Some(off) = b[i.min(b.len())..].iter().position(|c| *c == b'\n') else {
            return if b.len() > 8192 { SshAns { error: Some("no-banner".into()), ..Default::default() } } else { SshAns { need: true, ..Default::default() } };
        };
        let nl = i + off;
        let mut line = latin1(&b[i..nl]); if line.ends_with('\r') { line.pop(); }
        i = nl + 1;
        if line.starts_with("SSH-") { banner = line; break; }
    }
    if banner.is_empty() { return SshAns { error: Some("no-banner".into()), ..Default::default() }; }
    if !(banner.starts_with("SSH-2.0-") || banner.starts_with("SSH-1.99-")) { return SshAns { error: Some("not-ssh2".into()), banner: clean_banner(&banner), ..Default::default() }; }
    let cb = clean_banner(&banner);
    if b.len() < i + 6 { return SshAns { need: true, banner: cb, ..Default::default() }; }
    let plen = u32::from_be_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]) as usize;
    if !(2..=35000).contains(&plen) { return SshAns { error: Some("bad-packet".into()), ..Default::default() }; }
    if b.len() < i + 4 + plen { return SshAns { need: true, banner: cb, ..Default::default() }; }
    let pad = b[i + 4] as usize;
    let end = (i + 4 + plen).saturating_sub(pad).max(i + 5);
    let payload = &b[i + 5..end];
    if payload.first() != Some(&20) { return SshAns { error: Some("not-kexinit".into()), ..Default::default() }; }
    let mut p = 17usize;
    let mut list = || -> Option<Vec<String>> {
        if p + 4 > payload.len() { return None; }
        let n = u32::from_be_bytes([payload[p], payload[p + 1], payload[p + 2], payload[p + 3]]) as usize;
        if n > 4096 || p + 4 + n > payload.len() { return None; }
        let s = latin1(&payload[p + 4..p + 4 + n]); p += 4 + n;
        Some(word_list(&s))
    };
    let kex = list(); let hostkeys = list();
    if kex.is_none() || hostkeys.is_none() { return SshAns { error: Some("bad-kexinit".into()), ..Default::default() }; }
    SshAns { banner: cb, kex, hostkeys, ..Default::default() }
}

pub fn ssh_verdict(a: &SshAns) -> Option<Value> {
    let kex: Vec<&String> = a.kex.as_ref()?.iter().filter(|x| !x.starts_with("ext-info-") && !x.starts_with("kex-strict-")).collect();
    let pq: Vec<&String> = kex.iter().copied().filter(|x| SSH_PQ.contains(&x.as_str())).collect();
    Some(json!({ "software": a.banner, "pq": pq, "first": kex.first().map(|s| s.as_str()).unwrap_or(""), "kex": kex.iter().take(20).collect::<Vec<_>>() }))
}

pub async fn ssh_probe<N: Net>(net: &N, host: &str) -> Result<Value, String> {
    let mut s = match open(net, host, 22).await { Ok(s) => s, Err(e) => return Err(if e.contains("blocked") { "blocked".into() } else { "connect".into() }) };
    let mut buf = Vec::new(); let mut sent = false;
    loop {
        let c = match s.read().await { Err(e) => return Err(if e == "timeout" { "timeout".into() } else { "read".into() }), Ok(None) => return Err("closed".into()), Ok(Some(c)) => c };
        buf.extend(c);
        let a = ssh_answer(&buf);
        if let Some(e) = a.error { return Err(e); }
        if !sent && (!a.banner.is_empty() || !a.need) {
            if let Err(e) = s.write(b"SSH-2.0-CyberView_pq_check\r\n").await { return Err(if e == "timeout" { "timeout".into() } else { "read".into() }); }
            sent = true;
        }
        if !a.need { return ssh_verdict(&a).ok_or_else(|| "bad-kexinit".into()); }
        if buf.len() > MAX_READ { return Err("too-long".into()); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn kexinit(kex: &str, hk: &str) -> Vec<u8> {
        let mut payload = vec![20u8]; payload.extend([0u8; 16]);
        for s in [kex, hk, "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""] { payload.extend((s.len() as u32).to_be_bytes()); payload.extend(s.as_bytes()); }
        payload.push(0); payload.extend([0u8; 4]);
        let pad = 4usize; let plen = payload.len() + pad + 1;
        let mut p = (plen as u32).to_be_bytes().to_vec(); p.push(pad as u8); p.extend(payload); p.extend(vec![0u8; pad]); p
    }
    #[test]
    fn reads_the_banner_and_offered_key_exchanges() {
        let mut b = b"SSH-2.0-OpenSSH_9.9p1 Debian-1\r\n".to_vec();
        assert!(ssh_answer(&b).need);
        b.extend(kexinit("mlkem768x25519-sha256,curve25519-sha256,ext-info-s,kex-strict-s-v00@openssh.com", "ssh-ed25519"));
        let a = ssh_answer(&b);
        assert_eq!(a.banner, "OpenSSH_9.9p1 Debian-1");
        let v = ssh_verdict(&a).unwrap();
        assert_eq!(v["pq"], json!(["mlkem768x25519-sha256"]));
        assert_eq!(v["first"], "mlkem768x25519-sha256");
        assert_eq!(v["kex"], json!(["mlkem768x25519-sha256", "curve25519-sha256"]));
        assert_eq!(ssh_answer(b"SSH-1.5-old\r\n").error.as_deref(), Some("not-ssh2"));
    }
}
