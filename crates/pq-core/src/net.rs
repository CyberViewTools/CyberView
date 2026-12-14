//! How a test reaches a server, kept apart from the tests themselves: each place CyberView runs gives its own `Net`
//! (Tokio sockets on Cloud Run, Cloudflare's connect() in the Worker), and everything above this file is the same code.
//! Also the plain-text STARTTLS exchange (587 SMTP, 143 IMAP, 110 POP3) and the public-address rule.

use std::net::{IpAddr, Ipv4Addr};

pub const MAX_READ: usize = 32768;

/// One open connection. Errors are short codes: "timeout", "read".
#[allow(async_fn_in_trait)]
pub trait Conn {
    async fn write(&mut self, b: &[u8]) -> Result<(), String>;
    /// The next bytes, or None when the server closed the connection.
    async fn read(&mut self) -> Result<Option<Vec<u8>>, String>;
}

/// Opens plain TCP connections. Errors are short codes: "timeout", "connect", "blocked" (the platform refused it).
#[allow(async_fn_in_trait)]
pub trait Net {
    type C: Conn;
    async fn connect(&self, host: &str, port: u16) -> Result<Self::C, String>;
}

/// The STARTTLS protocol spoken first on a port, if any.
pub fn starttls_of(port: u16) -> Option<&'static str> { match port { 587 => Some("smtp"), 143 => Some("imap"), 110 => Some("pop3"), _ => None } }

/// Opens a connection for a test, doing the STARTTLS exchange first where the port needs one. Err carries the reason.
pub async fn open<N: Net>(net: &N, host: &str, port: u16) -> Result<N::C, String> {
    let mut c = net.connect(host, port).await?;
    if let Some(proto) = starttls_of(port) {
        if let Err(e) = starttls(&mut c, proto).await { return Err(if e.contains("no-starttls") { "no-starttls".into() } else { e }); }
    }
    Ok(c)
}

struct Lines { buf: Vec<u8> }
impl Lines {
    async fn line<C: Conn>(&mut self, c: &mut C) -> Result<String, String> {
        for _ in 0..64 {
            if let Some(i) = self.buf.iter().position(|b| *b == b'\n') {
                let mut l: String = self.buf[..i].iter().map(|b| *b as char).collect();
                if l.ends_with('\r') { l.pop(); }
                self.buf.drain(..=i);
                return Ok(l);
            }
            if self.buf.len() > 8192 { return Err("too-long".into()); }
            match c.read().await? { None => return Err("closed".into()), Some(b) => self.buf.extend(b) }
        }
        Err("too-long".into())
    }
}

/// A word starts the line (`\b` after it, as the Worker's regular expressions had it), ASCII case folded when `ci`.
pub fn starts(l: &str, w: &str, ci: bool) -> bool {
    if l.len() < w.len() || !l.is_char_boundary(w.len()) { return false; }
    let head = &l[..w.len()];
    let same = if ci { head.eq_ignore_ascii_case(w) } else { head == w };
    let word = |ch: char| ch.is_ascii_alphanumeric() || ch == '_';
    let last_word = w.chars().last().is_some_and(word);
    same && (!last_word || !l[w.len()..].chars().next().is_some_and(word))
}

/// Does an SMTP EHLO answer offer STARTTLS? ("250-STARTTLS" or "250 STARTTLS")
pub fn smtp_has_starttls(lines: &[String]) -> bool {
    lines.iter().any(|l| (l.starts_with("250-") || l.starts_with("250 ")) && starts(&l[4..], "STARTTLS", true))
}

async fn starttls<C: Conn>(c: &mut C, proto: &str) -> Result<(), String> {
    let mut r = Lines { buf: Vec::new() };
    match proto {
        "smtp" => {
            let mut l = r.line(c).await?;
            while l.starts_with("220-") { l = r.line(c).await?; }
            if !format!("{} ", l).starts_with("220 ") { return Err("no-starttls".into()); }
            c.write(b"EHLO cyberview.tools\r\n").await?;
            let mut caps = Vec::new();
            for _ in 0..40 { let l = r.line(c).await?; let more = l.starts_with("250-"); caps.push(l); if !more { break; } }
            if !smtp_has_starttls(&caps) { return Err("no-starttls".into()); }
            c.write(b"STARTTLS\r\n").await?;
            if !starts(&r.line(c).await?, "220", false) { return Err("no-starttls".into()); }
        }
        "imap" => {
            let l = r.line(c).await?;
            if !(starts(&l, "* OK", true) || starts(&l, "* PREAUTH", true)) { return Err("no-starttls".into()); }
            c.write(b"a1 STARTTLS\r\n").await?;
            let mut l = r.line(c).await?;
            while l.starts_with("* ") { l = r.line(c).await?; }
            if !starts(&l, "a1 OK", true) { return Err("no-starttls".into()); }
        }
        "pop3" => {
            if !starts(&r.line(c).await?, "+OK", false) { return Err("no-starttls".into()); }
            c.write(b"STLS\r\n").await?;
            if !starts(&r.line(c).await?, "+OK", false) { return Err("no-starttls".into()); }
        }
        _ => {}
    }
    Ok(())
}

/// Is this an address on the public internet? Private, loopback, link-local, carrier-grade NAT, multicast, documentation,
/// benchmarking, reserved and IPv4-mapped forms of those are refused, so a test cannot be turned on a network from inside.
pub fn public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => public4(a),
        IpAddr::V6(a) => {
            if let Some(v4) = a.to_ipv4_mapped() { return public4(v4); }
            let s = a.segments();
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00          // unique local
                || (s[0] & 0xffc0) == 0xfe80          // link-local
                || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
                || (s[0] == 0x0064 && s[1] == 0xff9b) // NAT64
                || s[0] == 0x2002                     // 6to4
                || (s[0] == 0x2001 && s[1] < 0x0200)) // Teredo, benchmarking, ORCHID and other IETF ranges
        }
    }
}
fn public4(a: Ipv4Addr) -> bool {
    let o = a.octets();
    !(a.is_private() || a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_broadcast() || a.is_unspecified() || a.is_documentation()
        || o[0] == 0 || o[0] >= 240
        || (o[0] == 100 && (64..128).contains(&o[1]))   // carrier-grade NAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)        // IETF protocol assignments
        || (o[0] == 198 && (18..20).contains(&o[1])))     // benchmarking
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_public_addresses() {
        for bad in ["10.1.2.3", "127.0.0.1", "169.254.169.254", "172.16.0.1", "192.168.1.1", "100.64.0.1", "0.0.0.0", "224.0.0.1", "255.255.255.255", "198.18.0.1", "::1", "fe80::1", "fd00::1", "::ffff:10.0.0.1", "2001:db8::1", "64:ff9b::a00:1"] {
            assert!(!public(bad.parse().unwrap()), "{bad}");
        }
        for good in ["8.8.8.8", "104.16.0.1", "2606:4700::1111", "2a00:1450:4001::200e"] { assert!(public(good.parse().unwrap()), "{good}"); }
    }
    #[test]
    fn starttls_words() {
        assert!(smtp_has_starttls(&["250-mx.example".into(), "250-STARTTLS".into(), "250 SIZE 1".into()]));
        assert!(smtp_has_starttls(&["250 starttls".into()]));
        assert!(!smtp_has_starttls(&["250-STARTTLSX".into(), "250 OK".into()]));
        assert!(starts("220 ready", "220", false) && starts("220-x", "220", false) && !starts("2200", "220", false));
        assert!(starts("* OK [CAPABILITY] ready", "* OK", true) && starts("a1 ok begin", "a1 OK", true));
    }
}
