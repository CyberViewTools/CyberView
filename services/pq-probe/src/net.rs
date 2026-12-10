//! Connections: every test opens a plain TCP connection to one public address, fixed for the whole request (so a name
//! cannot be pointed at a private address between lookups), with a 7-second deadline per connection, as in the Worker.
//! STARTTLS ports do their plain-text exchange first (starttlsOpener in workers/pq/src/probe.mjs).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout_at, Instant};

pub const MAX_READ: usize = 32768;
pub const TIMEOUT: Duration = Duration::from_millis(7000);

/// Where a test connects: the name it asks about (sent as SNI), the one address it uses, the port, and the STARTTLS
/// protocol spoken first on 587, 143 and 110.
#[derive(Clone, Debug)]
pub struct Target { pub host: String, pub addr: IpAddr, pub port: u16, pub starttls: Option<&'static str> }

pub fn starttls_of(port: u16) -> Option<&'static str> { match port { 587 => Some("smtp"), 143 => Some("imap"), 110 => Some("pop3"), _ => None } }

pub struct Conn { s: TcpStream, deadline: Instant }
impl Conn {
    pub async fn write(&mut self, b: &[u8]) -> Result<(), String> {
        match timeout_at(self.deadline, self.s.write_all(b)).await { Err(_) => Err("timeout".into()), Ok(Err(_)) => Err("read".into()), Ok(Ok(())) => Ok(()) }
    }
    /// The next bytes, or None when the server closed the connection.
    pub async fn read(&mut self) -> Result<Option<Vec<u8>>, String> {
        let mut buf = vec![0u8; 16384];
        match timeout_at(self.deadline, self.s.read(&mut buf)).await {
            Err(_) => Err("timeout".into()),
            Ok(Err(_)) => Ok(None),
            Ok(Ok(0)) => Ok(None),
            Ok(Ok(n)) => { buf.truncate(n); Ok(Some(buf)) }
        }
    }
}

/// Opens a connection (and does the STARTTLS exchange where the port needs one). Err carries the reason.
pub async fn open(t: &Target) -> Result<Conn, String> {
    let deadline = Instant::now() + TIMEOUT;
    let s = match timeout_at(deadline, TcpStream::connect(SocketAddr::new(t.addr, t.port))).await {
        Err(_) => return Err("timeout".into()),
        Ok(Err(_)) => return Err("connect".into()),
        Ok(Ok(s)) => s,
    };
    let _ = s.set_nodelay(true);
    let mut c = Conn { s, deadline };
    if let Some(proto) = t.starttls {
        if let Err(e) = starttls(&mut c, proto).await { return Err(if e.contains("no-starttls") { "no-starttls".into() } else { e }); }
    }
    Ok(c)
}

/// A line reader for the plain-text part of STARTTLS.
struct Lines { buf: Vec<u8> }
impl Lines {
    async fn line(&mut self, c: &mut Conn) -> Result<String, String> {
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

/// A word starts the line (`\b` after it, as the Worker's regular expressions), ASCII case folded when `ci`.
fn starts(l: &str, w: &str, ci: bool) -> bool {
    if l.len() < w.len() || !l.is_char_boundary(w.len()) { return false; }
    let head = &l[..w.len()];
    let same = if ci { head.eq_ignore_ascii_case(w) } else { head == w };
    let last_word = w.chars().last().is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_');
    same && (!last_word || !l[w.len()..].chars().next().is_some_and(|ch| ch.is_ascii_alphanumeric() || ch == '_'))
}

/// Does an SMTP EHLO answer offer STARTTLS? ("250-STARTTLS" or "250 STARTTLS")
pub fn smtp_has_starttls(lines: &[String]) -> bool {
    lines.iter().any(|l| (l.starts_with("250-") || l.starts_with("250 ")) && starts(&l[4..], "STARTTLS", true))
}

async fn starttls(c: &mut Conn, proto: &str) -> Result<(), String> {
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
/// benchmarking, reserved and IPv4-mapped forms of those are refused, so the service cannot be used to reach inside a network.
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
                && a != Ipv6Addr::UNSPECIFIED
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
