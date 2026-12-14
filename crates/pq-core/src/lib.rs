//! CyberView's post-quantum check, one Rust library for every place it runs (owner, 2026-12-10): the Cloud Run service
//! (services/pq-probe), the Cloudflare Worker and the website. The handshake test (tls, ssh, cert) talks to servers only
//! through the `Net` and `Conn` traits in `net`, so each place plugs in its own sockets and the answers are the same code.

pub mod cert;
pub mod net;
pub mod page;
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

/// Conversation tests with a scripted server (carried over from the Worker's JavaScript tests when they were retired,
/// 2026-12-10): STARTTLS greetings for SMTP, IMAP and POP3 then the hellos over the upgraded connection, a mail server
/// without STARTTLS, SSH sending its identification only after the server's, and a refused connection.
#[cfg(test)]
mod conversations {
    use super::*;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::future::Future;
    use std::rc::Rc;

    fn block_on<F: Future>(f: F) -> F::Output {
        let mut f = std::pin::pin!(f);
        let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
        loop { if let std::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) { return v; } }
    }
    fn hrr(group: u16) -> Vec<u8> {
        let mut exts = vec![0x00, 0x2b, 0, 2, 3, 4, 0x00, 0x33, 0, 2]; exts.extend([(group >> 8) as u8, group as u8]);
        let mut body = vec![3, 3]; body.extend(tls::HRR_RANDOM); body.push(0); body.extend([0x13, 0x01]); body.push(0);
        body.extend([(exts.len() >> 8) as u8, exts.len() as u8]); body.extend(exts);
        let mut hs = vec![2, 0, (body.len() >> 8) as u8, body.len() as u8]; hs.extend(body);
        let mut r = vec![22, 3, 3, (hs.len() >> 8) as u8, hs.len() as u8]; r.extend(hs); r
    }

    /// A server that speaks a plain-text greeting script, then answers the first TLS hello on any connection with a
    /// HelloRetryRequest for X25519MLKEM768 and every later hello with an alert (so the test ends after one group).
    struct Script { greet: Vec<u8>, on: fn(&str) -> (Option<&'static str>, bool), hellos: Rc<RefCell<u32>>, refuse: Option<&'static str>, wrote: Rc<RefCell<Vec<String>>> }
    struct ScriptConn { inbox: VecDeque<Vec<u8>>, line: String, tls: bool, on: fn(&str) -> (Option<&'static str>, bool), hellos: Rc<RefCell<u32>>, wrote: Rc<RefCell<Vec<String>>> }
    impl net::Conn for ScriptConn {
        async fn write(&mut self, b: &[u8]) -> Result<(), String> {
            self.wrote.borrow_mut().push(String::from_utf8_lossy(b).into_owned());
            if self.tls || b.first() == Some(&0x16) {
                let n = { let mut h = self.hellos.borrow_mut(); *h += 1; *h };
                self.inbox.push_back(if n == 1 { hrr(0x11ec) } else { vec![21, 3, 3, 0, 2, 2, 40] });
                return Ok(());
            }
            self.line.push_str(&String::from_utf8_lossy(b));
            while let Some(i) = self.line.find('\n') {
                let l = self.line[..i].trim().to_string(); self.line.drain(..=i);
                let (reply, upgrade) = (self.on)(&l);
                if let Some(r) = reply { self.inbox.push_back(r.as_bytes().to_vec()); }
                if upgrade { self.tls = true; }
            }
            Ok(())
        }
        async fn read(&mut self) -> Result<Option<Vec<u8>>, String> { Ok(self.inbox.pop_front()) }
    }
    impl net::Net for Script {
        type C = ScriptConn;
        async fn connect(&self, _h: &str, _p: u16) -> Result<ScriptConn, String> {
            if let Some(e) = self.refuse { return Err(e.into()); }
            let mut inbox = VecDeque::new();
            if !self.greet.is_empty() { inbox.push_back(self.greet.clone()); }
            Ok(ScriptConn { inbox, line: String::new(), tls: false, on: self.on, hellos: self.hellos.clone(), wrote: self.wrote.clone() })
        }
    }
    fn script(greet: impl Into<Vec<u8>>, on: fn(&str) -> (Option<&'static str>, bool)) -> Script {
        Script { greet: greet.into(), on, hellos: Rc::new(RefCell::new(0)), refuse: None, wrote: Rc::new(RefCell::new(vec![])) }
    }

    #[test]
    fn starttls_then_hellos_for_smtp_imap_and_pop3() {
        let smtp = script("220-mx.example.com ESMTP\r\n220 ready\r\n", |l| if l.to_ascii_uppercase().starts_with("EHLO") { (Some("250-mx.example.com\r\n250-SIZE 1000\r\n250 STARTTLS\r\n"), false) } else if l.eq_ignore_ascii_case("STARTTLS") { (Some("220 go ahead\r\n"), true) } else { (Some("500 no\r\n"), false) });
        let imap = script("* OK IMAP ready\r\n", |l| if l.eq_ignore_ascii_case("a1 STARTTLS") { (Some("a1 OK begin TLS\r\n"), true) } else { (Some("a1 BAD\r\n"), false) });
        let pop3 = script("+OK POP3 ready\r\n", |l| if l.eq_ignore_ascii_case("STLS") { (Some("+OK begin TLS\r\n"), true) } else { (Some("-ERR\r\n"), false) });
        for (s, port, proto) in [(&smtp, 587u16, "smtp"), (&imap, 143, "imap"), (&pop3, 110, "pop3")] {
            let v = block_on(probe(s, "mail.example.com", port, false));
            assert_eq!(v["starttls"], proto, "{proto}");
            assert_eq!(v["error"], Value::Null, "{proto}: {v}");
            assert_eq!(v["tls"]["tls"], "1.3", "{proto}");
            assert_eq!(v["tls"]["chosen"], "X25519MLKEM768", "{proto}");
            assert_eq!(v["tls"]["groups"], json!(["X25519MLKEM768"]), "{proto}");
        }
    }

    #[test]
    fn a_mail_server_without_starttls() {
        let plain = script("220 hi\r\n", |_| (Some("250-x\r\n250 SIZE 1\r\n"), false));
        let v = block_on(probe(&plain, "mail.example.com", 587, false));
        assert_eq!(v, json!({ "host": "mail.example.com", "port": 587, "starttls": "smtp", "tls": null, "error": "no-starttls" }));
    }

    #[test]
    fn ssh_identifies_only_after_the_server_and_once() {
        let mut kex = b"SSH-2.0-OpenSSH_9.9\r\n".to_vec();
        let mut payload = vec![20u8]; payload.extend([0u8; 16]);
        for l in ["mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "a", "a", "h", "h", "none", "none", "", ""] { payload.extend((l.len() as u32).to_be_bytes()); payload.extend(l.as_bytes()); }
        payload.extend([0u8; 5]);
        let pad = 4usize; kex.extend(((payload.len() + pad + 1) as u32).to_be_bytes()); kex.push(pad as u8); kex.extend(payload); kex.extend(vec![0u8; pad]);
        let s = script(kex, |_| (None, false));
        let v = block_on(probe(&s, "example.com", 22, false));
        assert_eq!(v["ssh"]["software"], "OpenSSH_9.9", "{v}");
        assert_eq!(v["ssh"]["pq"], json!(["mlkem768x25519-sha256"]));
        assert_eq!(*s.wrote.borrow(), vec!["SSH-2.0-CyberView_pq_check\r\n".to_string()]);
    }

    #[test]
    fn refused_connections_say_why() {
        let mut s = script("", |_| (None, false));
        s.refuse = Some("blocked");
        assert_eq!(block_on(probe(&s, "example.com", 443, true)), json!({ "host": "example.com", "port": 443, "starttls": null, "tls": null, "error": "blocked", "cert": null }));
        assert_eq!(block_on(probe(&s, "example.com", 22, false))["error"], "blocked");
        s.refuse = Some("connect");
        assert_eq!(block_on(probe(&s, "example.com", 22, false))["error"], "connect");
    }
}
