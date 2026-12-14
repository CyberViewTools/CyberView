//! Which names and ports to test, the grade, the summary sentence, the bulk list, the CSV, the share link, and how each
//! row and CyberView's own test are put into words (site/pq-lib.js, first part).

use super::js::*;
use serde_json::{json, Value};

pub const SUBS: [&str; 17] = ["api", "app", "login", "auth", "sso", "my", "portal", "secure", "admin", "vpn", "remote", "sslvpn", "gateway", "mail", "webmail", "owa", "autodiscover"];
pub const WEB_PORTS: [u16; 2] = [8443, 853];
pub const REMOTE: [&str; 8] = ["vpn", "remote", "sslvpn", "gateway", "citrix", "access", "gp", "ra"];
pub const VPN_PORTS: [u16; 2] = [10443, 4443];
pub const STARTTLS_PORTS: [u16; 3] = [587, 143, 110];
pub const MAIL_PORTS: [u16; 3] = [993, 995, 465];
pub const MAX_BULK: usize = 25;

pub fn names(domain: Option<&Value>, subs: bool) -> Value {
    let b = base(domain);
    if b.is_empty() { return json!([]); }
    let mut out = vec![b.clone(), format!("www.{b}")];
    if subs { for x in SUBS { out.push(format!("{x}.{b}")); } }
    let mut seen: Vec<String> = vec![];
    for h in out { if !seen.contains(&h) && clean_s(&h) == h { seen.push(h); } }
    json!(seen)
}

fn port_is(r: &Value, p: u16) -> bool { at(r, "port").and_then(|x| x.as_f64()) == Some(p as f64) }
fn host_is(r: &Value, h: &str) -> bool { at(r, "host").and_then(|x| x.as_str()) == Some(h) }

pub fn extra_ports(domain: Option<&Value>, rows: &[Value]) -> Value {
    let b = base(domain);
    let mut out: Vec<(String, u16)> = vec![];
    let exists = |h: &str| rows.iter().any(|r| host_is(r, h) && port_is(r, 443) && !is_false(g(r, "exists")));
    for h in [b.clone(), format!("www.{b}")] { if exists(&h) { for p in WEB_PORTS { out.push((h.clone(), p)); } } }
    if exists(&format!("mail.{b}")) { for p in MAIL_PORTS { out.push((format!("mail.{b}"), p)); } }
    for r in rows {
        let host = s_or(at(r, "host"));
        let first = host.split('.').next().unwrap_or("").to_string();
        if port_is(r, 443) && !is_false(g(r, "exists")) && REMOTE.contains(&first.as_str()) && host.ends_with(&format!(".{b}")) {
            for p in VPN_PORTS { if !out.iter().any(|(h, q)| *h == host && *q == p) { out.push((host.clone(), p)); } }
        }
    }
    Value::Array(out.into_iter().map(|(h, p)| json!({ "host": h, "port": p })).collect())
}

/// Rows that answered (rows answering without TLS 1.3, or with only the Kyber draft, count as "no").
fn answered(rows: &[Value]) -> Vec<Value> {
    rows.iter().filter(|r| g(r, "pq").is_boolean() || (!is_false(g(r, "exists")) && matches!(g(r, "reason").as_str(), Some("tls") | Some("plain"))))
        .map(|r| {
            if g(r, "pq").is_boolean() && !(is_true(g(r, "pq")) && truthy(g(r, "draft"))) { return r.clone(); }
            let issues = if truthy(g(r, "issues")) { g(r, "issues").clone() } else { json!([]) };
            let reason = if truthy(g(r, "reason")) { g(r, "reason").clone() } else { json!("draft") };
            let mut o = Obj::new();
            o.insert("host".into(), at(r, "host").cloned().unwrap_or(Value::Null));
            o.insert("port".into(), at(r, "port").cloned().unwrap_or(Value::Null));
            o.insert("pq".into(), json!(false)); o.insert("issues".into(), issues); o.insert("reason".into(), reason);
            if at(r, "host").is_none() { o.remove("host"); }
            if at(r, "port").is_none() { o.remove("port"); }
            Value::Object(o)
        }).collect()
}

pub fn grade(domain: Option<&Value>, rows: &[Value]) -> Value {
    let b = base(domain); let a = answered(rows);
    let main = a.iter().find(|r| host_is(r, &b) && port_is(r, 443)).or_else(|| a.iter().find(|r| host_is(r, &format!("www.{b}")) && port_is(r, 443))).cloned();
    let yes = a.iter().filter(|r| truthy(g(r, "pq"))).count();
    let issues = a.iter().filter(|r| truthy(g(r, "issues")) && g(r, "issues").as_array().map_or_else(|| num(Some(g(g(r, "issues"), "length"))) > 0.0, |x| !x.is_empty())).count();
    let mut letter = "";
    if !a.is_empty() {
        letter = if yes == a.len() { if issues > 0 { "B" } else { "A" } } else if main.as_ref().is_some_and(|m| truthy(g(m, "pq"))) { "C" } else if yes > 0 { "D" } else { "F" };
    }
    json!({ "letter": letter, "main": main, "answered": a.len(), "pq": yes, "issues": issues })
}

pub fn summary(domain: Option<&Value>, gr: &Value) -> String {
    let b = base(domain);
    let letter = s_or(at(gr, "letter"));
    if letter.is_empty() { return format!("No name on {b} answered a TLS 1.3 test on the names and ports tried."); }
    let ans = at(gr, "answered");
    let of = format!("{} of {} name{} and ports that answered", s(at(gr, "pq")), s(ans), if ans.and_then(|x| x.as_f64()) == Some(1.0) { "" } else { "s" });
    match letter.as_str() {
        "A" => format!("Everything on {b} that answered uses a post-quantum key exchange ({of})."),
        "B" => format!("Everything on {b} is post-quantum, but {} answered with a handshake problem that can break connections ({of}).", s(at(gr, "issues"))),
        "C" => format!("The main site of {b} is post-quantum, but other names or ports are not ({of})."),
        "D" => format!("The main site of {b} is not post-quantum, though something else on it is ({of})."),
        _ => format!("Nothing on {b} that answered is post-quantum ({of}). Traffic recorded today could be decrypted once a large quantum computer exists."),
    }
}

pub fn parse_list(text: Option<&Value>) -> Value {
    let t = s_or(text);
    let (mut out, mut bad): (Vec<String>, Vec<String>) = (vec![], vec![]);
    for tok in t.split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == '\u{feff}') {
        if tok.is_empty() { continue; }
        let b = base_s(tok);
        if b.is_empty() { if bad.len() < 10 { bad.push(take(tok, 60)); } continue; }
        if !out.contains(&b) { out.push(b); }
    }
    let dropped = out.len().saturating_sub(MAX_BULK);
    out.truncate(MAX_BULK);
    json!({ "domains": out, "dropped": dropped, "bad": bad })
}

fn cell(v: Option<&Value>) -> String {
    let mut x = match v { None | Some(Value::Null) => String::new(), o => s(o) };
    if x.starts_with(['=', '+', '-', '@', '\t', '\r']) { x = format!("'{x}"); }
    format!("\"{}\"", x.replace('"', "\"\""))
}
pub fn csv(rows: &[Value]) -> String {
    let mut lines = vec!["domain,grade,main_site_pq,main_site_kex,www_pq,www_kex,checked_at".to_string()];
    for r in rows { lines.push(["domain", "grade", "mainPq", "mainKex", "wwwPq", "wwwKex", "checkedAt"].iter().map(|k| cell(at(r, k))).collect::<Vec<_>>().join(",")); }
    lines.join("\r\n") + "\r\n"
}

pub fn to_hash(domain: Option<&Value>, subs: bool, ports: bool) -> String {
    format!("#d={}&s={}&p={}", base(domain), subs as u8, ports as u8)
}
fn decode(x: &str) -> Option<String> {
    let b = x.as_bytes(); let mut out = vec![]; let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' { let h = x.get(i + 1..i + 3)?; out.push(u8::from_str_radix(h, 16).ok()?); i += 3; } else { out.push(b[i]); i += 1; }
    }
    String::from_utf8(out).ok()
}
pub fn from_hash(hash: Option<&Value>) -> Value {
    let h = s_or(hash);
    let h = h.strip_prefix('#').unwrap_or(&h);
    let mut q: Vec<(String, String)> = vec![];
    for kv in h.split('&') {
        if let Some(i) = kv.find('=') { if i > 0 { if let Some(v) = decode(&kv[i + 1..]) { q.retain(|(k, _)| k != &kv[..i]); q.push((kv[..i].to_string(), v)); } } }
    }
    let get = |k: &str| q.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone());
    let d = base_s(&get("d").unwrap_or_default());
    if d.is_empty() { return Value::Null; }
    json!({ "domain": d, "subs": get("s").as_deref() != Some("0"), "ports": get("p").as_deref() == Some("1") })
}

pub fn label(row: &Value) -> Value {
    let l = |t: &str, c: &str, n: &str| json!({ "text": t, "cls": c, "note": n });
    if is_false(g(row, "exists")) { return l("Not in DNS", "none", ""); }
    if is_true(g(row, "pq")) && truthy(g(row, "draft")) { return l("Draft only", "no", "Agrees only an obsolete Kyber draft, which current browsers no longer offer, so they get a classical connection. Move to X25519MLKEM768."); }
    if is_true(g(row, "pq")) { return l("Yes", "yes", if g(row, "by").as_str() == Some("probe") && !truthy(g(row, "note")) { "From CyberView's own handshake test (Radar's test gave no answer)." } else { "" }); }
    if is_false(g(row, "pq")) { return l("No", "no", ""); }
    let e = g(row, "error").as_str(); let r = g(row, "reason").as_str();
    if e == Some("busy") { return l("Busy", "none", "Too many tests right now; Retest in a minute."); }
    if e == Some("not-configured") { return l("Not checked", "none", ""); }
    match r {
        Some("refused") => l("Port not open", "none", "Nothing answers on this port."),
        Some("timeout") => l("Timed out", "none", "No answer in time; it may block tests."),
        Some("dns") => l("Not in DNS", "none", ""),
        Some("tls") => l("No TLS 1.3", "no", "Answers, but not with TLS 1.3, so no post-quantum key exchange is possible."),
        Some("plain") => l("No encryption", "no", "Answers, but does not offer STARTTLS, so mail here travels unencrypted."),
        _ => l("No TLS 1.3 answer", "none", "Nothing answered a TLS 1.3 test here: the port may be closed or the service may block tests."),
    }
}

pub fn probe_note(res: &Value, cf: bool) -> String {
    if !is_obj(res) { return String::new(); }
    let who = format!("CyberView's own handshake test{}", if g(res, "via").as_str() == Some("outside") { " (run from outside Cloudflare's network)" } else { "" });
    let cl = |x: Option<&Value>| take(&keep(&s_or(x), ".-"), 40);
    if is_false(g(res, "exists")) { return String::new(); }
    let t = g(res, "tls");
    if !truthy(t) || !is_obj(t) {
        let e = g(res, "error").as_str();
        if e == Some("blocked") || (cf && e == Some("connect")) { return format!("This site is on Cloudflare's network, which {who} cannot connect to, so the results come from Radar's test alone. That is normal for Cloudflare sites and is not counted against the domain."); }
        return if truthy(g(res, "error")) { format!("{who} got no usable answer, so Radar's answer stands alone.") } else { String::new() };
    }
    if g(t, "tls").as_str() == Some("1.2") { return format!("{who}: the server speaks only TLS 1.2, where no post-quantum key exchange exists. Enabling TLS 1.3 is the first step."); }
    let all: Vec<String> = g(t, "groups").as_array().map(|a| a.iter().map(|x| cl(Some(x))).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    let also = if all.len() > 1 { format!(" It supports {} post-quantum groups: {}.", all.len(), all.join(", ")) } else { String::new() };
    let k1024 = if truthy(g(t, "mlkem1024")) { " That includes ML-KEM-1024, which CNSA 2.0 and Australia's ISM require.".to_string() } else if !all.is_empty() { " None of them is ML-KEM-1024, which CNSA 2.0 (US national security systems) and Australia's ISM require.".to_string() } else { String::new() };
    if truthy(g(t, "chosen_pq")) { return format!("{who} agrees: offered post-quantum and classical groups, the server picks {}.{also}{k1024}", cl(at(t, "chosen"))); }
    if is_true(g(t, "supports_pq")) && truthy(g(t, "draft_only")) { return format!("{who}: the server only supports the obsolete {} draft, which current browsers no longer offer.", cl(at(t, "supports"))); }
    if is_true(g(t, "supports_pq")) { return format!("{who}: the server supports {} but picked {} when offered both, so clients that also offer classical groups can end up classical. Make the post-quantum hybrid its first choice.{also}{k1024}", cl(at(t, "supports")), cl(at(t, "chosen"))); }
    if is_false(g(t, "supports_pq")) { let c = cl(at(t, "chosen")); return format!("{who}: the server picked {} and supports no post-quantum group.", if c.is_empty() { "a classical group".into() } else { c }); }
    String::new()
}

pub fn ssh_row(domain: Option<&Value>, res: &Value) -> Value {
    let b = base(domain);
    let sv = g(res, "ssh");
    if b.is_empty() || !is_obj(res) || !truthy(sv) || !is_obj(sv) { return Value::Null; }
    let pq: Vec<String> = g(sv, "pq").as_array().map(|a| a.iter().map(|x| take(&keep(&s(Some(x)), "@.+-"), 60)).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    let sw = take(&keep(&s_or(at(sv, "software")), " .+~-"), 60);
    let kex = pq.first().cloned().unwrap_or_else(|| take(&keep(&s_or(at(sv, "first")), "@.+-"), 60));
    let note = (if pq.is_empty() { "SSH server offers no post-quantum key exchange (OpenSSH 9.0 and later have one; 10.0 uses it by default).".to_string() } else { format!("SSH server offers {}.", pq.iter().take(3).cloned().collect::<Vec<_>>().join(", ")) })
        + &(if sw.is_empty() { String::new() } else { format!(" Software: {sw}.") });
    json!({ "host": b, "port": 22, "pq": !pq.is_empty(), "kex": kex, "issues": [], "by": "ssh", "note": note })
}

pub fn starttls_row(host: Option<&Value>, port: &Value, res: &Value) -> Value {
    let h = clean(host);
    if h.is_empty() || !is_obj(res) || is_false(g(res, "exists")) { return Value::Null; }
    let name = match port.as_f64().map(|p| p as i64) { Some(587) => "SMTP submission", Some(143) => "IMAP", Some(110) => "POP3", _ => match port.as_str() { Some("587") => "SMTP submission", Some("143") => "IMAP", Some("110") => "POP3", _ => "mail" } };
    let what = format!("{name} with STARTTLS. Tested by CyberView's own handshake test.");
    if g(res, "error").as_str() == Some("no-starttls") { return json!({ "host": h, "port": port, "error": "unreachable", "reason": "plain", "issues": [], "by": "probe" }); }
    let t = g(res, "tls");
    if !truthy(t) || !is_obj(t) { return Value::Null; }
    if g(t, "tls").as_str() == Some("1.2") { return json!({ "host": h, "port": port, "error": "unreachable", "reason": "tls", "issues": [], "by": "probe", "note": what }); }
    if !truthy(g(t, "chosen")) { return Value::Null; }
    let groups: Vec<String> = g(t, "groups").as_array().map(|a| a.iter().map(|x| keep(&s(Some(x)), ".-")).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
    let note = what + &(if !truthy(g(t, "chosen_pq")) && !groups.is_empty() { format!(" It supports {} but picked a classical group.", groups[0]) } else { String::new() });
    json!({ "host": h, "port": port, "pq": is_true(g(t, "chosen_pq")), "kex": take(&keep(&s(at(t, "chosen")), ".-"), 60), "issues": [], "by": "probe", "note": note })
}

pub fn retryable(row: &Value) -> Value {
    if !truthy(row) { return row.clone(); }
    let e = g(row, "error").as_str(); let r = g(row, "reason").as_str();
    json!(e == Some("busy") || (e == Some("unreachable") && r != Some("refused") && r != Some("dns")))
}
