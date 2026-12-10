//! The other security checks: merging Mozilla's and the real browser's scans into the facts, the checklist sentences, the
//! overall score and what to fix first, and the internal-names and takeover findings (site/pq-lib.js, middle part).
//! One fix over the JavaScript: three items ("Where encryption ends", "HTTPS record", "DNSSEC signing algorithm") were
//! added without a state, so the page showed their titles with no text; they are "info" items with their text now.

use super::js::*;
use serde_json::{json, Value};

fn copy_obj(p: &Value) -> Obj { p.as_object().cloned().unwrap_or_default() }

pub fn with_headers(p: &Value, h: &Value) -> Value {
    if !truthy(p) || !is_obj(p) { return p.clone(); }
    let o = if truthy(h) && is_obj(h) && truthy(g(h, "observatory")) && is_obj(g(h, "observatory")) { Some(g(h, "observatory")) } else { None };
    let mut out = copy_obj(p);
    let Some(o) = o else { return Value::Object(out) };
    out.insert("observatory".into(), o.clone());
    if is_true(g(p, "https_unreadable")) && at(o, "hsts").is_some() {
        let hs = g(o, "hsts");
        out.insert("hsts".into(), if truthy(hs) && is_obj(hs) { hs.clone() } else { Value::Null });
        out.insert("hsts_source".into(), json!("observatory"));
        let host = g(o, "destination").as_str().and_then(|d| {
            let low = d.to_ascii_lowercase();
            low.starts_with("https://").then(|| d[8..].split(['/', ':', '?', '#']).next().unwrap_or("").to_string()).filter(|x| !x.is_empty())
        }).unwrap_or_default();
        let c = if host.is_empty() { String::new() } else { clean_s(&host) };
        out.insert("hsts_host".into(), if host.is_empty() { Value::Null } else { json!(c) });
    }
    Value::Object(out)
}

pub fn parse_hsts(h: &Value) -> Value {
    if !truthy(h) { return Value::Null; }
    let x = s(Some(h)); let low = x.to_ascii_lowercase();
    let mut max_age = 0.0;
    if let Some(i) = low.find("max-age") {
        let rest = low[i + 7..].trim_start();
        if let Some(r) = rest.strip_prefix('=') {
            let r = r.trim_start(); let r = r.strip_prefix('"').unwrap_or(r);
            let d: String = r.chars().take_while(|c| c.is_ascii_digit()).collect();
            if !d.is_empty() { max_age = d.parse::<f64>().unwrap_or(f64::INFINITY).min(1e9); }
        }
    }
    json!({ "max_age": max_age, "subdomains": low.contains("includesubdomains"), "preload": low.contains("preload") })
}

pub fn with_browser(p: &Value, r: &Value) -> Value {
    if !truthy(p) || !is_obj(p) { return p.clone(); }
    let b = if truthy(r) && is_obj(r) && truthy(g(r, "browser")) && is_obj(g(r, "browser")) { Some(g(r, "browser")) } else { None };
    let mut out = copy_obj(p);
    let Some(b) = b.filter(|b| is_true(g(b, "on_domain"))) else { return Value::Object(out) };
    out.insert("browser".into(), b.clone());
    if is_true(g(b, "challenged")) { return Value::Object(out); }
    let hv = if truthy(g(b, "headers")) && is_obj(g(b, "headers")) { g(g(b, "headers"), "strict-transport-security").clone() } else { json!("") };
    if !(g(p, "hsts_source").as_str() == Some("cyberview") && truthy(g(p, "hsts"))) {
        out.insert("hsts".into(), parse_hsts(&hv));
        out.insert("hsts_source".into(), json!("browser"));
        let c = clean(Some(&json!(s_or(at(b, "final_host")))));
        out.insert("hsts_host".into(), if c.is_empty() { Value::Null } else { json!(c) });
    }
    Value::Object(out)
}

fn dns_name(v: Option<&Value>) -> String {
    let mut x = s_or(v).to_lowercase();
    if x.ends_with('.') { x.pop(); }
    let labels: Vec<&str> = x.split('.').collect();
    if labels.len() < 2 || x.len() > 253 { return String::new(); }
    let last = labels[labels.len() - 1];
    let first_ok = |l: &str| !l.is_empty() && l.len() <= 63 && l.starts_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-');
    let last_ok = last.len() >= 2 && last.len() <= 63 && last.starts_with(|c: char| c.is_ascii_lowercase()) && last.ends_with(|c: char| c.is_ascii_lowercase() || c.is_ascii_digit()) && last.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
    if labels[..labels.len() - 1].iter().all(|l| first_ok(l)) && last_ok { x } else { String::new() }
}

const PRIORITY: [&str; 22] = ["takeover", "dnssec-bogus", "certs", "hsts", "dmarc", "spf", "spf-lookups", "browser", "redirect", "internal", "mta-sts", "caa", "dnssec", "rpki",
    "observatory", "security-txt", "preload", "dkim", "ns", "tls-rpt", "ipv6", "cert-keys"];

pub fn overall(pq_letter: &Value, items: &Value) -> Value {
    let list: Vec<&Value> = items.as_array().map(|a| a.iter().collect()).unwrap_or_default();
    let scored: Vec<&Value> = list.into_iter().filter(|x| truthy(x) && matches!(g(x, "state").as_str(), Some("good") | Some("warn") | Some("bad"))).collect();
    let post = if scored.is_empty() { None } else { Some(scored.iter().map(|x| match g(x, "state").as_str() { Some("good") => 1.0, Some("warn") => 0.5, _ => 0.0 }).sum::<f64>() / scored.len() as f64) };
    let pq = match pq_letter.as_str() { Some("A") => Some(100.0), Some("B") => Some(80.0), Some("C") => Some(60.0), Some("D") => Some(35.0), Some("F") => Some(0.0), _ => None };
    if post.is_none() && pq.is_none() { return Value::Null; }
    let score = round(match (pq, post) { (None, Some(p)) => p * 100.0, (Some(q), None) => q, (Some(q), Some(p)) => 0.3 * q + 0.7 * p * 100.0, _ => 0.0 });
    let letter = if score >= 90.0 { "A" } else if score >= 80.0 { "B" } else if score >= 65.0 { "C" } else if score >= 50.0 { "D" } else { "F" };
    let rank = |x: &Value| { let i = PRIORITY.iter().position(|k| g(x, "key").as_str() == Some(k)); (if g(x, "state").as_str() == Some("bad") { 0 } else { 100 }) + i.unwrap_or(50) };
    let mut bad: Vec<&Value> = scored.iter().copied().filter(|x| g(x, "state").as_str() != Some("good")).collect();
    bad.sort_by_key(|x| rank(x));     // stable, as Array.prototype.sort is
    let mut fixes: Vec<Value> = bad.iter().map(|x| { let mut o = Obj::new(); if let Some(t) = at(x, "title") { o.insert("title".into(), t.clone()); }
        if let Some(t) = at(x, "text") { o.insert("text".into(), t.clone()); } Value::Object(o) }).collect();
    if pq.is_some_and(|q| q < 60.0) {
        let at_i = if scored.iter().any(|x| g(x, "state").as_str() == Some("bad")) { 1 } else { 0 };
        fixes.insert(at_i.min(fixes.len()), json!({ "title": "Post-quantum key exchange", "text": "Turn on the hybrid X25519MLKEM768 key exchange on the main site (most CDNs and current web servers support it), so traffic recorded today cannot be decrypted later." }));
    }
    fixes.truncate(3);
    json!({ "score": score, "letter": letter, "fixes": fixes })
}

fn iso_time(v: &Value) -> String {
    let x = g(v, "scanned_at").as_str().unwrap_or("");
    let b = x.as_bytes();
    let ok = b.len() >= 16 && b[..4].iter().all(u8::is_ascii_digit) && b[4] == b'-' && b[5..7].iter().all(u8::is_ascii_digit) && b[7] == b'-' && b[8..10].iter().all(u8::is_ascii_digit)
        && b[10] == b'T' && b[11..13].iter().all(u8::is_ascii_digit) && b[13] == b':' && b[14..16].iter().all(u8::is_ascii_digit);
    if ok { format!("{} UTC", x[..16].replace('T', " ")) } else { String::new() }
}
fn days(x: f64) -> String { fmt_num(round(x / 86400.0)) }

/// The checklist. now_ms: the time "expires in N days" is measured from.
pub fn posture(p: &Value, now_ms: f64) -> Value {
    if !truthy(p) || !is_obj(p) { return json!([]); }
    let mut out: Vec<Value> = vec![];
    let db = base(at(p, "domain"));
    let d = if db.is_empty() { "this domain".to_string() } else { db };
    let mut add = |key: &str, title: &str, state: &str, text: String| out.push(json!({ "key": key, "title": title, "state": state, "text": text }));
    let https = truthy(g(p, "https"));
    match g(p, "redirect_https") {
        Value::Bool(true) => { let hops = num(at(p, "redirect_hops")); add("redirect", "HTTPS redirect", "good", format!("http://{d} sends visitors to https://{}.", if hops > 1.0 { format!(" (after {} redirects; one straight to https:// is faster and leaks less)", fmt_num(9f64.min(hops.floor()))) } else { String::new() })); }
        Value::Bool(false) => add("redirect", "HTTPS redirect", if https { "bad" } else { "info" }, if https { format!("http://{d} does not send visitors to https://, so a first visit can be read or changed on the way.") } else { format!("Nothing answers on http:// or https:// at {d} itself.") }),
        _ => {}
    }
    let o = if truthy(g(p, "observatory")) && is_obj(g(p, "observatory")) { Some(g(p, "observatory")) } else { None };
    let when = o.map(iso_time).unwrap_or_default();
    let by_moz = format!(" (read by Mozilla's HTTP Observatory{}, because {d} did not complete an HTTPS connection with CyberView's checker)", if when.is_empty() { String::new() } else { format!(", scanned {when}") });
    let bw = if truthy(g(p, "browser")) && is_obj(g(p, "browser")) { Some(g(p, "browser")) } else { None };
    let bwhen = bw.map(iso_time).unwrap_or_default();
    let hsts_host = s_or(at(p, "hsts_host"));
    let other_host = truthy(g(p, "hsts_host")) && g(p, "hsts_host") != g(p, "domain");
    let hsts_text = |h: &Value, on: &str, by: &str, long_extra: bool| -> (String, &'static str) {
        let ma = num(at(h, "max_age"));
        if truthy(h) && ma >= 15768000.0 {
            (format!("Browsers are told to use HTTPS only{on}, for {} days{}{by}.", days(ma), if long_extra { format!("{}{}", if truthy(g(h, "subdomains")) { ", subdomains too" } else { "" }, if truthy(g(h, "preload")) { ", and it asks to be preloaded" } else { "" }) } else { String::new() }), "good")
        } else if truthy(h) && ma > 0.0 { (format!("HSTS is set{on} but short ({} days){by}.", days(ma)), "warn") }
        else { (String::new(), "bad") }
    };
    if g(p, "hsts_source").as_str() == Some("browser") {
        let on = if other_host { format!(" on {}", clean_s(&hsts_host)) } else { String::new() };
        let by_b = format!(" (seen by a real browser through Cloudflare's URL Scanner{})", if bwhen.is_empty() { String::new() } else { format!(", {bwhen}") });
        let (t, st) = hsts_text(g(p, "hsts"), &on, &by_b, true);
        add("hsts", "HSTS", st, if st == "bad" { format!("No HSTS header{on}{by_b}: browsers may connect without encryption before being redirected.") } else { t });
    } else if https && is_true(g(p, "https_unreadable")) && g(p, "hsts_source").as_str() == Some("observatory") {
        let on = if other_host { format!(" on {}", clean_s(&hsts_host)) } else { String::new() };
        let (t, st) = hsts_text(g(p, "hsts"), &on, &by_moz, false);
        add("hsts", "HSTS", st, if st == "bad" { format!("No HSTS header{on}{by_moz}: browsers may connect without encryption before being redirected.") } else { t });
    } else if https && is_true(g(p, "https_unreadable")) {
        add("hsts", "HSTS", "info", format!("Could not be read: {d} did not complete an HTTPS connection with CyberView's checker, so its HTTPS headers and security.txt are unknown, not missing."));
    } else if https {
        let h = g(p, "hsts");
        let on = if other_host { format!(" (set on {}, where {d} sends visitors)", clean_s(&hsts_host)) } else { String::new() };
        let ma = num(at(h, "max_age"));
        if truthy(h) && ma >= 15768000.0 { add("hsts", "HSTS", "good", format!("Browsers are told to use HTTPS only{on}, for {} days{}{}.", days(ma), if truthy(g(h, "subdomains")) { ", subdomains too" } else { "" }, if truthy(g(h, "preload")) { ", and it asks to be preloaded" } else { "" })); }
        else if truthy(h) && ma > 0.0 { add("hsts", "HSTS", "warn", format!("HSTS is set{on} but short ({} days); six months or more is recommended.", days(ma))); }
        else { add("hsts", "HSTS", "bad", "No HSTS header: browsers may connect without encryption before being redirected.".into()); }
    }
    if let Some(st) = g(p, "hsts_preload_list").as_str() {
        match st {
            "preloaded" => add("preload", "HSTS preload list", "good", format!("{d} is on the HTTPS-only list built into Chrome, Firefox, Safari and Edge, so even a first visit uses HTTPS.")),
            "pending" => add("preload", "HSTS preload list", "info", format!("{d} is waiting to be added to the HTTPS-only list built into browsers.")),
            _ => add("preload", "HSTS preload list", "info", format!("{d} is not on the HTTPS-only list built into browsers (hstspreload.org), so a first visit can still start over plain HTTP.")),
        }
    }
    let sv_chain = g(g(p, "served"), "chain").as_array().filter(|a| !a.is_empty());
    let c = g(p, "certs");
    if truthy(c) && is_obj(c) && finite(at(c, "count")).is_some() {
        let count = finite(at(c, "count")).unwrap();
        let newest = g(c, "newest_not_after").as_str().filter(|x| !x.is_empty()).and_then(date_parse);
        let dleft = newest.map(|n| ((n - now_ms) / 86400000.0).floor());
        let life = finite(at(c, "newest_days")).filter(|x| *x > 0.0).unwrap_or(90.0);
        let bad_at = 14f64.min(life * 0.15); let warn_at = 30f64.min(life / 3.0);
        let iss = g(c, "issuers").as_array().filter(|a| !a.is_empty()).map(|a| format!(" Issued by {}.", a.iter().take(3).map(|x| s(Some(x))).collect::<Vec<_>>().join(", "))).unwrap_or_default();
        let incomplete = is_false(g(c, "complete"));
        let part = if incomplete { " (the logs list more certificates than were read, so a newer one may exist)" } else { "" };
        let na = s(at(c, "newest_not_after"));
        if count == 0.0 { add("certs", "Certificates", "warn", format!("No unexpired certificate for {d} is listed in public certificate logs.")); }
        else if dleft.is_some_and(|x| x < bad_at) && !incomplete {
            let x = dleft.unwrap();
            add("certs", "Certificates", "bad", format!("The newest certificate naming {d} expires in {} day{} ({}) and no replacement is in the public logs yet.{iss}", fmt_num(x.max(0.0)), if x == 1.0 { "" } else { "s" }, take(&na, 10)));
        } else {
            let st = if dleft.is_some_and(|x| x < warn_at) && !incomplete { "warn" } else { "good" };
            let nd = finite(at(c, "newest_days")).map(|x| format!(" (a {}-day certificate)", fmt_num(x))).unwrap_or_default();
            add("certs", "Certificates", st, format!("{} unexpired certificate{} naming {d} in public logs; the newest runs to {}{nd}{part}.{iss}", fmt_num(count), if count == 1.0 { "" } else { "s" }, take(&s_or(at(c, "newest_not_after")), 10)));
        }
        let keys: Vec<String> = g(c, "keys").as_array().map(|a| a.iter().map(|k| take(&keep(&s(Some(k)), " -"), 20)).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
        if !keys.is_empty() && sv_chain.is_none() {
            let weak: Vec<&String> = keys.iter().filter(|k| k.strip_prefix("RSA ").and_then(|b| (!b.is_empty() && b.chars().all(|c| c.is_ascii_digit())).then(|| b.parse::<f64>().ok()).flatten()).is_some_and(|b| b < 2048.0)).collect();
            if weak.is_empty() {
                add("cert-keys", "Certificate keys (post-quantum signatures)", "info", format!("Certificates use {} keys: classical signatures, like every public website today. That is not a harvest-now risk (a signature has to be forged at the moment of the connection), and no public certificate authority issues ML-DSA certificates yet; plan to switch when they do.", keys.join(" and ")));
            } else {
                add("cert-keys", "Certificate keys (post-quantum signatures)", "bad", format!("A certificate uses a key shorter than 2048 bits ({}), which is weak today, quantum computer or not.", weak.iter().map(|x| x.as_str()).collect::<Vec<_>>().join(", ")));
            }
        }
    }
    if let Some(chain) = sv_chain {
        let leaf = &chain[0];
        let cl = |x: Option<&Value>| take(&keep(&match x { None | Some(Value::Null) => String::new(), o => s(o) }, " .,&()'@-"), 60);
        let key_txt = |x: &Value| match g(x, "key").as_str() { Some("RSA") => format!("RSA {}", if truthy(g(x, "key_bits")) { s(at(x, "key_bits")) } else { "?".into() }), Some("EC") => format!("ECDSA {}", cl(at(x, "curve"))), _ => cl(at(x, "key")) };
        let mut wk: Vec<&Value> = chain[..chain.len() - 1].iter().collect(); if chain.len() == 1 { wk.push(leaf); }
        let weak_key = wk.iter().any(|x| g(x, "key").as_str() == Some("RSA") && truthy(g(x, "key_bits")) && num(at(x, "key_bits")) < 2048.0);
        let sha1 = chain[..1.max(chain.len() - 1)].iter().any(|x| { let t = s(at(x, "sig")); t.contains("sha1") || t.contains("SHA1") });
        let pqc = chain.iter().any(|x| truthy(g(x, "pq_key")) || truthy(g(x, "pq_sig")));
        let end = g(leaf, "not_after").as_str().filter(|x| !x.is_empty()).and_then(date_parse);
        let expired = end.is_some_and(|e| e < now_ms);
        let self_signed = chain.len() == 1 && truthy(g(leaf, "subject")) && g(leaf, "subject") == g(leaf, "issuer");
        let hc = clean(Some(&json!(s_or(at(p, "served_host")))));
        let host = if hc.is_empty() { d.clone() } else { hc };
        let mut txt = format!("{host} serves a certificate for {} with an {} key, signed with {} by {}{}; {} certificate{} in the chain ({}).", cl(at(leaf, "subject")), key_txt(leaf), cl(at(leaf, "sig")), cl(at(leaf, "issuer")),
            if truthy(g(leaf, "not_after")) { format!(", valid to {}", take(&s(at(leaf, "not_after")), 10)) } else { String::new() }, chain.len(), if chain.len() == 1 { "" } else { "s" }, chain.iter().map(key_txt).collect::<Vec<_>>().join(", "));
        txt += if pqc { " It uses a post-quantum signature (ML-DSA or SLH-DSA)." } else { " All classical, like every public website today: plan for ML-DSA once certificate authorities and browsers support it." };
        let st = if expired || weak_key || sha1 { "bad" } else if self_signed { "warn" } else { "good" };
        add("served-cert", "Certificate served", st, format!("{}{}{}{}{txt}", if expired { "Expired. " } else { "" }, if weak_key { "A key in the chain is shorter than 2048 bits. " } else { "" }, if sha1 { "A certificate in the chain is signed with SHA-1. " } else { "" }, if self_signed { "Self-signed: browsers will not trust it. " } else { "" }));
    }
    let svd = g(p, "served");
    if truthy(svd) && is_obj(svd) {
        if is_true(g(svd, "tls12")) { add("tls12", "TLS 1.2", "info", "TLS 1.2 is still switched on, as on most sites for older clients. Post-quantum key exchange exists only in TLS 1.3, so connections that fall back to TLS 1.2 are never post-quantum: turn it off once your clients allow.".into()); }
        else if is_false(g(svd, "tls12")) { add("tls12", "TLS 1.2", "info", "TLS 1.2 is switched off: every connection uses TLS 1.3, where post-quantum key exchange is possible. (The certificate is read from the public logs instead.)".into()); }
    }
    let ns = g(p, "ns");
    if truthy(ns) && is_obj(ns) && finite(at(ns, "count")).is_some_and(|x| x > 0.0) {
        let n = finite(at(ns, "count")).unwrap();
        let prov: Vec<String> = g(ns, "providers").as_array().map(|a| a.iter().map(|x| keep(&s(Some(x)), ".-").chars().filter(|c| *c != '_').collect()).collect()).unwrap_or_default();
        let mut fam: Vec<String> = vec![]; for x in &prov { let f = x.split('.').next().unwrap_or("").to_string(); if !fam.contains(&f) { fam.push(f); } }
        if n < 2.0 { add("ns", "Name servers", "bad", format!("{d} has only one name server: if it fails, the domain disappears from the internet.")); }
        else if fam.len() < 2 { add("ns", "Name servers", "info", format!("{} name servers, all with one provider ({}): an outage there takes {d} offline.", fmt_num(n), prov.iter().take(2).cloned().collect::<Vec<_>>().join(", "))); }
        else { add("ns", "Name servers", "good", format!("{} name servers across {} providers ({}).", fmt_num(n), fam.len(), prov.iter().take(3).cloned().collect::<Vec<_>>().join(", "))); }
    }
    let rt = g(p, "routing");
    if truthy(rt) && is_obj(rt) && finite(at(rt, "asn")).is_some() {
        let who = format!("AS{}{}", s(at(rt, "asn")), if truthy(g(rt, "holder")) { format!(" ({})", take(&s(at(rt, "holder")), 60)) } else { String::new() });
        let pre2: String = s_or(at(rt, "prefix")).chars().filter(|c| c.is_ascii_digit() || *c == '.' || *c == '/').collect();
        let r = s_or(at(rt, "rpki"));
        if r == "valid" { add("rpki", "Route signing (RPKI)", "good", format!("{d} is announced by {who} in {pre2}, and the route is signed (RPKI valid), which guards against hijacked routes.")); }
        else if r.starts_with("invalid") { add("rpki", "Route signing (RPKI)", "bad", format!("The route to {d} ({pre2}, {who}) does not match its RPKI signature ({r}); networks that check RPKI may drop it.")); }
        else if !r.is_empty() { add("rpki", "Route signing (RPKI)", "warn", format!("{d} is announced by {who} in {pre2}, but the route is not signed (RPKI {r}), so a hijacked route cannot be told apart.")); }
    }
    match g(p, "ipv6") { Value::Bool(true) => add("ipv6", "IPv6", "good", format!("{d} has an IPv6 address as well as IPv4.")), Value::Bool(false) => add("ipv6", "IPv6", "info", format!("{d} has no IPv6 address; visitors on IPv6-only networks reach it through translation.")), _ => {} }
    let edge = g(p, "edge");
    if truthy(edge) && is_obj(edge) && truthy(g(edge, "provider")) {
        add("edge", "Where encryption ends", "info", format!("Visitors' encrypted connections to {d} end at {} (told by its {}), so its post-quantum setting is what visitors get; the connection on to the site's own server is separate.", take(&keep(&s(at(edge, "provider")), " .-"), 40), take(&keep(&s_or(at(edge, "by")), " "), 20)));
    } else if let Some(sv) = g(p, "server").as_str().filter(|x| !x.is_empty()) {
        add("edge", "Where encryption ends", "info", format!("{d}'s server names itself {}; the readiness plan below gives the setting for it.", take(&keep(sv, " ./()+;,:~-"), 60)));
    }
    let rr = g(p, "https_rr");
    if truthy(rr) && is_obj(rr) {
        let alpn: Vec<String> = g(rr, "alpn").as_array().map(|a| a.iter().map(|x| keep(&s(Some(x)), ".-")).collect()).unwrap_or_default();
        let first = if alpn.iter().any(|x| x == "h3") { "Advertises HTTP/3: browsers may connect over QUIC, whose handshake this check does not test (it tests TLS over TCP). ".to_string() }
            else { format!("Publishes an HTTPS DNS record{}", if alpn.is_empty() { ". ".to_string() } else { format!(" ({}). ", alpn.join(", ")) }) };
        add("https-rr", "HTTPS record", "info", first + if truthy(g(rr, "ech")) { "Encrypted Client Hello is published, so the site name is hidden from the network." } else { "No Encrypted Client Hello key is published." });
    }
    if let Some(algs) = g(p, "dnssec_algs").as_array().filter(|a| !a.is_empty()) {
        if is_true(g(p, "dnssec")) {
            add("dnssec-alg", "DNSSEC signing algorithm", "info", format!("Signed with {}: classical, like DNSSEC everywhere today. Forging it needs a quantum computer at the time of the lookup, so it is not a harvest-now risk; DNSSEC has no post-quantum algorithm in general use yet.", algs.iter().map(|x| keep(&s(Some(x)), " -")).collect::<Vec<_>>().join(" and ")));
        }
    }
    match g(p, "dnssec") {
        Value::String(x) if x == "bogus" => add("dnssec-bogus", "DNSSEC", "bad", format!("DNSSEC is broken for {d}: its signatures do not validate, so resolvers that check DNSSEC (Cloudflare's, Google's, most ISPs') cannot reach it at all.")),
        Value::Bool(true) => add("dnssec", "DNSSEC", "good", format!("DNS answers for {d} are signed and were validated.")),
        Value::Bool(false) => add("dnssec", "DNSSEC", "warn", "DNS answers are not signed with DNSSEC, so a forged answer cannot be detected.".into()),
        _ => {}
    }
    if let Some(caa) = g(p, "caa").as_array() {
        let at_t = if truthy(g(p, "caa_at")) { format!(" (set on {}, which covers {d})", clean(at(p, "caa_at"))) } else { String::new() };
        let mism: Vec<String> = g(p, "caa_mismatch").as_array().map(|a| a.iter().map(|x| take(&keep(&s(Some(x)), " .,&()'-"), 60)).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
        let first4 = caa.iter().take(4).map(|x| s(Some(x))).collect::<Vec<_>>().join(", ");
        if !caa.is_empty() && !mism.is_empty() { add("caa", "Certificate authorities (CAA)", "warn", format!("CAA allows only {first4}{at_t}, but {} issued a certificate for {d} in the last 30 days. Either CAA was changed since, or a service (often a CDN) uses an authority CAA does not list and its next renewal will fail.", mism.join(", "))); }
        else if !caa.is_empty() { add("caa", "Certificate authorities (CAA)", "good", format!("Only {first4}{} may issue certificates for {d}{at_t}.", if caa.len() > 4 { " and others" } else { "" })); }
        else if truthy(g(p, "caa_forbids_all")) { add("caa", "Certificate authorities (CAA)", "info", format!("CAA forbids every certificate authority from issuing for {d}{at_t}.")); }
        else { add("caa", "Certificate authorities (CAA)", "warn", format!("No CAA record on {d} or its parent domains: any certificate authority may issue a certificate for it.")); }
    }
    let spf = g(p, "spf");
    let spf_t = "SPF (who may send its mail)";
    if is_false(spf) { add("spf", spf_t, if truthy(g(p, "null_mx")) { "warn" } else { "bad" }, format!("No SPF record, so anyone can send mail that claims to be from {d}.")); }
    else if is_true(g(p, "spf_multiple")) { add("spf", spf_t, "bad", format!("{d} publishes more than one SPF record. Receivers then treat SPF as an error (RFC 7208), so it protects nothing: merge them into one.")); }
    else if truthy(spf) && is_obj(spf) && truthy(g(spf, "broken")) { let v = dns_name(at(spf, "via")); add("spf", spf_t, "bad", format!("The SPF record hands its policy to {} (redirect=), which has no single SPF record, so receivers treat SPF as an error.", if v.is_empty() { "another name".into() } else { v })); }
    else if truthy(spf) && is_obj(spf) {
        let all = s_or(at(spf, "all")); let vn = dns_name(at(spf, "via"));
        let via = if vn.is_empty() { String::new() } else { format!(" (the policy comes from {vn} through redirect=)") };
        match all.as_str() {
            "-all" => add("spf", spf_t, "good", format!("Lists its mail servers and rejects all others (-all){via}.")),
            "~all" => add("spf", spf_t, "warn", format!("Lists its mail servers but only marks others as suspicious (~all){via}.")),
            "+all" => add("spf", spf_t, "bad", format!("The SPF record allows every server on the internet to send as {d} (+all){via}.")),
            _ => add("spf", spf_t, "bad", format!("An SPF record exists but does not reject other senders{}{via}.", if all.is_empty() { " (no all term, so others are neutral)".to_string() } else { format!(" ({all})") })),
        }
    }
    if let Some(n) = finite(at(p, "spf_lookups")) {
        if truthy(spf) && is_obj(spf) {
            if n > 10.0 { add("spf-lookups", "SPF size", "bad", format!("The SPF record needs more than 10 DNS lookups ({} counted). Receivers then treat it as an error, so it protects nothing.", fmt_num(n))); }
            else if n >= 8.0 { add("spf-lookups", "SPF size", "warn", format!("The SPF record needs {} of the 10 DNS lookups allowed; one more service and it breaks.", fmt_num(n))); }
        }
    }
    if let Some(dk) = g(p, "dkim").as_array() {
        if !dk.is_empty() { add("dkim", "DKIM (signed mail)", "good", format!("Mail is signed: DKIM keys found at {}.", dk.iter().take(5).map(|x| s(Some(x)).chars().filter(|c| c.is_ascii_alphanumeric() || *c == '-').collect::<String>()).collect::<Vec<_>>().join(", "))); }
        else { add("dkim", "DKIM (signed mail)", "info", "No DKIM key at the common selectors (google, selector1, selector2 and others). A custom selector cannot be found from outside, so this is not proof it is missing.".into()); }
    }
    let dm = g(p, "dmarc");
    if is_false(dm) { add("dmarc", "DMARC", "bad", format!("No DMARC policy on {d} or its parent domain: receivers are not told to reject mail forged in its name.")); }
    else if truthy(dm) && is_obj(dm) && truthy(g(dm, "multiple")) { add("dmarc", "DMARC", "bad", format!("{d} publishes more than one DMARC record, so receivers ignore DMARC for it: keep one.")); }
    else if truthy(dm) && is_obj(dm) {
        let pol = g(dm, "p").as_str().unwrap_or("");
        let from = if truthy(g(p, "dmarc_at")) { format!(" (inherited from {})", clean(at(p, "dmarc_at"))) } else { String::new() };
        let pct = finite(at(dm, "pct")).unwrap_or(100.0);
        let rep = if is_false(g(dm, "rua")) { " No aggregate reports are asked for, so the owner does not see who sends mail in its name." } else { "" };
        let verb = if pol == "reject" { "reject" } else { "quarantine" };
        if (pol == "reject" || pol == "quarantine") && pct >= 100.0 { add("dmarc", "DMARC", if rep.is_empty() { "good" } else { "warn" }, format!("Receivers are told to {verb} mail that fails the checks{from}.{rep}")); }
        else if pol == "reject" || pol == "quarantine" { add("dmarc", "DMARC", "warn", format!("Receivers are told to {verb} only {}% of mail that fails the checks{from}; the rest is delivered.{rep}", fmt_num(pct))); }
        else if pol == "none" { add("dmarc", "DMARC", "warn", format!("DMARC is set to monitor only (p=none){from}: forged mail is still delivered.{rep}")); }
        else { add("dmarc", "DMARC", "bad", format!("A DMARC record exists{from} but has no valid policy (p=), so receivers ignore it.{rep}")); }
    }
    if is_true(g(p, "mx")) {
        let mode = g(p, "mta_sts_mode").as_str();
        let t = "Encrypted mail delivery (MTA-STS)";
        let unc: Vec<String> = g(p, "mta_sts_uncovered").as_array().map(|a| a.iter().map(|x| clean(Some(x))).filter(|x| !x.is_empty()).collect()).unwrap_or_default();
        let unc_n = g(p, "mta_sts_uncovered").as_array().map_or(0, |a| a.len());
        if !truthy(g(p, "mta_sts")) { add("mta-sts", t, "warn", format!("No MTA-STS: mail sent to {d} can be downgraded to unencrypted on the way.")); }
        else if mode == Some("testing") { add("mta-sts", t, "warn", "MTA-STS is only in testing mode: failures to deliver over verified TLS are reported, not blocked.".into()); }
        else if mode == Some("none") { add("mta-sts", t, "bad", "MTA-STS is published but its policy is switched off (mode: none).".into()); }
        else if matches!(mode, Some("unreadable") | Some("unknown")) { add("mta-sts", t, "warn", format!("MTA-STS is announced in DNS, but its policy file at mta-sts.{d} could not be read, so mail servers cannot apply it.")); }
        else if mode == Some("enforce") && unc_n > 0 {
            let first3: Vec<String> = g(p, "mta_sts_uncovered").as_array().unwrap().iter().take(3).map(|x| clean(Some(x))).filter(|x| !x.is_empty()).collect();
            let _ = &unc;
            add("mta-sts", t, "bad", format!("MTA-STS enforces, but its policy does not list {}, which DNS names as a mail server. Senders that apply MTA-STS will refuse to deliver to {}.", first3.join(", "), if unc_n == 1 { "it" } else { "them" }));
        }
        else { add("mta-sts", t, "good", "Other mail servers are told to deliver to it over verified TLS only (mode: enforce).".into()); }
        let tr = truthy(g(p, "tls_rpt"));
        add("tls-rpt", "Mail TLS reports (TLS-RPT)", if tr { "good" } else { "info" }, if tr { "It asks for reports when encrypted delivery fails.".into() } else { "No TLS-RPT: it is not told when encrypted delivery to it fails.".into() });
    } else if truthy(g(p, "null_mx")) { add("mx", "Mail", "info", format!("{d} says it receives no mail (null MX).")); }
    if let Some(bw) = bw {
        let title = format!("What a browser sees{}", if bwhen.is_empty() { String::new() } else { format!(" ({bwhen})") });
        if is_true(g(bw, "challenged")) {
            add("browser", &title, "info", format!("{d} answered Cloudflare's URL Scanner with a bot challenge{} instead of its page, so its security headers could not be seen this way.", finite(at(bw, "status")).map(|x| format!(" (HTTP {})", fmt_num(x))).unwrap_or_default()));
        } else {
            let hh = if truthy(g(bw, "headers")) && is_obj(g(bw, "headers")) { g(bw, "headers").clone() } else { json!({}) };
            let csp = s_or(at(&hh, "content-security-policy"));
            let mut gaps: Vec<&str> = vec![];
            if csp.is_empty() { gaps.push("Content-Security-Policy"); }
            if !truthy(g(&hh, "x-frame-options")) && !csp.to_lowercase().contains("frame-ancestors") { gaps.push("X-Frame-Options or frame-ancestors"); }
            if !s_or(at(&hh, "x-content-type-options")).to_lowercase().contains("nosniff") { gaps.push("X-Content-Type-Options"); }
            if !truthy(g(&hh, "referrer-policy")) { gaps.push("Referrer-Policy"); }
            let tl = if truthy(g(bw, "tls")) && is_obj(g(bw, "tls")) { Some(g(bw, "tls")) } else { None };
            let ck = if truthy(g(bw, "cookies")) && is_obj(g(bw, "cookies")) { g(bw, "cookies").clone() } else { json!({}) };
            let ins = count(at(&ck, "insecure"));
            let mut parts: Vec<String> = vec![];
            if let Some(tl) = tl {
                parts.push(format!("Connected with {}{}.", keep(&s(at(tl, "protocol")), " ."), if truthy(g(tl, "kex")) { format!(", key exchange {}{}", keep(&s(at(tl, "kex")), "-"), if truthy(g(tl, "pq")) { " (post-quantum)" } else { " (not post-quantum)" }) } else { String::new() }));
            }
            if truthy(g(bw, "final_host")) && g(bw, "final_host") != g(p, "domain") { parts.push(format!("Ends on {}.", clean(at(bw, "final_host")))); }
            parts.push(if gaps.is_empty() { "All the main security headers are set.".into() } else { format!("Missing: {}.", gaps.join(", ")) });
            if ins > 0.0 { parts.push(format!("{} cookie{} set without the Secure flag.", fmt_num(ins), if ins == 1.0 { " is" } else { "s are" })); }
            let st = if ins > 0.0 || gaps.len() > 2 { "bad" } else if !gaps.is_empty() { "warn" } else { "good" };
            add("browser", &title, st, parts.join(" ") + " Read by Cloudflare's URL Scanner, which loads the page the way a visitor's browser does.");
        }
    }
    if let Some(o) = o {
        if let Some(gr) = g(o, "grade").as_str().filter(|x| { let b = x.as_bytes(); (b.len() == 1 || (b.len() == 2 && (b[1] == b'+' || b[1] == b'-'))) && (b'A'..=b'F').contains(&b[0]) }) {
            let g0 = &gr[..1];
            let hd = if truthy(g(o, "headers")) && is_obj(g(o, "headers")) { g(o, "headers").clone() } else { json!({}) };
            let mut miss: Vec<&str> = vec![];
            for (k, name) in [("csp", "Content-Security-Policy"), ("frame", "X-Frame-Options or frame-ancestors"), ("nosniff", "X-Content-Type-Options"), ("referrer", "Referrer-Policy"), ("cookies", "cookies sent without the Secure flag")] {
                if truthy(g(&hd, k)) && is_false(g(g(&hd, k), "pass")) { miss.push(name); }
            }
            let st = if g0 == "A" { "good" } else if g0 == "B" || g0 == "C" { "warn" } else { "bad" };
            add("observatory", "Web security headers (Mozilla HTTP Observatory)", st, format!("Grade {gr}{} from Mozilla's HTTP Observatory{}{} Mozilla's scanners can be answered differently from a browser, so a grade can move between scans.",
                finite(at(o, "score")).map(|x| format!(" (score {})", fmt_num(x))).unwrap_or_default(), if when.is_empty() { String::new() } else { format!(", scanned {when}") }, if miss.is_empty() { ".".to_string() } else { format!(". Missing or weak: {}.", miss.join(", ")) }));
        }
    }
    let st = g(p, "security_txt");
    if is_true(st) && is_true(g(p, "security_txt_expired")) { add("security-txt", "security.txt", "warn", format!("security.txt is published but expired on {}, so its contact details may be out of date.", take(&s_or(at(p, "security_txt_expires")), 10))); }
    else if is_true(st) && !truthy(g(p, "security_txt_expires")) { add("security-txt", "security.txt", "warn", "Publishes how to report a security problem, but security.txt has no valid Expires field, which RFC 9116 requires.".into()); }
    else if is_true(st) { add("security-txt", "security.txt", "good", "Publishes how to report a security problem (/.well-known/security.txt).".into()); }
    else if is_false(st) && https { add("security-txt", "security.txt", "warn", "No security.txt: researchers have no published way to report a problem.".into()); }
    Value::Array(out)
}

pub fn exposure(n: &Value) -> Value {
    let i = g(n, "internal");
    if !truthy(n) || !is_obj(n) || !truthy(i) || !is_obj(i) { return Value::Null; }
    let db = base(at(n, "domain")); let d = if db.is_empty() { "this domain".to_string() } else { db };
    let (found, publ, checked) = (count(at(i, "found")), count(at(i, "public_dns")), count(at(i, "checked")));
    let ex: Vec<String> = g(i, "examples").as_array().map(|a| a.iter().map(|x| clean(Some(x))).filter(|h| !h.is_empty() && h.ends_with(&format!(".{d}"))).take(10).collect()).unwrap_or_default();
    let title = "Internal names in public view";
    if found == 0.0 { return json!({ "key": "internal", "title": title, "state": "good", "text": "No internal-looking names (corp, staging, test and the like) in public certificate logs.", "names": [] }); }
    let mut text = format!("{} name{} that look internal, pre-production or test (corp, staging, test, beta and the like) {} listed in public certificate logs, where anyone can read them", fmt_num(found), if found == 1.0 { "" } else { "s" }, if found == 1.0 { "is" } else { "are" });
    if publ > 0.0 { text += &format!("; {} of the {} checked {} an address in public DNS. Check each is meant to be reachable from the internet and is patched like the main site.", fmt_num(publ), fmt_num(checked), if publ == 1.0 { "has" } else { "have" }); }
    else { text += &format!("; none of the {} checked has an address in public DNS, so they may be reachable only inside the company.", fmt_num(checked)); }
    json!({ "key": "internal", "title": title, "state": if publ > 0.0 { "bad" } else { "warn" }, "text": text, "names": ex })
}

pub fn takeover(n: &Value) -> Value {
    let t = g(n, "takeover");
    if !truthy(n) || !is_obj(n) || !truthy(t) || !is_obj(t) { return Value::Null; }
    let db = base(at(n, "domain")); let d = if db.is_empty() { "this domain".to_string() } else { db };
    let (k, c) = (count(at(t, "dangling")), count(at(t, "checked")));
    let sv: Vec<String> = g(t, "services").as_array().map(|a| a.iter().map(|x| take(&keep(&s(Some(x)), " ."), 40)).filter(|x| !x.is_empty()).take(5).collect()).unwrap_or_default();
    let title = "Subdomain takeover risk";
    if c == 0.0 { return Value::Null; }
    if k == 0.0 { return json!({ "key": "takeover", "title": title, "state": "good", "text": format!("None of the {} names checked points at a deleted cloud service name.", fmt_num(c)) }); }
    let one = k == 1.0;
    json!({ "key": "takeover", "title": title, "state": "bad", "text": format!("{} name{} under {d} point{} at {} on {} that no longer exist{}. Anyone who registers that name there could serve content on {d}. The owner can find them by checking CNAME records against their cloud accounts; CyberView does not list them, so this is not a list of targets.",
        fmt_num(k), if one { "" } else { "s" }, if one { "s" } else { "" }, if one { "a name" } else { "names" }, if sv.is_empty() { "a cloud service".to_string() } else { sv.join(", ") }, if one { "s" } else { "" }) })
}
