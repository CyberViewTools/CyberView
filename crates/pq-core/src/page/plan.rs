//! The readiness plan: kinds of service by harvest-now exposure, the deadlines, Mosca's rule, what to change for each
//! server, the plan's steps, the two engines, who gets post-quantum, the scorecard and the comparison with the Tracker
//! (site/pq-lib.js, last part).

use super::hosts::{REMOTE, VPN_PORTS};
use super::js::*;
use serde_json::{json, Value};

const MAILN: [&str; 11] = ["mail", "webmail", "owa", "autodiscover", "smtp", "imap", "pop", "pop3", "mx", "exchange", "outlook"];
const IDN: [&str; 11] = ["login", "auth", "sso", "id", "idp", "accounts", "account", "adfs", "sts", "okta", "signin"];

/// (key, label, noun, weight)
pub const CLASSES: [(&str, &str, &str, u32); 8] = [
    ("remote", "Remote access (VPN)", "remote access (VPN)", 3), ("mail", "Mail", "mail", 3), ("ssh", "SSH", "SSH", 3), ("identity", "Sign-in", "sign-in", 3),
    ("api", "APIs", "APIs", 2), ("admin", "Admin panels", "admin panels", 2), ("dns", "DNS over TLS", "DNS over TLS", 2), ("web", "Websites", "websites", 1)];
pub fn classes_json() -> Value { let mut o = Obj::new(); for (k, l, n, w) in CLASSES { o.insert(k.into(), json!({ "label": l, "noun": n, "weight": w })); } Value::Object(o) }
fn class(k: &str) -> (&'static str, &'static str, &'static str, u32) { *CLASSES.iter().find(|c| c.0 == k).unwrap() }

pub fn service_of(row: &Value) -> &'static str {
    let port = num(at(row, "port")); let host = s_or(at(row, "host")); let first = host.split('.').next().unwrap_or("");
    if port == 22.0 { return "ssh"; }
    if [993.0, 995.0, 465.0, 587.0, 143.0, 110.0].contains(&port) || MAILN.contains(&first) { return "mail"; }
    if port == 853.0 { return "dns"; }
    if VPN_PORTS.iter().any(|p| *p as f64 == port) || REMOTE.contains(&first) { return "remote"; }
    if IDN.contains(&first) { return "identity"; }
    if first == "api" || (first.starts_with("api") && first[3..].starts_with(|c: char| c.is_ascii_digit() || c == '-')) { return "api"; }
    if port == 8443.0 || first == "admin" { return "admin"; }
    "web"
}

pub struct Svc { pub key: &'static str, pub label: &'static str, pub noun: &'static str, pub weight: u32, pub total: u32, pub pq: u32, pub gaps: Vec<String> }
impl Svc { pub fn to_json(&self) -> Value { json!({ "key": self.key, "label": self.label, "noun": self.noun, "weight": self.weight, "total": self.total, "pq": self.pq, "gaps": self.gaps }) } }

pub fn services(rows: &[Value]) -> Vec<Svc> {
    let mut by: Vec<Svc> = vec![];
    for r in rows {
        if is_false(g(r, "exists")) { continue; }
        let answered = g(r, "pq").is_boolean() || matches!(g(r, "reason").as_str(), Some("tls") | Some("plain"));
        if !answered { continue; }
        let k = service_of(r);
        let i = match by.iter().position(|c| c.key == k) { Some(i) => i, None => { let (key, label, noun, weight) = class(k); by.push(Svc { key, label, noun, weight, total: 0, pq: 0, gaps: vec![] }); by.len() - 1 } };
        let c = &mut by[i];
        c.total += 1;
        if is_true(g(r, "pq")) && !truthy(g(r, "draft")) { c.pq += 1; } else { c.gaps.push(format!("{}:{}", s(at(r, "host")), s(at(r, "port")))); }
    }
    by.sort_by(|a, b| { let ga = !a.gaps.is_empty() as i32; let gb = !b.gaps.is_empty() as i32; (gb - ga).cmp(&0).then((b.weight as i32 - a.weight as i32).cmp(&0)).then((b.gaps.len() as i32 - a.gaps.len() as i32).cmp(&0)) });
    by
}

pub struct Region { pub key: &'static str, pub name: &'static str, pub by: &'static str, pub url: &'static str, pub needs1024: bool, pub items: &'static [(&'static str, &'static str)] }
pub const REGIONS: [Region; 6] = [
    Region { key: "ca", name: "Canada", by: "Canadian Centre for Cyber Security, ITSM.40.001", url: "https://www.cyber.gc.ca/en/guidance/roadmap-migration-post-quantum-cryptography-government-canada-itsm40001", needs1024: false,
        items: &[("2026-04-30", "Federal departments have an initial migration plan (then report yearly)"), ("2031-12-31", "High-priority systems migrated"), ("2035-12-31", "All remaining systems migrated")] },
    Region { key: "us", name: "United States (federal)", by: "NIST IR 8547 (final, October 2026), Executive Order 14412 and OMB M-26-15", url: "https://csrc.nist.gov/pubs/ir/8547/final", needs1024: false,
        items: &[("2030-12-31", "High-value assets and high-impact systems use post-quantum key establishment"), ("2031-01-01", "RSA, ECDH and ECDSA deprecated at every key size"), ("2031-12-31", "High-value assets and high-impact systems use post-quantum signatures"), ("2036-01-01", "RSA, ECDH and ECDSA disallowed")] },
    Region { key: "nss", name: "US national security systems (CNSA 2.0)", by: "NSA, CNSA 2.0", url: "https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/1/CSI_CNSA_2.0_FAQ_.PDF", needs1024: true,
        items: &[("2025-12-31", "Web servers and cloud services support and prefer CNSA 2.0 (ML-KEM-1024)"), ("2026-12-31", "VPNs and routers support and prefer CNSA 2.0"), ("2030-12-31", "VPNs and routers use CNSA 2.0 only"), ("2033-12-31", "Web servers and cloud services use CNSA 2.0 only")] },
    Region { key: "eu", name: "European Union", by: "EU Coordinated Implementation Roadmap (June 2025)", url: "https://digital-strategy.ec.europa.eu/en/library/coordinated-implementation-roadmap-transition-post-quantum-cryptography", needs1024: false,
        items: &[("2026-12-31", "Member States have national plans; pilots for high- and medium-risk uses"), ("2030-12-31", "High-risk uses migrated (critical infrastructure, data secret for 10+ years)"), ("2035-12-31", "Medium- and low-risk uses migrated as far as feasible")] },
    Region { key: "uk", name: "United Kingdom", by: "NCSC, Timelines for migration to post-quantum cryptography", url: "https://www.ncsc.gov.uk/guidance/pqc-migration-timelines", needs1024: false,
        items: &[("2028-12-31", "Migration goals set, full discovery done, initial plan built"), ("2031-12-31", "Highest-priority migration done, plan refined"), ("2035-12-31", "Migration of all systems, services and products complete")] },
    Region { key: "au", name: "Australia", by: "ASD, Information Security Manual and Planning for post-quantum cryptography", url: "https://www.cyber.gov.au/business-government/secure-design/planning-for-post-quantum-cryptography", needs1024: true,
        items: &[("2026-12-31", "A refined transition plan"), ("2030-12-31", "Traditional asymmetric cryptography (RSA, DH, ECDH, ECDSA) no longer used; ML-KEM-1024 for key agreement")] },
];
pub fn region(k: Option<&Value>) -> &'static Region { let k = k.and_then(|x| x.as_str()).unwrap_or(""); REGIONS.iter().find(|r| r.key == k).unwrap_or(&REGIONS[0]) }
pub fn regions_json() -> Value {
    let mut o = Obj::new();
    for r in &REGIONS {
        let mut m = json!({ "name": r.name, "by": r.by, "url": r.url, "items": r.items.iter().map(|(d, w)| json!([d, w])).collect::<Vec<_>>() });
        if r.needs1024 { m["needs1024"] = json!(true); }
        o.insert(r.key.into(), m);
    }
    Value::Object(o)
}

pub fn deadlines(rg: Option<&Value>, now: Option<&Value>, now_ms: f64) -> Value {
    let r = region(rg); let t = finite(now).unwrap_or(now_ms);
    Value::Array(r.items.iter().map(|(d, w)| { let at_ = date_parse(&format!("{d}T23:59:59Z")).unwrap_or(f64::NAN); let days = ((at_ - t) / 86400000.0).floor(); json!({ "date": d, "what": w, "days": days, "past": days < 0.0 }) }).collect())
}

pub const CRQC: [(u32, &str); 2] = [(10, "28% to 49%"), (15, "51% to 70%")];
pub fn crqc_json() -> Value { Value::Array(CRQC.iter().map(|(y, c)| json!({ "years": y, "chance": c })).collect()) }
pub fn crqc_source() -> Value { json!({ "by": "Global Risk Institute, Quantum Threat Timeline Report 2025", "url": "https://globalriskinstitute.org/publication/quantum-threat-timeline-report-2025b/" }) }
pub fn mosca(shelf: Option<&Value>, migrate: Option<&Value>, now_year: Option<&Value>, now_ms: f64) -> Value {
    let z = |v: f64| if v.is_nan() || v == 0.0 { 0.0 } else { v };
    let x = z(num(shelf)).floor().clamp(0.0, 100.0);
    let y = z(num(migrate)).floor().clamp(0.0, 30.0);
    let ny = { let v = num(now_year); if v.is_nan() || v == 0.0 { year_of(now_ms) } else { v } }.floor();
    let until = ny + y + x;
    json!({ "shelf": x, "migrate": y, "migrated_by": ny + y, "exposed_until": until,
        "scenarios": CRQC.iter().map(|(yrs, ch)| { let at_ = ny + *yrs as f64; json!({ "years": yrs, "year": at_, "chance": ch, "at_risk": until > at_, "margin": at_ - until }) }).collect::<Vec<_>>() })
}
fn year_of(ms: f64) -> f64 { let mut y = 1970.0; while date_parse(&format!("{}-01-01", y as i64 + 1)).is_some_and(|t| t <= ms) { y += 1.0; } y }

pub struct Fix { pub who: String, pub text: String, pub url: String }
pub fn fix_for(server: Option<&Value>, edge: &Value) -> Fix {
    let e = if truthy(edge) && truthy(g(edge, "provider")) { s(at(edge, "provider")) } else { String::new() };
    let sv = s_or(server);
    let f = |w: &str, t: &str, u: &str| Fix { who: w.into(), text: t.into(), url: u.into() };
    match e.as_str() {
        "Cloudflare" => return f("Cloudflare", "Visitors' encryption ends at Cloudflare's edge, which offers X25519MLKEM768. The connection from Cloudflare to your own server is separate: give the origin post-quantum TLS 1.3 too.", ""),
        "Akamai" => return f("Akamai", "Akamai turned on X25519MLKEM768 by default for client connections on its Enhanced TLS network (generally available August 2026); the Akamai-to-origin leg is opt-in, so turn it on and give the origin post-quantum TLS 1.3.", "https://www.akamai.com/blog/security/future-proofing-internet-akamai-achieves-end-to-end-pqc"),
        "Fastly" => return f("Fastly", "Fastly offers ML-KEM to clients (since April 2025) and to origins when it is turned on for the backend (since January 2026); the origin must support TLS 1.3 with X25519MLKEM768.", "https://www.fastly.com/blog/post-quantum-key-exchange-origins/"),
        "" => {}
        _ => return Fix { who: e.clone(), text: format!("Visitors' encryption ends at {e}'s edge: check its post-quantum setting for client connections and for the connection back to your server."), url: String::new() },
    }
    let low = sv.to_lowercase();
    if low.starts_with("nginx") { return f("nginx", "Run nginx on OpenSSL 3.5 or later, which offers X25519MLKEM768 first by default (leave ssl_ecdh_curve at its default), or set: ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;", ""); }
    if low.starts_with("apache") && (low.len() == 6 || matches!(low.as_bytes()[6], b'/' | b' ')) { return f("Apache httpd", "With OpenSSL 3.5 or later: SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp256r1", ""); }
    if low.starts_with("microsoft-iis") || low.starts_with("microsoft-httpapi") { return f("Windows (Schannel)", "Windows Server 2025 has hybrid ML-KEM in TLS 1.3 from the July 14, 2026 update (KB5099536), switched off by default: turn the ML-KEM groups on. Microsoft's Windows TLS 1.3 and post-quantum FAQ explains how.", "https://techcommunity.microsoft.com/blog/post-quantum-crypto-tech-blog/windows-tls-1-3-and-post-quantum-crypto-faq/4556389"); }
    if low.contains("coyote") || low.contains("jetty") || low.contains("tomcat") { return f("Java", "JDK 27 offers X25519MLKEM768 first by default (JEP 527); older JDKs have no post-quantum TLS.", "https://openjdk.org/jeps/527"); }
    f("", "Use a TLS library with ML-KEM and put X25519MLKEM768 first: OpenSSL 3.5 or later, BoringSSL, Go 1.24 or later, Java 27, or Windows Server 2025 with the July 2026 update.", "")
}
fn class_fix(k: &str) -> Option<(&'static str, &'static str)> {
    match k {
        "mail" => Some(("Mail servers take this from their TLS library: run them on OpenSSL 3.5 or later, or on Windows Server 2025 with the July 2026 update and the ML-KEM groups turned on, and check their own group or curve settings do not leave X25519MLKEM768 out.", "")),
        "remote" => Some(("Ask the VPN vendor for a release with hybrid ML-KEM in its TLS handshake (and in IKEv2 for IPsec), then upgrade: remote access carries credentials and internal traffic for years.", "")),
        _ => None,
    }
}
const SSH_FIX: (&str, &str) = ("OpenSSH 9.0 and later offer sntrup761x25519-sha512, 9.9 and later mlkem768x25519-sha256 (the default since 10.0): update the server, or check KexAlgorithms has not removed them.", "https://www.openssh.com/pq.html");
pub fn fix_tables() -> Value {
    json!({ "CLASS_FIX": { "mail": { "text": class_fix("mail").unwrap().0, "url": "" }, "remote": { "text": class_fix("remote").unwrap().0, "url": "" } }, "SSH_FIX": { "text": SSH_FIX.0, "url": SSH_FIX.1 } })
}

fn tls_of(probe: &Value) -> Option<&Value> { let t = g(probe, "tls"); (truthy(t) && is_obj(t)).then_some(t) }
fn list(a: &[String]) -> String { let head = a.iter().take(4).cloned().collect::<Vec<_>>().join(", "); if a.len() > 4 { format!("{head} and {} more", a.len() - 4) } else { head } }
fn clean_g(v: Option<&Value>) -> String { keep(&s(v), ".-") }

pub fn plan(domain: Option<&Value>, rows: &[Value], probe: &Value, p: &Value, rg: Option<&Value>) -> Value {
    let bb = base(domain); let b = if bb.is_empty() { "this domain".to_string() } else { bb };
    let reg = region(rg);
    let svc = services(rows);
    let t = tls_of(probe);
    let fix = fix_for(at(p, "server"), g(p, "edge"));
    let mut steps: Vec<Value> = vec![];
    let mut add = |when: &str, title: String, text: String, url: &str| steps.push(json!({ "when": when, "title": title, "text": text, "url": url }));
    let mut tls12: Vec<String> = rows.iter().filter(|r| !is_false(g(r, "exists")) && g(r, "reason").as_str() == Some("tls")).map(|r| format!("{}:{}", s(at(r, "host")), s(at(r, "port")))).collect();
    if t.is_some_and(|t| g(t, "tls").as_str() == Some("1.2")) && !tls12.contains(&format!("{b}:443")) { tls12.insert(0, format!("{b}:443")); }
    if !tls12.is_empty() { add("now", "Turn on TLS 1.3".into(), format!("Post-quantum key exchange exists only in TLS 1.3. These answer with TLS 1.2 only: {}.", list(&tls12)), ""); }
    let main_names = [b.clone(), format!("www.{b}")];
    for c in &svc {
        let gaps: Vec<String> = c.gaps.iter().filter(|x| !tls12.contains(x)).cloned().collect();
        if gaps.is_empty() { continue; }
        let on_main = gaps.iter().all(|x| main_names.contains(&x.split(':').next().unwrap_or("").to_string()));
        let (text, url) = if c.key == "ssh" { (SSH_FIX.0.to_string(), SSH_FIX.1.to_string()) } else if on_main { (fix.text.clone(), fix.url.clone()) } else if let Some((t2, u2)) = class_fix(c.key) { (t2.to_string(), u2.to_string()) } else { let f2 = fix_for(None, &Value::Null); (f2.text, f2.url) };
        add(if c.weight >= 3 { "next_now" } else { "next" }, format!("Make {} post-quantum", c.noun),
            format!("{}{} of {} not post-quantum: {}. {text}", if c.weight >= 3 { "Traffic here carries long-lived secrets (credentials, internal data), the first target for harvest now, decrypt later. " } else { "" }, gaps.len(), c.total, list(&gaps)), &url);
    }
    for st in steps.iter_mut() { if st["when"] == "next_now" { st["when"] = json!("now"); } }
    let mut add = |when: &str, title: String, text: String, url: &str| steps.push(json!({ "when": when, "title": title, "text": text, "url": url }));
    if let Some(t) = t {
        if is_true(g(t, "supports_pq")) && !truthy(g(t, "chosen_pq")) && !truthy(g(t, "draft_only")) {
            add("now", format!("Prefer the post-quantum group on {b}"), format!("{b} supports {} but picks {} when a client offers both. Put X25519MLKEM768 first in the server's group list.", clean_g(at(t, "supports")), clean_g(at(t, "chosen"))), &fix.url);
        }
        if reg.needs1024 && g(t, "tls").as_str() == Some("1.3") && !truthy(g(t, "mlkem1024")) {
            add("next", "Add ML-KEM-1024".into(), format!("{} requires ML-KEM-1024 for key establishment; {b} offers no ML-KEM-1024 group. Add MLKEM1024 (the CNSA 2.0 TLS profile) or the SecP384r1MLKEM1024 hybrid alongside X25519MLKEM768.", reg.name), reg.url);
        }
    }
    let edge = g(p, "edge");
    if truthy(p) && truthy(edge) && truthy(g(edge, "provider")) && fix.who == s(at(edge, "provider")) {
        let prov = s(at(edge, "provider"));
        add("next", "Cover the second leg".into(), format!("Visitors' encryption ends at {prov}'s edge. The connection from there to your own server is encrypted separately, and a recording of that leg is as useful to an attacker as the first: give your origin server post-quantum TLS 1.3 too (OpenSSL 3.5 or later, or your platform's equivalent){}", if fix.url.is_empty() { ".".to_string() } else { format!(". {}'s note on its origin connections is linked.", fix.who) }), &fix.url);
    }
    if truthy(p) && is_true(g(p, "mx")) { add("next", "Ask about inbound mail".into(), "Mail from other servers arrives on port 25, which CyberView cannot test: Cloudflare's network, where the checker runs, does not allow outbound port 25. Ask your mail provider or check your mail server's TLS library: the same ML-KEM groups apply to SMTP STARTTLS.".into(), ""); }
    let c = g(p, "certs");
    if truthy(c) && is_obj(c) && finite(at(c, "newest_days")).is_some_and(|x| x > 100.0) {
        add("plan", "Automate certificate renewal".into(), format!("The newest certificate is valid for {} days. Public certificates are capped at 100 days from March 15, 2027 and 47 days from March 15, 2029 (CA/Browser Forum ballot SC-081), and automated renewal is also how certificates will move to post-quantum signatures.", s(at(c, "newest_days"))), "https://cabforum.org/2025/04/11/ballot-sc081v3-introduce-schedule-of-reducing-validity-and-data-reuse-periods/");
    }
    let lf = g(g(p, "served"), "chain").as_array().and_then(|a| a.first()).filter(|x| truthy(x));
    if let Some(lf) = lf.filter(|lf| truthy(g(lf, "pq_key")) || truthy(g(lf, "pq_sig"))) {
        let _ = lf;
        add("plan", "Keep the post-quantum certificate".into(), format!("{b} already serves a post-quantum signed certificate: check every client you serve accepts it."), reg.url);
    } else {
        let pre = lf.map(|lf| format!("Your certificate uses {} signed with {}. ", match g(lf, "key").as_str() { Some("RSA") => format!("RSA {}", s_or(at(lf, "key_bits"))), Some("EC") => format!("ECDSA {}", s_or(at(lf, "curve"))), _ => s(at(lf, "key")) }, s(at(lf, "sig")))).unwrap_or_default();
        add("plan", "Plan for post-quantum certificates".into(), format!("{pre}Certificates and DNSSEC still sign with RSA or ECDSA everywhere on the public web. That is not a harvest-now risk, but the timeline you picked ({}) retires them too: keep an inventory and choose suppliers who will support ML-DSA.", reg.name), reg.url);
    }
    add("plan", "Add this to your cryptographic inventory".into(), "Download the CBOM (CycloneDX) with the button at the top and keep it with your inventory; retest after each change.".into(), "");
    let tested: u32 = svc.iter().map(|x| x.total).sum(); let ok: u32 = svc.iter().map(|x| x.pq).sum();
    let worst: Vec<&str> = svc.iter().filter(|x| !x.gaps.is_empty() && x.weight >= 3).map(|x| x.noun).collect();
    let joined = if worst.len() > 1 { format!("{} and {}", worst[..worst.len() - 1].join(", "), worst[worst.len() - 1]) } else { worst.join("") };
    let summary = if tested > 0 { format!("{ok} of {tested} tested services on {b} are post-quantum{}", if worst.is_empty() { ".".to_string() } else { format!("; the riskiest gaps are {joined}.") }) } else { String::new() };
    json!({ "summary": summary, "steps": steps, "services": svc.iter().map(|x| x.to_json()).collect::<Vec<_>>() })
}

fn kex_of(o: &Value, k: &str) -> String { keep(&s(at(o, k)), ".-") }
pub fn consensus(row: &Value) -> Value {
    let o = g(row, "own");
    if !truthy(row) || !g(row, "pq").is_boolean() || matches!(g(row, "by").as_str(), Some("probe") | Some("ssh")) { return Value::Null; }
    if !truthy(o) || !is_obj(o) || truthy(g(o, "error")) || !truthy(g(o, "tls")) {
        let why = if truthy(o) && g(o, "error").as_str() == Some("blocked") { "could not connect, because the address is on Cloudflare's network, which the checker may not open connections to" } else { "got no usable answer" };
        return json!({ "state": "single", "text": format!("Radar's reading only: CyberView's own test {why}.") });
    }
    let radar = is_true(g(row, "pq")) && !truthy(g(row, "draft"));
    let st = |s_: &str, t: String| json!({ "state": s_, "text": t });
    if g(o, "tls").as_str() == Some("1.2") { return st("disagree", "Engines disagree: Radar agreed TLS 1.3, CyberView's test got TLS 1.2. Servers behind this name may be set up differently (a load balancer with mixed back ends).".into()); }
    if radar && truthy(g(o, "chosen_pq")) { return st("agree", "Both engines agree.".into()); }
    if !radar && is_false(g(o, "supports_pq")) { return st("agree", "Both engines agree: no post-quantum group at all.".into()); }
    if !radar && is_true(g(o, "supports_pq")) && !truthy(g(o, "chosen_pq")) { return st("prefers-classical", format!("Both engines agree: it supports {} but prefers a classical group, so browsers get classical. Put the post-quantum group first.", kex_of(o, "supports"))); }
    if !radar && truthy(g(o, "chosen_pq")) { return st("disagree", format!("Engines differ: asked to choose, the server picks {}, but when a client sends a classical key share too (as browsers do) it takes that one to save a round trip. Browsers get classical; make it accept the post-quantum share.", kex_of(o, "chosen"))); }
    if radar && is_false(g(o, "supports_pq")) { return st("disagree", "Engines disagree: Radar got post-quantum, CyberView's test found no post-quantum group. Servers behind this name may be set up differently (a load balancer with mixed back ends): check every one.".into()); }
    st("agree", "Both engines agree.".into())
}
pub fn consensus_count(rows: &[Value]) -> Value {
    let (mut agree, mut differ, mut single, mut checked) = (0, 0, 0, 0);
    for r in rows { let k = consensus(r); if k.is_null() { continue; } checked += 1; match k["state"].as_str() { Some("agree") | Some("prefers-classical") => agree += 1, Some("single") => single += 1, _ => differ += 1 } }
    json!({ "agree": agree, "differ": differ, "single": single, "checked": checked })
}

/// (name, since, offers, browser, apple)
pub const CLIENTS: [(&str, &str, &[&str], bool, bool); 7] = [
    ("Chrome, Edge, Brave, Opera", "Chrome and Edge 131, Opera 116 (desktop and Android)", &["X25519MLKEM768"], true, false),
    ("Firefox", "132 on desktop, 145 on Android", &["X25519MLKEM768"], true, false),
    ("Safari and apps on Apple devices", "iOS, iPadOS and macOS 26", &["X25519MLKEM768"], true, true),
    ("curl and tools on OpenSSL 3.5+", "OpenSSL 3.5 (e.g. Ubuntu 25.10 and later)", &["X25519MLKEM768"], false, false),
    ("Go programs", "Go 1.24", &["X25519MLKEM768", "SecP256r1MLKEM768"], false, false),
    ("Java programs", "JDK 27", &["X25519MLKEM768"], false, false),
    ("Windows apps using Schannel", "Windows 11 and Server 2025 updates of 2026, switched off by default", &[], false, false),
];
pub fn clients_json() -> Value {
    Value::Array(CLIENTS.iter().map(|(n, s_, o, b, a)| { let mut m = json!({ "name": n, "since": s_, "offers": o }); if *b { m["browser"] = json!(true); }
        if *a { m["apple"] = json!(true); }
        m }).collect())
}
pub fn clients(main_row: &Value, probe_tls: &Value) -> Value {
    let t = (truthy(probe_tls) && is_obj(probe_tls) && truthy(g(probe_tls, "tls"))).then_some(probe_tls);
    let groups: Vec<String> = t.and_then(|t| g(t, "groups").as_array()).map(|a| a.iter().map(|x| s(Some(x))).collect()).unwrap_or_default();
    let browser_pq: Option<bool> = if truthy(main_row) && g(main_row, "pq").is_boolean() { Some(is_true(g(main_row, "pq")) && !truthy(g(main_row, "draft"))) } else { t.map(|t| is_true(g(t, "chosen_pq"))) };
    let split = truthy(main_row) && g(main_row, "issues").as_array().is_some_and(|a| a.iter().any(|x| x.as_str() == Some("splitClientHello")));
    Value::Array(CLIENTS.iter().map(|(name, since, offers, browser, apple)| {
        let overlap: Vec<&str> = offers.iter().copied().filter(|g_| groups.iter().any(|x| x == g_)).collect();
        let (mut res, mut why) = ("unknown", String::new());
        if offers.is_empty() { res = "classical"; why = "Offers no post-quantum group until an administrator turns it on.".into(); }
        else if t.is_some_and(|t| g(t, "tls").as_str() == Some("1.2")) { res = "classical"; why = "The server speaks TLS 1.2 only.".into(); }
        else if let (true, Some(bp)) = (*browser, browser_pq) { res = if bp { "pq" } else { "classical" }; why = if bp { String::new() } else if !overlap.is_empty() { "The server supports it but takes the classical key share browsers also send.".into() } else { "The server supports none of the groups it offers.".into() }; }
        else if let Some(t) = t {
            res = if !overlap.is_empty() { if truthy(g(t, "chosen_pq")) || browser_pq == Some(true) { "pq" } else { "classical" } } else { "classical" };
            why = if !overlap.is_empty() { if res == "pq" { String::new() } else { format!("The server supports {} but prefers a classical group.", overlap[0]) } } else if !groups.is_empty() { format!("The server's post-quantum groups ({}) are not ones it offers.", groups.join(", ")) } else { "The server supports no post-quantum group.".into() };
        }
        else if truthy(main_row) && is_true(g(main_row, "pq")) && !truthy(g(main_row, "draft")) && offers.contains(&s_or(at(main_row, "kex")).as_str()) { res = "pq"; why = format!("The server took {} in Radar's test.", s(at(main_row, "kex"))); }
        if *apple && split { why = format!("{}Radar saw this server refuse a large greeting split over two packets: Apple warns such servers can fail to connect with iOS 26 and macOS 26.", if why.is_empty() { String::new() } else { format!("{why} ") }); }
        json!({ "name": name, "since": since, "result": res, "why": why })
    }).collect())
}

pub fn on_cloudflare(p: &Value) -> bool { truthy(p) && is_obj(p) && ((truthy(g(p, "edge")) && g(g(p, "edge"), "provider").as_str() == Some("Cloudflare")) || (truthy(g(p, "routing")) && num(at(g(p, "routing"), "asn")) == 13335.0)) }
pub fn main_row(domain: Option<&Value>, rows: &[Value]) -> Value {
    let b = base(domain);
    let ok = |h: &str| rows.iter().find(|r| g(r, "host").as_str() == Some(h) && num(at(r, "port")) == 443.0 && g(r, "pq").is_boolean() && g(r, "by").as_str() != Some("probe")).cloned();
    ok(&b).or_else(|| ok(&format!("www.{b}"))).unwrap_or(Value::Null)
}

fn score_of(checks: &[Value]) -> Value {
    let (mut got, mut all) = (0.0, 0.0);
    for x in checks { if x["ok"].is_null() { continue; } let pts = num(Some(&x["pts"])); all += pts; if is_true(&x["ok"]) { got += pts; } }
    if all > 0.0 { json!(round(100.0 * got / all)) } else { Value::Null }
}
pub fn scorecard(domain: Option<&Value>, rows: &[Value], probe: &Value, p: &Value, rg: Option<&Value>) -> Value {
    let svc = services(rows); let t = tls_of(probe); let reg = region(rg);
    let bb = base(domain); let b = if bb.is_empty() { "the main site".to_string() } else { bb };
    let cf = on_cloudflare(p); let main = main_row(domain, rows);
    let (mut w, mut wpq) = (0u32, 0u32); for c in &svc { w += c.weight * c.total; wpq += c.weight * c.pq; }
    let exposure = if w > 0 { json!(round(100.0 * wpq as f64 / w as f64)) } else { Value::Null };
    let mut conf: Vec<Value> = vec![];
    if t.is_some() || !svc.is_empty() {
        let cc = consensus_count(rows);
        let tls12 = rows.iter().any(|r| !is_false(g(r, "exists")) && g(r, "reason").as_str() == Some("tls")) || t.is_some_and(|t| g(t, "tls").as_str() == Some("1.2"));
        let mut pref = json!({ "pts": 50, "label": "Picks post-quantum when a client offers both", "ok": null, "note": "" });
        if let Some(t) = t.filter(|t| truthy(g(t, "tls"))) { pref["ok"] = json!(g(t, "tls").as_str() != Some("1.2") && is_true(g(t, "chosen_pq"))); pref["note"] = json!(format!("CyberView's own handshake test on {b}.")); }
        else if !main.is_null() { pref["ok"] = json!(is_true(g(&main, "pq")) && !truthy(g(&main, "draft"))); pref["note"] = json!("Read by Radar, which offers a post-quantum and a classical key share together, as browsers do."); }
        else { pref["note"] = json!(format!("Neither test read {b}.")); }
        conf.push(pref);
        conf.push(json!({ "pts": 25, "label": "No name answers with TLS 1.2 only", "ok": !tls12, "note": "" }));
        let both = cc["checked"].as_i64().unwrap_or(0) - cc["single"].as_i64().unwrap_or(0);
        let differ = cc["differ"].as_i64().unwrap_or(0);
        conf.push(json!({ "pts": 25, "label": "Both engines agree", "ok": if both > 0 { json!(differ == 0) } else { Value::Null },
            "note": if both > 0 { if differ > 0 { format!("{differ} of {both} read by both differ.") } else { format!("Agree on all {both} read by both.") } } else if cf { "Not measured: CyberView's own test cannot connect to sites on Cloudflare's network, so Radar read them alone.".to_string() } else { "Not measured: only Radar could read these names.".to_string() } }));
    }
    let c = g(p, "certs");
    let life = if truthy(c) && is_obj(c) { finite(at(c, "newest_days")) } else { None };
    let agility = life.map(|l| if l <= 100.0 { 100 } else if l <= 200.0 { 60 } else { 20 });
    let mut checks: Vec<Value> = vec![];
    if !svc.is_empty() {
        let high: Vec<&super::plan::Svc> = svc.iter().filter(|x| x.weight >= 3).collect();
        if !high.is_empty() { checks.push(json!({ "pts": 1, "label": "Every high-risk service is post-quantum (remote access, mail, SSH, sign-in)", "ok": high.iter().all(|x| x.gaps.is_empty()) })); }
        checks.push(json!({ "pts": 1, "label": "Every tested service is post-quantum", "ok": svc.iter().all(|x| x.gaps.is_empty()) }));
    }
    if reg.needs1024 {
        let has = t.filter(|t| truthy(g(t, "tls")));
        checks.push(json!({ "pts": 1, "label": "Offers ML-KEM-1024", "ok": has.map(|t| json!(truthy(g(t, "mlkem1024")))).unwrap_or(Value::Null), "note": if has.is_some() { "" } else { "Not measured: only CyberView's own test can see every group a server supports." } }));
    }
    let parts = vec![
        json!({ "key": "exposure", "label": "Harvest-now exposure", "score": exposure, "text": if exposure.is_null() { "Nothing answered." } else { "Post-quantum share of tested services; remote access, mail, SSH and sign-in count three times as much as websites." }, "checks": [] }),
        json!({ "key": "config", "label": "Configuration", "score": score_of(&conf), "text": "How the servers are set up for post-quantum key exchange.", "checks": conf }),
        json!({ "key": "agility", "label": "Crypto agility", "score": agility, "text": match life { None => "No certificate found in the public logs.".to_string(), Some(l) => format!("Certificate lifetime {} days. Short lifetimes mean automated renewal, which is how certificates will move to post-quantum.", fmt_num(l)) }, "checks": [] }),
        json!({ "key": "rules", "label": format!("Rules: {}", reg.name), "score": score_of(&checks), "text": "Measured against this jurisdiction's roadmap.", "checks": checks }),
    ];
    let got: Vec<f64> = parts.iter().filter_map(|x| x["score"].as_f64()).collect();
    let overall = if got.is_empty() { Value::Null } else { json!(round(got.iter().sum::<f64>() / got.len() as f64)) };
    json!({ "overall": overall, "parts": parts })
}

pub fn benchmark(tracker: &Value, domain: Option<&Value>) -> Value {
    if !truthy(tracker) || !is_obj(tracker) || !g(tracker, "groups").is_array() { return Value::Null; }
    let res = if truthy(g(tracker, "results")) && is_obj(g(tracker, "results")) { g(tracker, "results").clone() } else { json!({}) };
    let b = base(domain);
    let (mut mine, mut all_pq, mut all_t) = (String::new(), 0, 0);
    let mut groups: Vec<Value> = vec![];
    for gr in g(tracker, "groups").as_array().unwrap().iter().take(30) {
        let name = take(&s_or(at(gr, "name")), 80);
        let (mut pq, mut tested) = (0, 0);
        for h in g(gr, "hosts").as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
            let host = g(h, "host");
            if base(Some(host)) == b { mine = name.clone(); }
            let r = host.as_str().and_then(|k| res.get(k));
            let Some(r) = r.filter(|r| truthy(r) && g(r, "pq").is_boolean()) else { continue };
            tested += 1; all_t += 1;
            if is_true(g(r, "pq")) { pq += 1; all_pq += 1; }
        }
        if tested > 0 { groups.push(json!({ "name": name, "pq": pq, "tested": tested })); }
    }
    if all_t == 0 { return Value::Null; }
    json!({ "overall": { "pq": all_pq, "tested": all_t }, "groups": groups, "mine": mine, "updated_at": take(&s_or(at(tracker, "updated_at")), 10) })
}
