//! JavaScript's rules where the page's text depends on them, so the Rust port says exactly what site/pq-lib.js said:
//! truthiness, String(), Number(), Math.round, number printing, Date.parse of ISO times, and the character filters the
//! page used (\w is ASCII letters, digits and underscore).

use serde_json::{Map, Value};

pub type Obj = Map<String, Value>;

/// The value at `k`, or None when the key is missing (JavaScript's undefined).
pub fn at<'a>(v: &'a Value, k: &str) -> Option<&'a Value> { v.as_object().and_then(|o| o.get(k)) }
/// The value at `k`, Null when missing.
pub fn g<'a>(v: &'a Value, k: &str) -> &'a Value { at(v, k).unwrap_or(&Value::Null) }

pub fn truthy(v: &Value) -> bool {
    match v { Value::Null => false, Value::Bool(b) => *b, Value::Number(n) => n.as_f64().is_some_and(|x| x != 0.0 && !x.is_nan()), Value::String(s) => !s.is_empty(), _ => true }
}
pub fn truthy_o(v: Option<&Value>) -> bool { v.is_some_and(truthy) }
/// typeof v === "object" && v (a plain object or an array).
pub fn is_obj(v: &Value) -> bool { v.is_object() || v.is_array() }
pub fn is_true(v: &Value) -> bool { v.as_bool() == Some(true) }
pub fn is_false(v: &Value) -> bool { v.as_bool() == Some(false) }

/// JavaScript's printing of a number.
pub fn fmt_num(x: f64) -> String {
    if x.is_nan() { return "NaN".into(); }
    if x.is_infinite() { return if x > 0.0 { "Infinity".into() } else { "-Infinity".into() }; }
    if x == x.trunc() && x.abs() < 1e21 { return format!("{}", x as i128); }
    format!("{}", x)
}
/// String(v), with None as undefined.
pub fn s(v: Option<&Value>) -> String {
    match v {
        None => "undefined".into(),
        Some(Value::Null) => "null".into(),
        Some(Value::Bool(b)) => b.to_string(),
        Some(Value::Number(n)) => fmt_num(n.as_f64().unwrap_or(f64::NAN)),
        Some(Value::String(x)) => x.clone(),
        Some(Value::Array(a)) => a.iter().map(|x| if x.is_null() { String::new() } else { s(Some(x)) }).collect::<Vec<_>>().join(","),
        Some(Value::Object(_)) => "[object Object]".into(),
    }
}
/// String(v || "").
pub fn s_or(v: Option<&Value>) -> String { if truthy_o(v) { s(v) } else { String::new() } }
/// Number(v) / +v.
pub fn num(v: Option<&Value>) -> f64 {
    match v {
        None => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => if *b { 1.0 } else { 0.0 },
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(Value::String(x)) => { let t = x.trim(); if t.is_empty() { 0.0 } else { t.parse::<f64>().unwrap_or(f64::NAN) } }
        Some(Value::Array(a)) => if a.is_empty() { 0.0 } else if a.len() == 1 { num(Some(&a[0])) } else { f64::NAN },
        Some(Value::Object(_)) => f64::NAN,
    }
}
/// Number.isFinite(v): a number value that is finite (no coercion).
pub fn finite(v: Option<&Value>) -> Option<f64> { v.and_then(|x| x.as_f64()).filter(|x| x.is_finite()) }
/// Math.round.
pub fn round(x: f64) -> f64 { (x + 0.5).floor() }
/// Math.max(0, Math.floor(+v || 0)).
pub fn count(v: Option<&Value>) -> f64 { let n = num(v); let n = if n.is_nan() || n == 0.0 { 0.0 } else { n }; n.floor().max(0.0) }

/// Keeps ASCII word characters and the characters in `extra` (the page's /[^\w...]/g filters).
pub fn keep(x: &str, extra: &str) -> String { x.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_' || extra.contains(*c)).collect() }
/// .slice(0, n) on text.
pub fn take(x: &str, n: usize) -> String { x.chars().take(n).collect() }
pub fn jstr(x: impl Into<String>) -> Value { Value::String(x.into()) }
pub fn arr_str(v: Option<&Value>) -> Option<Vec<&Value>> { v.and_then(|a| a.as_array()).map(|a| a.iter().collect()) }

/// Date.parse for the ISO forms the page sees ("2027-02-22T01:29:13Z", with or without fractions, or a date alone).
pub fn date_parse(x: &str) -> Option<f64> {
    let b = x.as_bytes();
    let n = |a: usize, l: usize| -> Option<i64> { x.get(a..a + l).filter(|t| t.bytes().all(|c| c.is_ascii_digit())).and_then(|t| t.parse().ok()) };
    let (y, mo, d) = (n(0, 4)?, n(5, 2)?, n(8, 2)?);
    if b.get(4) != Some(&b'-') || b.get(7) != Some(&b'-') || !(1..=12).contains(&mo) || !(1..=31).contains(&d) { return None; }
    let (mut h, mut mi, mut se, mut ms) = (0, 0, 0, 0.0);
    if x.len() > 10 {
        if b.get(10) != Some(&b'T') || b.get(13) != Some(&b':') { return None; }
        h = n(11, 2)?; mi = n(14, 2)?;
        let mut p = 16;
        if b.get(16) == Some(&b':') { se = n(17, 2)?; p = 19;
            if b.get(19) == Some(&b'.') { let mut q = 20; while q < b.len() && b[q].is_ascii_digit() { q += 1; } ms = format!("0.{}", &x[20..q]).parse::<f64>().ok()? * 1000.0; p = q; }
        }
        if &x[p..] != "Z" { return None; }
        if h > 24 || mi > 59 || se > 59 { return None; }
    }
    Some(days_from_civil(y, mo, d) as f64 * 86_400_000.0 + ((h * 3600 + mi * 60 + se) * 1000) as f64 + ms.floor())
}
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The page's hostname rule (L.clean): a lowercase public hostname, or "".
pub fn clean(v: Option<&Value>) -> String {
    let raw = match v { None | Some(Value::Null) => String::new(), x => s(x) };
    let x = raw.trim().to_lowercase();
    if x.chars().count() > 300 { return String::new(); }
    // ^[a-z][a-z0-9+.-]*:\/\/
    let mut rest = x.as_str();
    if let Some(i) = x.find("://") {
        let sch = &x[..i];
        if !sch.is_empty() && sch.starts_with(|c: char| c.is_ascii_lowercase()) && sch.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || "+.-".contains(c)) { rest = &x[i + 3..]; }
    }
    let mut h = rest.split(['/', '?', '#']).next().unwrap_or("").to_string();
    if h.ends_with('.') { h.pop(); }
    if h.contains('@') || h.contains(':') || h.len() > 253 || !name_ok(&h) || blocked(&h) { return String::new(); }
    h
}
fn name_ok(h: &str) -> bool {
    let labels: Vec<&str> = h.split('.').collect();
    if labels.len() < 2 { return false; }
    let ok = |l: &str| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') && !l.starts_with('-') && !l.ends_with('-');
    let last = labels[labels.len() - 1];
    labels[..labels.len() - 1].iter().all(|l| ok(l)) && ok(last) && last.len() >= 2 && last.starts_with(|c: char| c.is_ascii_lowercase())
}
fn blocked(h: &str) -> bool {
    let last = h.rsplit('.').next().unwrap_or("");
    ["localhost", "local", "internal", "intranet", "lan", "home", "corp", "test", "example", "invalid", "onion", "arpa"].contains(&last)
}
/// L.base: the cleaned name without a leading "www." (when at least two labels follow).
pub fn base(v: Option<&Value>) -> String {
    let h = clean(v);
    if let Some(r) = h.strip_prefix("www.") { let parts: Vec<&str> = r.split('.').collect(); if parts.len() >= 2 && !parts[0].is_empty() && !parts[1].is_empty() { return r.to_string(); } }
    h
}
pub fn base_s(x: &str) -> String { base(Some(&Value::String(x.into()))) }
pub fn clean_s(x: &str) -> String { clean(Some(&Value::String(x.into()))) }

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn js_rules() {
        assert_eq!(fmt_num(180.0), "180"); assert_eq!(fmt_num(0.5), "0.5"); assert_eq!(round(2.5), 3.0); assert_eq!(round(-2.5), -2.0);
        assert_eq!(s(Some(&json!(["a", 1]))), "a,1"); assert_eq!(s(None), "undefined"); assert_eq!(num(Some(&json!(" 12 "))), 12.0);
        assert_eq!(date_parse("2027-02-22T01:29:13Z"), Some(1803259753000.0));
        assert_eq!(date_parse("2026-12-31T23:59:59Z"), Some(1798761599000.0));
        assert_eq!(date_parse("1970-01-01"), Some(0.0)); assert_eq!(date_parse("nope"), None);
        assert_eq!(clean(Some(&json!("https://WWW.Acme.ca/x?y"))), "www.acme.ca"); assert_eq!(base(Some(&json!("www.acme.ca"))), "acme.ca");
        assert_eq!(base(Some(&json!("www.co"))), "www.co"); assert_eq!(clean(Some(&json!("x.internal"))), "");
    }
}
