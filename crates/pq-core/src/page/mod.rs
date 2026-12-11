//! The Post-quantum check page's rules in Rust (owner, 2026-12-10; formerly site/pq-lib.js): which names and ports to
//! test, the grade, labels and notes, the other security checks, the overall score, the readiness plan, the deadlines,
//! the two engines, who gets post-quantum, the scorecard, the comparison and the CBOM. The page calls them through one
//! entry point, `call(name, args, now_ms)` with JSON in and out (crates/pq-web compiles it to WebAssembly), under the
//! names pq-lib.js used, so site/tool-pq.js is unchanged. `consts()` gives the lists the page reads directly.

pub mod cbom;
pub mod hosts;
pub mod js;
pub mod plan;
pub mod posture;

use js::{truthy, Obj};
use serde_json::{json, Value};

/// The interface version the page expects (site/pq-lib.js checks it before using the module).
pub const ABI: u32 = 1;

fn rows(v: Option<&Value>) -> Vec<Value> { v.and_then(|x| x.as_array()).cloned().unwrap_or_default() }
fn nul(v: Option<&Value>) -> Value { v.cloned().unwrap_or(Value::Null) }

/// Whole numbers as integers (so 100 reads 100, not 100.0), everywhere in a result.
pub fn tidy(v: Value) -> Value {
    match v {
        Value::Number(n) => match n.as_f64() { Some(f) if n.is_f64() && f.is_finite() && f == f.trunc() && f.abs() < 9.0e15 => json!(f as i64), _ => Value::Number(n) },
        Value::Array(a) => Value::Array(a.into_iter().map(tidy).collect()),
        Value::Object(o) => Value::Object(o.into_iter().map(|(k, x)| (k, tidy(x))).collect()),
        x => x,
    }
}

/// Runs one of the page's functions. args: its arguments, in order, as JSON. now_ms: the time "now" means.
pub fn call(name: &str, args: &[Value], now_ms: f64) -> Result<Value, String> {
    let a = |i: usize| args.get(i);
    let v = |i: usize| nul(args.get(i));
    let r = match name {
        "clean" => json!(js::clean(a(0))),
        "base" => json!(js::base(a(0))),
        "names" => hosts::names(a(0), truthy(&v(1))),
        "extraPorts" => hosts::extra_ports(a(0), &rows(a(1))),
        "grade" => hosts::grade(a(0), &rows(a(1))),
        "summary" => json!(hosts::summary(a(0), &v(1))),
        "parseList" => hosts::parse_list(a(0)),
        "csv" => json!(hosts::csv(&rows(a(0)))),
        "toHash" => json!(hosts::to_hash(a(0), truthy(&v(1)), truthy(&v(2)))),
        "fromHash" => hosts::from_hash(a(0)),
        "label" => hosts::label(&v(0)),
        "probeNote" => json!(hosts::probe_note(&v(0), truthy(&v(1)))),
        "sshRow" => hosts::ssh_row(a(0), &v(1)),
        "starttlsRow" => hosts::starttls_row(a(0), &v(1), &v(2)),
        "retryable" => hosts::retryable(&v(0)),
        "withHeaders" => posture::with_headers(&v(0), &v(1)),
        "parseHsts" => posture::parse_hsts(&v(0)),
        "withBrowser" => posture::with_browser(&v(0), &v(1)),
        "overall" => posture::overall(&v(0), &v(1)),
        "posture" => posture::posture(&v(0), now_ms),
        "exposure" => posture::exposure(&v(0)),
        "takeover" => posture::takeover(&v(0)),
        "serviceOf" => json!(plan::service_of(&v(0))),
        "services" => Value::Array(plan::services(&rows(a(0))).iter().map(|s| s.to_json()).collect()),
        "deadlines" => plan::deadlines(a(0), a(1), now_ms),
        "mosca" => plan::mosca(a(0), a(1), a(2), now_ms),
        "fixFor" => { let f = plan::fix_for(a(0), &v(1)); json!({ "who": f.who, "text": f.text, "url": f.url }) }
        "plan" => plan::plan(a(0), &rows(a(1)), &v(2), &v(3), a(4)),
        "consensus" => plan::consensus(&v(0)),
        "consensusCount" => plan::consensus_count(&rows(a(0))),
        "clients" => plan::clients(&v(0), &v(1)),
        "onCloudflare" => json!(plan::on_cloudflare(&v(0))),
        "mainRow" => plan::main_row(a(0), &rows(a(1))),
        "scorecard" => plan::scorecard(a(0), &rows(a(1)), &v(2), &v(3), a(4)),
        "benchmark" => plan::benchmark(&v(0), a(1)),
        "cbom" => cbom::cbom(a(0), &rows(a(1)), &v(2), &v(3), a(4), a(5)),
        _ => return Err(format!("unknown function: {name}")),
    };
    Ok(tidy(r))
}

/// The page's constant lists, under pq-lib.js's names.
pub fn consts() -> Value {
    let mut o = Obj::new();
    o.insert("SUBS".into(), json!(hosts::SUBS));
    o.insert("WEB_PORTS".into(), json!(hosts::WEB_PORTS));
    o.insert("REMOTE".into(), json!(hosts::REMOTE));
    o.insert("VPN_PORTS".into(), json!(hosts::VPN_PORTS));
    o.insert("STARTTLS_PORTS".into(), json!(hosts::STARTTLS_PORTS));
    o.insert("MAIL_PORTS".into(), json!(hosts::MAIL_PORTS));
    o.insert("MAX_BULK".into(), json!(hosts::MAX_BULK));
    o.insert("CLASSES".into(), plan::classes_json());
    o.insert("REGIONS".into(), plan::regions_json());
    o.insert("CRQC".into(), plan::crqc_json());
    o.insert("CRQC_SOURCE".into(), plan::crqc_source());
    let f = plan::fix_tables();
    o.insert("CLASS_FIX".into(), f["CLASS_FIX"].clone());
    o.insert("SSH_FIX".into(), f["SSH_FIX"].clone());
    o.insert("CLIENTS".into(), plan::clients_json());
    Value::Object(o)
}
