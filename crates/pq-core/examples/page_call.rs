//! Runs the page's functions from the command line, for comparisons and tests: one JSON request per line on stdin,
//! {"fn": "<name>", "args": [...], "now": <ms>}, one JSON answer per line on stdout, {"ok": <result>} or {"err": "..."}.
//! {"fn": "consts"} prints the constant lists.
use std::io::{BufRead, Write};
fn main() {
    let out = std::io::stdout(); let mut out = out.lock();
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap_or_default();
        if line.trim().is_empty() { continue; }
        let req: serde_json::Value = serde_json::from_str(&line).unwrap_or(serde_json::Value::Null);
        let name = req["fn"].as_str().unwrap_or("");
        let ans = if name == "consts" { serde_json::json!({ "ok": pq_core::page::consts() }) } else {
            let args = req["args"].as_array().cloned().unwrap_or_default();
            match pq_core::page::call(name, &args, req["now"].as_f64().unwrap_or(0.0)) { Ok(v) => serde_json::json!({ "ok": v }), Err(e) => serde_json::json!({ "err": e }) }
        };
        writeln!(out, "{}", ans).ok();
    }
}
