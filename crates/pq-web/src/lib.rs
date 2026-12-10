//! The Post-quantum check page's rules (crates/pq-core, module page) for the browser, built by .github/workflows/pq-web.yml
//! with wasm-bindgen (--target no-modules: a classic script defining `wasm_bindgen`) and loaded by site/pq-lib.js, which
//! gives the page the same CVPQ functions it always had. JSON strings in and out; nothing leaves the browser.
use wasm_bindgen::prelude::*;

/// The interface version; site/pq-lib.js refuses a module with another.
#[wasm_bindgen]
pub fn abi() -> u32 { pq_core::page::ABI }

/// One of the page's functions: name, its arguments as a JSON array, and the time in ms. -> {"ok": result} or {"err": "..."}.
#[wasm_bindgen]
pub fn call(name: &str, args_json: &str, now_ms: f64) -> String {
    let args: Vec<serde_json::Value> = match serde_json::from_str::<serde_json::Value>(args_json) { Ok(serde_json::Value::Array(a)) => a, _ => vec![] };
    match pq_core::page::call(name, &args, now_ms) { Ok(v) => serde_json::json!({ "ok": v }).to_string(), Err(e) => serde_json::json!({ "err": e }).to_string() }
}

/// The page's constant lists, as JSON.
#[wasm_bindgen]
pub fn consts() -> String { pq_core::page::consts().to_string() }
