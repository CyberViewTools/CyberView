//! The page's rules, pinned: every case in page_cases.jsonl is a call into site/pq-lib.js (the JavaScript this replaced,
//! 2026-12-10) with JavaScript's answer: every call the old JavaScript tests made, plus a spread of generated inputs
//! (checklists, rows, engines, plans, scorecards, CBOMs, deadlines). The Rust answers matched all of them, and 31,966
//! generated cases in all, once the JavaScript's one bug was fixed (three checklist items were added without a state).
//! A difference here means the page would now say something else: fix the code, or, for an intended change, the case.
use serde_json::Value;

#[test]
fn every_case_gives_the_pinned_answer() {
    let text = include_str!("page_cases.jsonl");
    let (mut n, mut bad) = (0, vec![]);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let c: Value = serde_json::from_str(line).expect("case");
        let args = c["args"].as_array().cloned().unwrap_or_default();
        let got = pq_core::page::call(c["fn"].as_str().unwrap(), &args, c["now"].as_f64().unwrap()).expect("known function");
        n += 1;
        if got != c["res"] && bad.len() < 5 { bad.push(format!("{}({}):\n  want {}\n  got  {}", c["fn"], Value::Array(args).to_string().chars().take(300).collect::<String>(), c["res"], got)); }
    }
    assert!(n > 1000, "only {n} cases");
    assert!(bad.is_empty(), "{} of {n} differ, first ones:\n{}", bad.len(), bad.join("\n"));
}

#[test]
fn constants_are_the_pages() {
    let c = pq_core::page::consts();
    assert_eq!(c["SUBS"].as_array().unwrap().len(), 17);
    assert_eq!(c["MAX_BULK"], 25);
    assert_eq!(c["REGIONS"]["nss"]["needs1024"], true);
    assert_eq!(c["CLIENTS"].as_array().unwrap().len(), 7);
}
