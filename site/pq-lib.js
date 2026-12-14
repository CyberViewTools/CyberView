// CyberView post-quantum check: the page's rules. Since 2026-12-10 (owner) they are Rust, crates/pq-core's page module,
// compiled to WebAssembly (site/pq/pq_web.js and pq_web_bg.wasm: built by .github/workflows/pq-web.yml, published to the
// data branch and copied in by scripts/build.mjs). This file loads that engine and gives the page the same window.CVPQ
// it always had (the same names, JSON in and out) once window.CVPQReady resolves; site/tool-pq.js waits for it. The
// answers are pinned in crates/pq-core/tests/page_cases.jsonl. Runs in the visitor's browser; nothing here is sent anywhere.
(function (root) {
  "use strict";
  var ABI = 1;     // crates/pq-core page::ABI: an engine with another interface is refused
  var NAMES = ["clean", "base", "names", "extraPorts", "grade", "summary", "parseList", "csv", "toHash", "fromHash", "label", "probeNote",
    "sshRow", "starttlsRow", "retryable", "withHeaders", "parseHsts", "withBrowser", "overall", "posture", "exposure", "takeover", "serviceOf",
    "services", "deadlines", "mosca", "fixFor", "plan", "consensus", "consensusCount", "clients", "onCloudflare", "mainRow", "scorecard",
    "benchmark", "cbom"];
  function make(w) {
    var L = {}, c = JSON.parse(w.consts()), k;
    for (k in c) if (Object.prototype.hasOwnProperty.call(c, k)) L[k] = c[k];
    NAMES.forEach(function (n) {
      L[n] = function () {
        var a = Array.prototype.slice.call(arguments).map(function (x) { return x === undefined ? null : x; });
        var r = JSON.parse(w.call(n, JSON.stringify(a), Date.now()));
        if (!r || Object.prototype.hasOwnProperty.call(r, "err")) throw new Error("post-quantum engine: " + (r && r.err));
        return r.ok;
      };
    });
    return L;
  }
  // pq_web.js (wasm-bindgen --target no-modules) declares `let wasm_bindgen`: a global name every later script sees,
  // but not a property of window, so it is read by name
  var w = typeof wasm_bindgen === "function" ? wasm_bindgen : null;
  root.CVPQReady = !w ? Promise.reject(new Error("post-quantum engine not loaded")) :
    Promise.resolve(w({ module_or_path: "pq/pq_web_bg.wasm" })).then(function () {
      if (w.abi() !== ABI) throw new Error("post-quantum engine interface " + w.abi() + ", this page needs " + ABI);
      root.CVPQ = make(w);
      return root.CVPQ;
    });
  root.CVPQReady.catch(function () {});     // the page reports it; no unhandled rejection in the console
})(typeof window !== "undefined" ? window : this);
