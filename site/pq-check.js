// CyberView post-quantum check (tools.html, owner 2026-12-05).
// 1. The visitor's own connection: /cdn-cgi/trace on cyberview.tools (Cloudflare's own page, same origin) says which key
//    exchange the browser just agreed ("kex="). Only that line and "tls=" are read; nothing is sent or stored.
// 2. A website the visitor names: GET /api/pq/check?host=<name> (the Worker in workers/pq, which asks Cloudflare Radar).
//    Only the name is sent; nothing is stored in the browser. Results are built with textContent only.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  function safe(fn) { try { fn(); } catch (e) { if (window.console) console.warn("pq-check: " + (e && e.message)); } }
  var PQ = /MLKEM|KYBER/i;
  var ISSUES = {
    hrrFailure: "it breaks off the handshake when asked to retry it (HelloRetryRequest), so some browsers may fail to connect",
    splitClientHello: "it rejects the larger post-quantum greeting when it arrives in two packets, so up-to-date browsers may fail to connect",
    unknownKeyshare: "it cannot handle a key exchange it does not recognize, which can break connections as browsers add new ones"
  };
  var ERRORS = {
    "bad-host": "Enter a public website name, like example.com (no IP addresses, ports or internal names).",
    "not-configured": "The website check is not switched on yet. The check of your own connection above works.",
    busy: "Too many checks right now. Try again in a minute.",
    unreachable: "No TLS 1.3 connection could be made to that site on port 443. It may be down, block automated tests, or not serve HTTPS."
  };

  function show(el, kind, lines) {
    while (el.firstChild) el.removeChild(el.firstChild);
    el.className = "pqres " + kind;
    lines.forEach(function (t, i) {
      if (i === 0) { var b = document.createElement("strong"); b.textContent = t; el.appendChild(b); }
      else { el.appendChild(document.createElement("br")); el.appendChild(document.createTextNode(t)); }
    });
  }

  /** "kex=X25519MLKEM768\ntls=TLSv1.3..." -> { kex, tls } */
  function parseTrace(text) {
    var out = { kex: "", tls: "" };
    String(text || "").split("\n").forEach(function (line) {
      var m = /^(kex|tls)=([A-Za-z0-9._-]{1,60})$/.exec(line.trim());
      if (m) out[m[1]] = m[2];
    });
    return out;
  }

  // 1. this connection
  safe(function () {
    var el = $("pqMine");
    if (!el) return;
    show(el, "wait", ["Checking your connection…"]);
    fetch("/cdn-cgi/trace", { cache: "no-store", credentials: "omit" }).then(function (r) {
      if (!r.ok) throw new Error("status " + r.status);
      return r.text();
    }).then(function (text) {
      var t = parseTrace(text);
      if (!t.kex) throw new Error("no kex");
      if (PQ.test(t.kex)) show(el, "good", ["Post-quantum: yes (" + t.kex + ")", "Your browser and CyberView agreed a post-quantum key exchange over " + (t.tls || "TLS") + ". What you read here is protected against being decrypted later by a quantum computer."]);
      else show(el, "bad", ["Post-quantum: no (" + t.kex + ")", "Your browser used a classical key exchange. A current Chrome, Edge, Firefox or Safari (iOS and macOS 26) uses a post-quantum one automatically; updating your browser turns it on."]);
    }).catch(function () {
      show(el, "wait", ["Not available here", "This check reads your connection to cyberview.tools; it cannot run on a copy of the site."]);
    });
  });

  // 2. a named website
  safe(function () {
    var form = $("pqForm"), input = $("pqHost"), out = $("pqOut"), go = $("pqGo");
    if (!form || !input || !out || !go) return;
    form.hidden = false;
    var busy = false;
    function clean(v) {
      var s = String(v || "").trim().toLowerCase();
      s = s.replace(/^[a-z][a-z0-9+.-]*:\/\//, "").split(/[\/?#]/)[0].replace(/\.$/, "");
      return /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(s) && s.length <= 253 ? s : "";
    }
    form.addEventListener("submit", function (ev) {
      ev.preventDefault();
      if (busy) return;
      var host = clean(input.value);
      if (!host) { show(out, "bad", [ERRORS["bad-host"]]); return; }
      busy = true; go.disabled = true;
      show(out, "wait", ["Testing " + host + "…", "This takes a few seconds."]);
      fetch("/api/pq/check?host=" + encodeURIComponent(host), { cache: "no-store", credentials: "omit" }).then(function (r) {
        // a page that is not the Worker's JSON (no route here, a proxy error page) means the check is not reachable at all
        return r.json().catch(function () { return { error: "not-configured" }; });
      }).then(function (d) {
        if (!d || d.error || typeof d.pq !== "boolean") { show(out, "bad", ["Could not check " + host, ERRORS[d && d.error] || ERRORS["not-configured"]]); return; }
        var lines = d.pq
          ? ["Post-quantum: yes (" + (d.kex || "X25519MLKEM768") + ")", host + " agrees a post-quantum key exchange with up-to-date browsers. Traffic to it recorded today is protected against later decryption by a quantum computer."]
          : ["Post-quantum: no" + (d.kex ? " (" + d.kex + ")" : ""), host + " uses a classical key exchange. Traffic recorded today could be decrypted once a large quantum computer exists. The fix is on the site's side: a TLS library or service that supports X25519MLKEM768 (for example OpenSSL 3.5 or later, BoringSSL, Go 1.24 or later, or a CDN that offers it)."];
        (d.issues || []).forEach(function (k) { if (ISSUES[k]) lines.push("Problem found: " + ISSUES[k] + "."); });
        show(out, d.pq && !(d.issues || []).length ? "good" : "bad", lines);
      }).catch(function () {
        show(out, "bad", ["Could not check " + host, ERRORS["not-configured"]]);
      }).then(function () { busy = false; go.disabled = false; });
    });
  });
})();
