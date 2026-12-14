// CyberView Verify our data app (tool-verify.html, owner 2026-12-05).
// Reads data/manifest.json (the SHA-256 of every data file, scripts/build.mjs) and whether data/manifest.json.sig is
// published (scripts/pq-sign.mjs); hashes a file the visitor picks in the browser (Web Crypto) and finds it in the list.
// Nothing is uploaded or stored. Built with textContent only.
(function () {
  "use strict";
  var $ = function (id) { return document.getElementById(id); };
  function safe(fn) { try { fn(); } catch (e) { if (window.console) console.warn("tool-verify: " + (e && e.message)); } }
  function msg(n, text, kind) { if (n) { n.textContent = text; n.className = "appmsg" + (kind ? " " + kind : ""); } }
  var manifest = null;
  function getManifest() {
    if (manifest) return Promise.resolve(manifest);
    return fetch("data/manifest.json", { cache: "no-store" }).then(function (r) { if (!r.ok) throw new Error("" + r.status); return r.json(); }).then(function (m) { manifest = m && typeof m === "object" ? m : { files: {} }; return manifest; });
  }

  safe(function () {
    var st = $("vfState");
    if (!st) return;
    Promise.all([getManifest(), fetch("data/manifest.json.sig", { method: "HEAD", cache: "no-store" }).then(function (r) { return r.ok; }, function () { return false; })]).then(function (x) {
      var m = x[0], signed = x[1], n = Object.keys(m.files || {}).length, at = String(m.built_at || "").slice(0, 16).replace("T", " ");
      if (signed) msg(st, "Signed. The list of " + n + " data files built " + at + " UTC has a post-quantum ML-DSA-65 signature (data/manifest.json.sig).", "good");
      else msg(st, "Not signed yet. The list of " + n + " data files built " + at + " UTC is published without a signature; the file check below still compares fingerprints.", "bad");
    }).catch(function () { msg(st, "The published list is not available here; it is part of every publish of cyberview.tools.", "bad"); });
  });

  safe(function () {
    var form = $("vfForm"), pick = $("vfPick"), out = $("vfOut");
    if (!form || !pick) return;
    form.hidden = false;
    if (!(window.crypto && crypto.subtle && window.FileReader)) { msg(out, "This browser cannot hash files here.", "bad"); pick.disabled = true; return; }
    pick.addEventListener("change", function () {
      var f = pick.files && pick.files[0];
      if (!f) return;
      if (f.size > 300 * 1024 * 1024) { msg(out, "That file is larger than any CyberView data file.", "bad"); return; }
      msg(out, "Hashing " + f.name + "…");
      Promise.all([f.arrayBuffer(), getManifest()]).then(function (x) {
        return crypto.subtle.digest("SHA-256", x[0]).then(function (d) {
          var hex = Array.prototype.map.call(new Uint8Array(d), function (b) { return ("0" + b.toString(16)).slice(-2); }).join("");
          var files = x[1].files || {}, hit = Object.keys(files).filter(function (k) { return files[k] && files[k].sha256 === hex; });
          if (hit.length) msg(out, "Match. " + f.name + " is exactly data/" + hit[0] + " as published (SHA-256 " + hex.slice(0, 16) + "…).", "good");
          else msg(out, "No match. " + f.name + " (SHA-256 " + hex.slice(0, 16) + "…) is not in the list published now: it was changed, comes from an older publish, or is not a CyberView data file.", "bad");
        });
      }).catch(function () { msg(out, "Could not read the file or the published list.", "bad"); });
    });
  });
})();
