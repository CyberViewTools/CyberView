// Runs only on https://cyberview.tools/tool-subs.html. It tells the tracker page the scanner is installed (a
// data-cv-scanner attribute) and, when the page says it is ready, hands it the last scan once: the background worker
// deletes the scan as it hands it over. Messages are accepted only from this same page and posted only to this origin.
"use strict";
(function () {
  var B = typeof browser !== "undefined" ? browser : chrome, ORIGIN = "https://cyberview.tools";
  if (location.origin !== ORIGIN || location.pathname !== "/tool-subs.html") return;
  try { document.documentElement.setAttribute("data-cv-scanner", B.runtime.getManifest().version); } catch (e) {}
  var given = false;
  window.addEventListener("message", function (e) {
    if (e.source !== window || e.origin !== ORIGIN || !e.data || e.data.cvPage !== "ready" || given) return;
    given = true;
    B.runtime.sendMessage({ t: "take" }).then(function (pkg) {
      window.postMessage({ cvScanner: 1, pkg: pkg || null }, ORIGIN);
    }, function () { window.postMessage({ cvScanner: 1, pkg: null }, ORIGIN); });
  });
  // the page may have said "ready" before this script ran: ask it to say so again
  window.postMessage({ cvScanner: 1, hello: true }, ORIGIN);
})();
