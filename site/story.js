// The event, country, actor and Library story pages (scripts/event-pages.mjs). Three small things, nothing fetched and nothing
// stored: the page's schema.org data (a data block; the CSP forbids inline script blocks, so it travels in an attribute), the
// Copy link button, and the globe link, which is hidden once an event is older than the map's seven days.
"use strict";
(function () {
  var raw = document.body.getAttribute("data-ld");
  if (raw) { try { var s = document.createElement("script"); s.type = "application/ld+json"; s.textContent = JSON.stringify(JSON.parse(raw)); document.head.appendChild(s); } catch (x) { /* not readable: the page works without it */ } }
  Array.prototype.forEach.call(document.querySelectorAll("[data-copy]"), function (b) {
    b.addEventListener("click", function () {
      var was = b.textContent, say = function (t) { b.textContent = t; setTimeout(function () { b.textContent = was; }, 1800); };
      try { navigator.clipboard.writeText(b.getAttribute("data-copy")).then(function () { say("Link copied"); }, function () { say("Copy was blocked"); }); } catch (x) { say("Copy was blocked"); }
    });
  });
  Array.prototype.forEach.call(document.querySelectorAll("[data-live]"), function (a) {
    var d = new Date(); d.setHours(12, 0, 0, 0); d.setDate(d.getDate() - 6);   // the map's window: today and the six days before
    var from = d.getFullYear() + "-" + ("0" + (d.getMonth() + 1)).slice(-2) + "-" + ("0" + d.getDate()).slice(-2);
    if (a.getAttribute("data-live") < from) a.hidden = true;
  });
})();
