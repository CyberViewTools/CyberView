// CyberView Tools launcher (tools.html). Old links to the tools that moved into their own apps keep working:
// tools.html#pq -> tool-pq.html, tools.html#verify -> tool-verify.html. Nothing else runs here.
(function () {
  "use strict";
  function go() {
    try {
      var to = { "#pq": "tool-pq.html", "#verify": "tool-verify.html" }[location.hash];
      if (to) location.replace(to);
    } catch (e) {}
  }
  go();
  window.addEventListener("hashchange", go);
})();
