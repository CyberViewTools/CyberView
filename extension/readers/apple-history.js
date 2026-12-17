// Reader for Apple's purchase history (reportaproblem.apple.com), run in the person's own signed-in tab. It waits for
// the receipts to load, presses "Load more" up to six times so about a year of receipts is on the page, then takes the
// visible text, removes card numbers (SubsLib.redact) and returns at most 120,000 characters. It reads nothing else.
(async function () {
  var L = window.SubsLib, deadline = Date.now() + 25000;
  function pause(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function signin() { return /idmsa\.apple\.com|appleid\.apple\.com/.test(location.hostname) || !!document.querySelector("iframe[src*='idmsa.apple.com'], #aid-auth-widget-iFrame"); }
  function text() { return document.body ? document.body.innerText : ""; }
  while (Date.now() < deadline) {
    if (signin()) return { status: "signin", signin: true };
    if (/\$\s?\d/.test(text()) && text().length > 200) break;
    await pause(700);
  }
  if (signin()) return { status: "signin", signin: true };
  for (var i = 0; i < 6; i++) {
    var more = Array.prototype.filter.call(document.querySelectorAll("button, [role='button'], a"), function (b) { return /^\s*(load|show) more\s*$/i.test(b.textContent || ""); })[0];
    if (!more) break;
    var before = text().length; more.click();
    for (var w = 0; w < 12 && text().length === before; w++) await pause(500);
  }
  var t = L.redact(String(text())).text.slice(0, 120000);
  return { status: /\$\s?\d/.test(t) ? "ok" : "empty", text: t };
})();
