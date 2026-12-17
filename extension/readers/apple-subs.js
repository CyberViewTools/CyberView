// Reader for Apple's subscriptions page (apps.apple.com/account/subscriptions), run by the scanner in the person's own
// signed-in tab. It waits for the list to appear, takes the page's visible text, removes any card number, security
// code or expiry (SubsLib.redact), and returns at most 60,000 characters. It reads nothing else and sends nothing.
(async function () {
  var L = window.SubsLib, deadline = Date.now() + 20000;
  function signin() { return /idmsa\.apple\.com|appleid\.apple\.com/.test(location.hostname) || !!document.querySelector("iframe[src*='idmsa.apple.com'], #aid-auth-widget-iFrame"); }
  while (Date.now() < deadline) {
    if (signin()) return { status: "signin", signin: true };
    var text = document.body ? document.body.innerText : "";
    if (/\$\s?\d|renews|expires|subscription/i.test(text) && text.length > 200) break;
    await new Promise(function (r) { setTimeout(r, 700); });
  }
  if (signin()) return { status: "signin", signin: true };
  var t = L.redact(String(document.body ? document.body.innerText : "")).text.slice(0, 60000);
  return { status: t.length > 50 ? "ok" : "empty", text: t };
})();
