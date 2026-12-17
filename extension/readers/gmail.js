// Reader for Gmail, run in the person's own signed-in Gmail tab on a search for receipts and renewals
// (CV_GMAIL_QUERY in sources.js). It reads ONLY the rows of the search results: sender address, subject, date and
// Gmail's one-line preview. It never opens an email. A row from a bank or about a card or account (SubsLib.guard) is
// dropped without its preview being read, and card numbers are removed from every preview (SubsLib.redact).
// Up to five pages of results (about 250 rows). Nothing is stored or sent.
(async function () {
  var L = window.SubsLib, deadline = Date.now() + 25000, out = [], skipped = 0, seen = {};
  function pause(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }
  function rows() { return Array.prototype.slice.call(document.querySelectorAll("div[role='main'] tr.zA")); }
  function txt(el) { return el ? String(el.textContent || "").replace(/\s+/g, " ").trim() : ""; }
  while (Date.now() < deadline && !rows().length) {
    if (/accounts\.google\.com/.test(location.hostname)) return { status: "signin", signin: true };
    if (/no messages matched|nothing matched/i.test(txt(document.querySelector("div[role='main']")))) return { status: "ok", messages: [], examined: 0, skippedBank: 0 };
    await pause(700);
  }
  if (!rows().length) return { status: /accounts\.google\.com/.test(location.hostname) ? "signin" : "empty", signin: /accounts\.google\.com/.test(location.hostname) };
  for (var page = 0; page < 5; page++) {
    rows().forEach(function (r) {
      var who = r.querySelector("span[email]"), email = who ? String(who.getAttribute("email") || "").slice(0, 200) : "";
      var subject = txt(r.querySelector(".bog")).slice(0, 200), dateEl = r.querySelector("td.xW span[title], td.xW span");
      var key = email + "|" + subject + "|" + (dateEl ? dateEl.getAttribute("title") : ""); if (!email || seen[key]) return; seen[key] = 1;
      var from = (txt(who).slice(0, 80) + " <" + email + ">").trim();
      if (L.guard({ from: from, subject: subject })) { skipped++; return; }
      var t = dateEl ? Date.parse(dateEl.getAttribute("title") || "") || null : null;
      out.push({ from: from, subject: subject, t: t, body: L.redact(txt(r.querySelector(".y2")).replace(/^[-–—\s]+/, "")).text.slice(0, 400) });
    });
    var older = document.querySelector("div[role='button'][aria-label='Older']:not([aria-disabled='true'])");
    if (!older || out.length + skipped >= 250) break;
    var first = rows()[0]; older.dispatchEvent(new MouseEvent("mousedown", { bubbles: true })); older.dispatchEvent(new MouseEvent("mouseup", { bubbles: true })); older.click();
    for (var w = 0; w < 16 && rows()[0] === first; w++) await pause(500);
    if (rows()[0] === first) break;
  }
  return { status: "ok", messages: out.slice(0, 300), examined: out.length + skipped, skippedBank: skipped };
})();
