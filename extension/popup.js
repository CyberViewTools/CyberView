// The scanner's popup: one yes/no per place (each "Yes" asks the browser for permission to that one site; "No" gives
// the permission back) and the Scan button. Built with DOM nodes and textContent only.
"use strict";
(function () {
  var B = typeof browser !== "undefined" ? browser : chrome, list = document.getElementById("sources"), go = document.getElementById("scan"), st = document.getElementById("status");
  var SAY = { ok: "Read", empty: "Nothing found", signin: "Sign in first: a tab is open for you. Then scan again.", off: "Off" };
  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function has(src) { return B.permissions.contains({ origins: [src.origin] }); }
  async function draw() {
    list.textContent = "";
    for (var i = 0; i < CV_SOURCES.length; i++) {
      var src = CV_SOURCES[i], on = await has(src), li = el("li", "src");
      var text = el("div", "srctext"); text.appendChild(el("b", null, src.title)); text.appendChild(el("span", "reads", src.reads));
      var yn = el("div", "yn"); yn.setAttribute("role", "group"); yn.setAttribute("aria-label", "Read " + src.title + "?");
      var yes = el("button", "yes" + (on ? " on" : ""), "Yes"), no = el("button", "no" + (on ? "" : " on"), "No");
      yes.type = no.type = "button"; yes.setAttribute("aria-pressed", String(on)); no.setAttribute("aria-pressed", String(!on));
      (function (s) {
        // permissions.request must be called straight from the click
        yes.addEventListener("click", function () { B.permissions.request({ origins: [s.origin] }).then(draw, draw); });
        no.addEventListener("click", function () { B.permissions.remove({ origins: [s.origin] }).then(draw, draw); });
      })(src);
      yn.appendChild(yes); yn.appendChild(no); li.appendChild(text); li.appendChild(yn); list.appendChild(li);
    }
    var any = false; for (i = 0; i < CV_SOURCES.length; i++) if (await has(CV_SOURCES[i])) any = true;
    go.disabled = !any; if (!any && !st.textContent) st.textContent = "Say yes to at least one place to scan.";
  }
  go.addEventListener("click", async function () {
    var ids = []; for (var i = 0; i < CV_SOURCES.length; i++) if (await has(CV_SOURCES[i])) ids.push(CV_SOURCES[i].id);
    go.disabled = true; st.textContent = "Scanning. Tabs open and close by themselves; leave them be.";
    var r = await B.runtime.sendMessage({ t: "scan", ids: ids });
    go.disabled = false;
    if (!r || r.busy) { st.textContent = r && r.busy ? "A scan is already running." : "The scan stopped. Try again."; return; }
    st.textContent = CV_SOURCES.filter(function (s) { return r.sources[s.id]; }).map(function (s) { return s.title + ": " + SAY[r.sources[s.id]]; }).join(". ") + ".";
  });
  B.storage.onChanged.addListener(function (c, area) { if (area === "session" && c.status && c.status.newValue && go.disabled) st.textContent = c.status.newValue.text; });
  draw();
})();
