// Hoot's chat panel (owner, 2026-11-29; design docs/superpowers/specs/2026-11-29-hoot-assistant-design.md). No AI model.
// Loaded by site/hoot.js the first time someone taps the Ask Hoot bubble. Questions go to hoot-worker.js on this page;
// nothing typed is sent anywhere or stored. Every message is built as nodes with textContent (the CSP and
// scripts/security-check.mjs forbid HTML sinks), and a link is only made for a CyberView page or an allowlisted
// official reporting page.
(function () {
  "use strict";
  var reduced = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  var FOOT = "Hoot answers from CyberView's published records. His lines are written by CyberView Tools AI.";
  var OFFICIAL = /^https:\/\/((www\.)?(antifraudcentre-centreantifraude\.ca|cyber\.gc\.ca|canada\.ca|rcmp\.ca|ic3\.gov|reportfraud\.ftc\.gov|identitytheft\.gov|cisa\.gov|actionfraud\.police\.uk|report\.ncsc\.gov\.uk|ncsc\.gov\.uk|cyber\.gov\.au|scamwatch\.gov\.au|europol\.europa\.eu|enisa\.europa\.eu))(\/|$)/;
  var LOCAL = /^(\.\/(#[\w=.-]*)?|[a-z0-9-]+[.]html(#[\w=%.:-]*)?)$/i;
  // only CyberView's own pages and allowlisted official reporting pages ever become links
  function safeUrl(u) { u = String(u || ""); return LOCAL.test(u) || OFFICIAL.test(u) ? u : ""; }
  var panel, log, input, chipsBox, face, moodTag, watch, dim, opener, worker, pending = {}, seq = 0, greeted = false, busy = false, queue = [], lastQ = "";

  function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
  function seen() { try { return sessionStorage.getItem("hoot.seen") === "1"; } catch (e) { return false; } }
  function markSeen() { try { sessionStorage.setItem("hoot.seen", "1"); } catch (e) {} }
  function page() { var p = location.pathname.split("/").pop() || "index.html"; return p.replace(/\.html$/, "") || "index"; }

  function build() {
    dim = el("div", "hootdim"); dim.hidden = true; dim.addEventListener("click", close);
    panel = el("div", "hootpanel"); panel.id = "hootPanel"; panel.hidden = true;
    panel.setAttribute("role", "dialog"); panel.setAttribute("aria-modal", "true"); panel.setAttribute("aria-label", "Hoot, CyberView's assistant");
    var head = el("div", "hoothead");
    var orb = el("div", "hootorb"); face = el("img", "hootface"); face.src = "logo.svg?v=2"; face.alt = ""; face.width = 58; face.height = 58; orb.appendChild(face);
    var who = el("div", "hootwho"); who.appendChild(el("strong", null, "Hoot"));
    moodTag = el("span", "hootmood", "On watch"); who.appendChild(moodTag);
    watch = el("span", "hootwatch", ""); who.appendChild(watch);
    var again = el("button", "hooticon hootagain"); again.type = "button"; again.setAttribute("aria-label", "Start over"); again.title = "Start over"; again.addEventListener("click", restart);
    var x = el("button", "hooticon hootclose"); x.type = "button"; x.setAttribute("aria-label", "Close Hoot"); x.title = "Close"; x.addEventListener("click", close);
    head.appendChild(orb); head.appendChild(who); head.appendChild(again); head.appendChild(x);
    log = el("div", "hootlog"); log.id = "hootLog"; log.setAttribute("role", "log"); log.setAttribute("aria-live", "polite");
    chipsBox = el("div", "hootchips");
    var form = el("form", "hootform"); form.setAttribute("autocomplete", "off");
    input = el("input"); input.id = "hootInput"; input.type = "text"; input.maxLength = 500; input.placeholder = "Ask Hoot…"; input.setAttribute("aria-label", "Ask Hoot a question");
    input.setAttribute("enterkeyhint", "send"); input.spellcheck = false;
    var send = el("button", "hootsend"); send.type = "submit"; send.setAttribute("aria-label", "Ask"); send.title = "Ask";
    form.appendChild(input); form.appendChild(send);
    form.addEventListener("submit", function (ev) { ev.preventDefault(); var q = input.value.trim(); if (!q) return; input.value = ""; if (busy) { you(q); queue.push(q); return; } ask(q, false); });
    var foot = el("p", "hootfoot", FOOT);
    panel.appendChild(head); panel.appendChild(log); panel.appendChild(chipsBox); panel.appendChild(form); panel.appendChild(foot);
    panel.addEventListener("keydown", trap);
    document.body.appendChild(dim); document.body.appendChild(panel);
    try {
      worker = new Worker("hoot-worker.js");
      worker.onmessage = function (ev) { var m = ev.data || {}, cb = pending[m.id]; delete pending[m.id]; if (m.stats) week(m.stats); if (cb) cb(m.reply || null); };
      worker.onerror = function () { worker = null; };
    } catch (e) { worker = null; }
  }

  function trap(ev) {
    if (ev.key === "Escape") { ev.preventDefault(); close(); return; }
    if (ev.key !== "Tab") return;
    var f = Array.prototype.filter.call(panel.querySelectorAll("a[href],button,input"), function (n) { return n.offsetParent !== null; });
    if (!f.length) return;
    var first = f[0], last = f[f.length - 1];
    if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
    else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
  }

  function setMood(m) {
    ["calm", "alert", "sleepy", "proud"].forEach(function (k) { panel.classList.toggle("mood-" + k, k === m); });
    moodTag.textContent = { calm: "On watch", alert: "On alert: a busy day", sleepy: "Night watch", proud: "Proud: a fix landed" }[m] || "On watch";
  }
  function n(x) { return Number(x || 0).toLocaleString("en-CA"); }
  function week(st) { watch.textContent = "This week: " + n(st.week) + (Number(st.week) === 1 ? " event, " : " events, ") + n(st.high) + " high severity, " + n(st.exploited) + (Number(st.exploited) === 1 ? " exploited flaw" : " exploited flaws"); }
  function ago(day) {
    var t = Date.parse(day + "T12:00:00Z"); if (!isFinite(t)) return "";
    var d = Math.round((Date.now() - t) / 864e5);
    return d <= 0 ? "today" : d === 1 ? "yesterday" : d < 14 ? d + " days ago" : day;
  }
  // the first thing Hoot offers: four ways in, in plain words
  var TILES = [["Catch me up", "What's new today?", "What's new today?"], ["What should I patch?", "Flaws attackers are using now", "Anything exploited right now?"],
    ["I think I've been scammed", "What to do, and where to report it", "I think I got scammed"], ["What is CyberView?", "And how do you work, Hoot?", "What is CyberView?"]];
  function tiles(into) {
    var g = el("div", "htiles");
    TILES.forEach(function (t) {
      var b = el("button", "htile"); b.type = "button";
      b.appendChild(el("strong", null, t[0])); b.appendChild(el("span", null, t[1]));
      b.addEventListener("click", function () { if (busy) { you(t[2]); queue.push(t[2]); } else ask(t[2], false); });
      g.appendChild(b);
    });
    into.appendChild(g);
  }
  function restart() {
    if (busy) return;
    while (log.firstChild) log.removeChild(log.firstChild);
    chips([]); queue = []; ask("hello", true, true); input.focus();
  }

  function scroll() { log.scrollTop = log.scrollHeight; }
  function you(q) { var m = el("div", "hmsg you"); m.textContent = q; log.appendChild(m); scroll(); }

  function linkFor(label, url, cls) {
    if (url && LOCAL.test(url)) { var a = el("a", cls, label); a.href = safeUrl(url); return a; }
    if (url && OFFICIAL.test(url)) { var b = el("a", cls, label); b.href = safeUrl(url); b.target = "_blank"; b.rel = "noopener noreferrer"; return b; }
    return el("span", cls, label);
  }

  function typeOut(p, text, done) {
    if (reduced) { p.textContent = text; done(); return; }
    var words = text.split(" "), i = 0;
    var t = setInterval(function () { i++; p.textContent = words.slice(0, i).join(" "); scroll(); if (i >= words.length) { clearInterval(t); done(); } }, 22);
  }

  function render(reply, welcome) {
    var m = el("div", "hmsg hoot" + (welcome ? " welcome" : ""));
    // screen readers wait until the whole answer is written, then read it once (not every word as it types)
    m.setAttribute("aria-busy", "true");
    log.appendChild(m);
    var parts = (reply && reply.parts) || [], i = 0;
    setMood((reply && reply.mood) || "calm");
    function next() {
      if (i >= parts.length) { m.setAttribute("aria-busy", "false"); if (welcome) tiles(m); busy = false; if (queue.length) { ask(queue.shift(), true); return; } if (!welcome) chips((reply && reply.chips) || []); scroll(); return; }
      var part = parts[i++];
      if (part.kind === "text") { var p = el("p"); m.appendChild(p); typeOut(p, String(part.text || ""), next); return; }
      if (part.kind === "cards") {
        var list = el("div", "hresults"), cards = (part.cards || []).slice(0, 6);
        cards.forEach(function (c, k) {
          var a = linkFor("", c.url, "hrow c-" + String(c.cat || c.t || "").replace(/[^a-z]/g, ""));
          if (k >= 3) a.hidden = true;
          a.appendChild(el("span", "hdot"));
          var body = el("span", "hrbody");
          body.appendChild(el("span", "hct", String(c.title || "")));
          var meta = el("span", "hcm", [String(c.kind || ""), ago(String(c.date || "")), String(c.country || "")].filter(Boolean).join(", "));
          if (c.sev === 3) meta.appendChild(el("b", "hhigh", "High severity"));
          body.appendChild(meta); a.appendChild(body); list.appendChild(a);
        });
        if (cards.length > 3) {
          var more = el("button", "hmore", "Show " + (cards.length - 3) + " more"); more.type = "button";
          more.addEventListener("click", function () { Array.prototype.forEach.call(list.querySelectorAll(".hrow[hidden]"), function (r) { r.hidden = false; }); more.parentNode.removeChild(more); });
          list.appendChild(more);
        }
        m.appendChild(list);
      } else if (part.kind === "links") {
        var ul = el("div", "hlinks");
        (part.links || []).forEach(function (l) { ul.appendChild(linkFor(String(l.label || l.url || ""), String(l.url || ""), "hlink" + (OFFICIAL.test(String(l.url || "")) ? " out" : ""))); });
        m.appendChild(ul);
      }
      scroll(); next();
    }
    next();
  }

  function chips(list) {
    while (chipsBox.firstChild) chipsBox.removeChild(chipsBox.firstChild);
    list.filter(function (c) { return String(c).toLowerCase() !== lastQ; }).slice(0, 4).forEach(function (c) {
      var b = el("button", "hchip", String(c)); b.type = "button";
      b.addEventListener("click", function () { if (busy) { you(String(c)); queue.push(String(c)); } else ask(String(c), false); });
      chipsBox.appendChild(b);
    });
  }

  function ask(q, silent, welcome) {
    busy = true; lastQ = String(q).toLowerCase();
    if (!silent) you(q);
    chips([]);
    var t = el("div", "hmsg hoot typing"); t.setAttribute("aria-label", "Hoot is thinking");
    t.appendChild(el("span")); t.appendChild(el("span")); t.appendChild(el("span"));
    log.appendChild(t); scroll();
    panel.classList.add("thinking");
    var started = Date.now(), wait = reduced ? 0 : 300 + Math.min(400, q.length * 8);
    var finish = function (reply) {
      setTimeout(function () {
        if (t.parentNode) t.parentNode.removeChild(t);
        panel.classList.remove("thinking");
        render(reply || { mood: "calm", parts: [{ kind: "text", text: "My notes are being updated — try again in a few minutes." }], chips: [] }, welcome && !!reply);
      }, Math.max(0, wait - (Date.now() - started)));
    };
    if (!worker) { finish(null); return; }
    var id = ++seq; pending[id] = finish;
    worker.postMessage({ id: id, q: q, hour: new Date().getHours(), seen: seen(), page: page() });
    setTimeout(function () { if (pending[id]) { delete pending[id]; finish(null); } }, 8000);
  }

  function open(from) {
    if (!panel) build();
    opener = from || document.activeElement;
    panel.hidden = false; dim.hidden = false;
    document.body.classList.add("hoot-open");
    if (!greeted) { greeted = true; ask("hello", true, true); markSeen(); }
    setTimeout(function () { input.focus(); }, 30);
  }
  function close() {
    if (!panel || panel.hidden) return;
    panel.hidden = true; dim.hidden = true;
    document.body.classList.remove("hoot-open");
    if (opener && opener.focus) opener.focus();
  }

  window.HootChat = { open: open, close: close };
})();
