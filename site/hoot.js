// Hoot's little extras on every page (owner, 2026-11-29). Nothing here sends anything or changes data:
//  - Ask Hoot: the chat bubble beside Hoot that opens his panel (hoot-chat.js)
//  - night owl: between midnight and 5 a.m. local time Hoot wears a night cap and says "Up late, defender?"
//  - owl neck: tap or click Hoot five times quickly and he turns his head almost all the way round, then blinks
//  - special days: a witch hat on Halloween, a Santa hat from 20 to 26 December, a padlock badge on
//    International Computer Security Day (30 November)
//  - console Hoot: a hello for anyone who opens the browser's developer tools
// The night and Computer Security Day greetings show once a day per browser (localStorage "hoot.greeted").
// The hats and eyelids are drawn over the logo in the logo's own coordinates (viewBox 19 20 162 162), built as nodes.
(function () {
  "use strict";
  var NS = "http://www.w3.org/2000/svg";
  var reduced = window.matchMedia && matchMedia("(prefers-reduced-motion: reduce)").matches;
  function svgEl(name, attrs, kids) {
    var e = document.createElementNS(NS, name);
    Object.keys(attrs || {}).forEach(function (k) { e.setAttribute(k, attrs[k]); });
    (kids || []).forEach(function (c) { e.appendChild(c); });
    return e;
  }
  function titled(g, text) { var t = svgEl("title"); t.textContent = text; g.insertBefore(t, g.firstChild); return g; }

  // ---- costumes, by local date and time ----
  function nightCap() {
    return titled(svgEl("g", {}, [
      svgEl("path", { d: "M52 46 C58 10 112 -6 150 6 C170 12 182 30 178 52 C170 40 160 30 146 26 C150 34 150 42 148 48 Z", fill: "#3b3f8f" }),
      svgEl("path", { d: "M70 30 l3 6 6 1 -5 4 2 6 -6 -3 -6 3 2 -6 -5 -4 6 -1Z M112 14 l2 4 4 1 -3 3 1 4 -4 -2 -4 2 1 -4 -3 -3 4 -1Z", fill: "#fde68a", opacity: ".9" }),
      svgEl("rect", { x: "46", y: "40", width: "106", height: "13", rx: "6.5", fill: "#e0e7ff" }),
      svgEl("circle", { cx: "178", cy: "56", r: "9", fill: "#e0e7ff" })
    ]), "Hoot is a night owl too");
  }
  function witchHat() {
    return titled(svgEl("g", {}, [
      svgEl("path", { d: "M76 38 L112 -34 C116 -40 122 -36 120 -30 L132 38 Z", fill: "#2e1f47" }),
      svgEl("rect", { x: "78", y: "26", width: "52", height: "10", fill: "#f59e0b" }),
      svgEl("ellipse", { cx: "102", cy: "40", rx: "64", ry: "10", fill: "#3b2a5a" })
    ]), "Happy Halloween from Hoot");
  }
  function santaHat() {
    return titled(svgEl("g", {}, [
      svgEl("path", { d: "M54 46 C60 8 112 -8 150 10 C166 18 176 36 172 60 C166 46 158 36 148 32 L148 46 Z", fill: "#d62828" }),
      svgEl("rect", { x: "48", y: "38", width: "106", height: "15", rx: "7.5", fill: "#ffffff" }),
      svgEl("circle", { cx: "172", cy: "64", r: "10", fill: "#ffffff" })
    ]), "Happy holidays from Hoot");
  }
  function padlock() {
    return titled(svgEl("g", {}, [
      svgEl("circle", { cx: "146", cy: "150", r: "22", fill: "#0b1220", stroke: "#22d3c5", "stroke-width": "3" }),
      svgEl("path", { d: "M137 147 v-6 a9 9 0 0 1 18 0 v6", fill: "none", stroke: "#fbbf24", "stroke-width": "4", "stroke-linecap": "round" }),
      svgEl("rect", { x: "132", y: "146", width: "28", height: "20", rx: "4", fill: "#fbbf24" }),
      svgEl("circle", { cx: "146", cy: "154", r: "3", fill: "#0b1220" }),
      svgEl("rect", { x: "144.6", y: "155", width: "2.8", height: "6", rx: "1.2", fill: "#0b1220" })
    ]), "International Computer Security Day (30 November)");
  }
  var now = new Date(), mo = now.getMonth() + 1, day = now.getDate(), hr = now.getHours();
  var night = hr < 5;
  function costume() {
    if (mo === 10 && day === 31) return witchHat;
    if (mo === 12 && day >= 20 && day <= 26) return santaHat;
    if (mo === 11 && day === 30) return padlock;
    return null;
  }
  var dress = costume();

  // ---- the logos to dress: every Hoot in a header or on the About page ----
  function logos() {
    return Array.prototype.filter.call(document.querySelectorAll('img[src*="logo.svg"]'), function (img) {
      return !img.closest(".hoot-skip") && !img.closest("#hootFx");
    });
  }
  var overlays = [];
  function dressUp(img) {
    var parent = img.parentNode;
    if (!parent || img.__hoot) return;
    img.__hoot = true;
    if (getComputedStyle(parent).position === "static") parent.style.position = "relative";
    var o = svgEl("svg", { viewBox: "19 20 162 162", "aria-hidden": "true", focusable: "false", class: "hoot-over" });
    var z = o.style; z.position = "absolute"; z.overflow = "visible"; z.pointerEvents = "none"; z.zIndex = "1";
    if (dress) o.appendChild(dress()); else if (night) o.appendChild(nightCap());
    // eyelids for the blink, in the white of the face, closed (scaleY 0) until the owl blinks
    var lids = svgEl("g", { class: "hoot-lids" }, [
      svgEl("ellipse", { cx: "74", cy: "94", rx: "12", ry: "12", fill: "#ffffff" }),
      svgEl("ellipse", { cx: "126", cy: "94", rx: "12", ry: "12", fill: "#ffffff" })
    ]);
    lids.style.transformBox = "fill-box"; lids.style.transformOrigin = "center"; lids.style.transform = "scaleY(0)";
    o.appendChild(lids);
    parent.appendChild(o);
    overlays.push({ img: img, o: o, lids: lids });
    place(overlays[overlays.length - 1]);
  }
  function place(x) {
    var s = x.o.style, w = x.img.offsetWidth, h = x.img.offsetHeight;
    if (!w) { s.display = "none"; return; }
    s.display = ""; s.left = x.img.offsetLeft + "px"; s.top = x.img.offsetTop + "px"; s.width = w + "px"; s.height = h + "px";
  }
  function placeAll() { overlays.forEach(place); }
  function start() {
    logos().forEach(dressUp);
    window.addEventListener("resize", placeAll);
    window.addEventListener("load", placeAll);
    setTimeout(placeAll, 800);
    // each greeting shows once a day per browser, not on every page you open (owner, 2026-11-30)
    if (night && !dress) { if (firstToday("night")) setTimeout(nightLine, 1200); }
    else if (dress === padlock && firstToday("secday")) setTimeout(function () { say("Happy International Computer Security Day. Patch something today."); }, 1200);
  }
  // one local-storage key, "hoot.greeted", holding which greeting was shown and the local date; nothing else is kept
  function firstToday(which) {
    var stamp = which + ":" + now.getFullYear() + "-" + mo + "-" + day;
    try {
      if (localStorage.getItem("hoot.greeted") === stamp) return false;
      localStorage.setItem("hoot.greeted", stamp);
    } catch (e) {}
    return true;
  }

  // ---- a small speech pill beside the first Hoot that can be seen ----
  function visibleHoot() {
    for (var i = 0; i < overlays.length; i++) { var r = overlays[i].img.getBoundingClientRect(); if (r.width && r.bottom > 0 && r.top < innerHeight) return { r: r, x: overlays[i] }; }
    return null;
  }
  function say(text) {
    // never over the chat panel: no new line while it is open, and an open panel hides any line already showing (hoot.css)
    if (document.body.classList.contains("hoot-open")) return;
    var v = visibleHoot(); if (!v) return;
    var p = document.createElement("div"), s = p.style; p.className = "hootsay";
    p.setAttribute("role", "status"); p.textContent = text;
    s.position = "fixed"; s.zIndex = "30"; s.left = Math.min(innerWidth - 250, v.r.right + 10) + "px"; s.top = Math.max(6, v.r.top + v.r.height / 2 - 17) + "px";
    s.maxWidth = "240px"; s.padding = "8px 14px"; s.borderRadius = "18px 18px 18px 4px"; s.pointerEvents = "none";
    s.background = "linear-gradient(135deg,#a78bfa,#22d3c5)"; s.color = "#0b0d14"; s.font = "600 14px/1.3 system-ui,-apple-system,sans-serif"; s.boxShadow = "0 8px 24px rgba(0,0,0,.35)";
    document.body.appendChild(p);
    if (!reduced && p.animate) p.animate([{ transform: "scale(0)", opacity: 0, transformOrigin: "left center" }, { transform: "scale(1.08)", opacity: 1, offset: .6, transformOrigin: "left center" }, { transform: "scale(1)", opacity: 1, transformOrigin: "left center" }], { duration: 450, easing: "ease-out" });
    setTimeout(function () {
      var gone = function () { if (p.parentNode) p.parentNode.removeChild(p); };
      if (reduced || !p.animate) return gone();
      p.animate([{ opacity: 1 }, { opacity: 0, transform: "translateY(-8px)" }], { duration: 500, fill: "forwards" }).onfinish = gone;
    }, 6500);
  }
  function nightLine() { say("Up late, defender? Hoot is too."); }

  // ---- owl neck: five quick taps on any Hoot ----
  function blink(x) {
    if (!x.lids.animate) return;
    x.lids.animate([{ transform: "scaleY(0)" }, { transform: "scaleY(1)", offset: .45 }, { transform: "scaleY(1)", offset: .55 }, { transform: "scaleY(0)" }], { duration: 260, easing: "ease-in-out" });
  }
  function neck(x) {
    if (x.busy) return; x.busy = true;
    var done = function () { x.busy = false; blink(x); setTimeout(function () { blink(x); }, 380); };
    if (reduced || !x.img.animate) return done();
    var turn = [{ transform: "rotate(0)" }, { transform: "rotate(270deg)", offset: .4 }, { transform: "rotate(270deg)", offset: .55 }, { transform: "rotate(-12deg)", offset: .85 }, { transform: "rotate(0)" }];
    var opt = { duration: 1800, easing: "cubic-bezier(.45,0,.25,1)" };
    x.img.animate(turn, opt).onfinish = done;
    x.o.animate(turn, opt);
  }
  var taps = [], home = /(^|\/)(index\.html)?$/.test(location.pathname);
  document.addEventListener("click", function (ev) {
    var img = ev.target && ev.target.closest ? ev.target.closest('img[src*="logo.svg"]') : null;
    if (!img) { var a = ev.target && ev.target.closest ? ev.target.closest("a.brand") : null; if (a) img = a.querySelector('img[src*="logo.svg"]'); }
    if (!img || !img.__hoot) return;
    var x = overlays.filter(function (o) { return o.img === img; })[0]; if (!x) return;
    // on the map page the Hoot link would only reload the page you are on: it counts taps instead
    if (home && img.closest("a")) ev.preventDefault();
    var t = Date.now(); taps = taps.filter(function (v) { return t - v < 1600; }); taps.push(t);
    if (taps.length >= 5) { taps = []; neck(x); }
  }, true);

  // ---- Ask Hoot: the chat bubble (owner, 2026-11-29) ----
  // Hoot in the rail stays the home link and keeps his five-tap trick; chat opens from this separate bubble beside him.
  // The panel (hoot-chat.js, hoot.css) loads only when someone opens it. data/hoot-mood.json carries the off switch
  // (config/site.json hoot.enabled) and Hoot's mood for the bubble's dot.
  var chatLoading = null;
  function loadChat() {
    if (window.HootChat) return Promise.resolve();
    if (!chatLoading) chatLoading = new Promise(function (ok, no) {
      var css = document.createElement("link"); css.rel = "stylesheet"; css.href = "hoot.css"; document.head.appendChild(css);
      var s = document.createElement("script"); s.src = "hoot-chat.js"; s.onload = ok; s.onerror = function () { chatLoading = null; no(); }; document.head.appendChild(s);
    });
    return chatLoading;
  }
  function bubble(mood, where) {
    var b = document.createElement("button");
    b.type = "button"; b.className = "askhoot " + where; b.setAttribute("aria-label", "Ask Hoot"); b.setAttribute("aria-haspopup", "dialog"); b.title = "Ask Hoot";
    var dot = document.createElement("span"); dot.className = "askdot mood-" + (/^(calm|alert|sleepy|proud)$/.test(mood) ? mood : "calm"); dot.setAttribute("aria-hidden", "true");
    var orb = document.createElement("span"); orb.className = "askorb"; orb.setAttribute("aria-hidden", "true");
    var face = document.createElement("img"); face.src = "hoot-face.svg"; face.alt = ""; face.width = 34; face.height = 34; orb.appendChild(face);
    b.appendChild(orb); b.appendChild(dot);
    var label = document.createElement("span"); label.className = "asklabel"; label.textContent = "Ask Hoot"; b.appendChild(label);
    b.addEventListener("click", function () { loadChat().then(function () { window.HootChat.open(b); }, function () {}); });
    return b;
  }
  function askHoot() {
    var hour = new Date().getHours();
    fetch("data/hoot-mood.json", { cache: "no-cache" }).then(function (r) { return r.ok ? r.json() : null; }).catch(function () { return null; }).then(function (m) {
      if (!m || m.enabled === false) return;
      var mood = hour < 5 ? "sleepy" : String(m.mood || "calm");
      // at the foot of the rail on wide screens (above X); on phones rail.css floats it just above the dock
      var rail = document.querySelector("header.rail");
      if (rail && !rail.querySelector(".askhoot")) { var x = rail.querySelector(".xlink"); rail.insertBefore(bubble(mood, "inrail"), x || null); }
      // phones: Ask Hoot is the first item in the More sheet (owner, 2026-11-29)
      var sheet = document.getElementById("navSheet"), list = sheet && sheet.querySelector(".sheetnav");
      if (list && !sheet.querySelector(".askhoot")) {
        var item = bubble(mood, "insheet"), sub = document.createElement("span");
        sub.className = "asksub"; sub.textContent = "Ask about anything on CyberView"; item.appendChild(sub);
        // close the sheet first, then open Hoot; focus comes back to More when he closes
        item.addEventListener("click", function (ev) { ev.stopImmediatePropagation(); var c = document.getElementById("navClose"); if (c) c.click(); loadChat().then(function () { window.HootChat.open(document.getElementById("navBtn") || item); }, function () {}); }, true);
        list.parentNode.insertBefore(item, list);
      }
    });
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", askHoot); else askHoot();

  // ---- console Hoot ----
  try {
    var owl = [
      "   ,_,  ",
      "  (O,O)   Looking under the hood? We like you.",
      "  (   )   CyberView: tools for defenders and everyday users.",
      "  -\"-\"-   Found a security problem? https://cyberview.tools/.well-known/security.txt"
    ].join("\n");
    console.log("%c" + owl, "font:600 13px/1.5 ui-monospace,Menlo,Consolas,monospace;color:#8b9cf8");
    console.log("%cHoot says hi.", "font:700 14px system-ui,sans-serif;color:#22d3c5");
  } catch (e) {}

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start); else start();
})();
