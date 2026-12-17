// CyberView Subscription tracker app (tool-subs.html, owner 2026-12-15). The page: four tabs (My list, Find, Ask,
// Permissions) drawn from the visitor's own list. The logic is site/tool-subs-lib.js (window.SubsLib).
// Privacy: everything runs here. Files and text the visitor gives are read in the browser and never sent; the list is
// kept in localStorage ("cv.subs") encrypted with AES-GCM 256 under a non-extractable key held in IndexedDB
// ("cv-subs"/"keys"), so the readable list is never written to disk. No AI model, no network calls, no cookies.
// Backup and move: an encrypted file the visitor keeps (AES-GCM 256, key from a one-time recovery code); no account.
// Built with textContent only; every view renders inside safe().
(function () {
  "use strict";
  var L = window.SubsLib, $ = function (id) { return document.getElementById(id); };
  var view = $("stView"), tabs = $("stTabs");
  if (!L || !view || !tabs) return;
  var DAY = L.DAY, KEY = "cv.subs";
  function safe(fn) { try { fn(); } catch (e) { if (window.console) console.warn("tool-subs: " + (e && e.message)); } }
  function now() { return Date.now(); }

  /* ---------- Small DOM helpers (textContent only) ---------- */
  function h(tag, attrs) {
    var e = document.createElement(tag), a = attrs || {};
    for (var k in a) {
      var v = a[k];
      if (v == null || v === false) continue;
      if (k === "cls") e.className = v;
      else if (k === "text") e.textContent = v;
      else if (k.slice(0, 2) === "on") e.addEventListener(k.slice(2), v);
      else e.setAttribute(k, v === true ? "" : String(v));
    }
    for (var i = 2; i < arguments.length; i++) add(e, arguments[i]);
    return e;
  }
  function add(e, c) { if (c == null || c === false) return; if (Array.isArray(c)) { c.forEach(function (x) { add(e, x); }); return; } e.appendChild(c.nodeType ? c : document.createTextNode(String(c))); }
  function safeUrl(u) { return /^https:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/[^\s"'<>]*)?$/i.test(String(u || "")) ? String(u) : "#"; }
  function link(u, text) { var a = document.createElement("a"); a.href = safeUrl(u); a.textContent = text; a.target = "_blank"; a.rel = "noopener"; return a; }
  function btn(text, onclick, cls) { return h("button", { type: "button", cls: "btn" + (cls ? " " + cls : ""), onclick: onclick }, text); }
  var money = L.money, per = { month: "a month", year: "a year", week: "a week" }, perShort = { month: "/mo", year: "/yr", week: "/wk" };
  function when(t) { var d = L.inDays(t, now()); return d === 0 ? "today" : d === 1 ? "tomorrow" : "in " + d + " days"; }

  /* ---------- State, kept encrypted in this browser ---------- */
  var PERMS = [
    { key: "store", label: "Read subscription lists you paste", why: "Reads the text of your Apple, Google Play, Amazon, PayPal or Google subscriptions screen, which you copy and paste here. Covers charges that never send an email.", def: true },
    { key: "passwords", label: "Read site names from a saved-passwords export", why: "Shows every service you have a login for. Only the site column is read; passwords are never read, kept or sent.", def: false },
    { key: "headers", label: "Read who sent each email, and the subject", why: "For mail you export and choose here, or that the Scanner reads for you. Finds which services have an account with you. Without it, mail is not read at all.", def: true },
    { key: "knownBodies", label: "Open billing emails from known services", why: "Needed for price and renewal date. Without it, accounts are found but their cost is not confirmed.", def: true },
    { key: "unknownBodies", label: "Open billing emails from unfamiliar senders", why: "Catches small merchants such as a local gym. Off unless you turn it on.", def: false },
    { key: "lookup", label: "Explain charges you type in", why: "You type lines from a statement. The tool never connects to a bank.", def: true },
    { key: "bills", label: "Read bills you paste", why: "Rent, mortgage, power, insurance: the text you paste is read here and explained in plain words. Account numbers are ignored.", def: true },
    { key: "scanner", label: "Take in scans from the CyberView Scanner", why: "The Scanner is a browser extension that reads Apple and Gmail in your own signed-in browser and hands the result to this page, once. You choose in the extension which places it may read.", def: true },
    { key: "notify", label: "Show renewal, trial and price alerts", why: "Shown at the top of My list when you open the tool.", def: true }
  ];
  var NEVER = ["Connect to a bank or card account", "Read mail from banks, card issuers or card networks", "Read or keep card numbers, security codes or expiry dates",
    "Read, keep or send your passwords", "Ask for your camera, microphone, location or contacts", "Ask about or track your income, pay, savings or balances",
    "Send your list, files or text anywhere, CyberView included", "Set cookies, or keep copies of emails, files or pasted text", "Use your data for ads, or sell it"];
  var S = blank(), storeOk = true, msgs = {}, chat = [], busy = false, decoded = null, pendingStore = null;
  function blank() { var p = {}; PERMS.forEach(function (x) { p[x.key] = x.def; }); return { v: 1, perms: p, subs: [], ignored: [], learned: {}, sources: {}, example: false, open: null }; }

  var cryptoKey = null;
  function idb() {
    return new Promise(function (ok, no) {
      if (!window.indexedDB) return no(new Error("no IndexedDB"));
      var r = indexedDB.open("cv-subs", 1);
      r.onupgradeneeded = function () { r.result.createObjectStore("keys"); };
      r.onsuccess = function () { ok(r.result); }; r.onerror = function () { no(r.error); };
    });
  }
  function keyOp(db, mode, fn) { return new Promise(function (ok, no) { var tx = db.transaction("keys", mode), st = tx.objectStore("keys"), r = fn(st); r.onsuccess = function () { ok(r.result); }; r.onerror = function () { no(r.error); }; }); }
  function getKey() {
    if (cryptoKey) return Promise.resolve(cryptoKey);
    if (!(window.crypto && crypto.subtle)) return Promise.reject(new Error("no Web Crypto"));
    return idb().then(function (db) {
      return keyOp(db, "readonly", function (st) { return st.get("list"); }).then(function (k) {
        if (k) return (cryptoKey = k);
        return crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]).then(function (nk) {
          return keyOp(db, "readwrite", function (st) { return st.put(nk, "list"); }).then(function () { return (cryptoKey = nk); });
        });
      });
    });
  }
  function b64(buf) { var s = "", b = new Uint8Array(buf); for (var i = 0; i < b.length; i++) s += String.fromCharCode(b[i]); return btoa(s); }
  function unb64(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  var saving = null;
  function save() {
    if (S.lastBackup && !save.quiet) S.changedSince = true;
    if (!storeOk) return;
    var copy = JSON.stringify(S);
    saving = (saving || Promise.resolve()).then(function () {
      return getKey().then(function (k) {
        var iv = crypto.getRandomValues(new Uint8Array(12));
        return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, k, new TextEncoder().encode(copy)).then(function (ct) {
          try { localStorage.setItem(KEY, JSON.stringify({ v: 1, iv: b64(iv), ct: b64(ct) })); } catch (e) { storeOk = false; render(); }
        });
      });
    }).catch(function () { storeOk = false; render(); });
  }
  function load() {
    var raw = null; try { raw = localStorage.getItem(KEY); } catch (e) { storeOk = false; return Promise.resolve(false); }
    if (!raw) return getKey().then(function () { return false; }, function () { storeOk = false; return false; });
    var box; try { box = JSON.parse(raw); } catch (e) { return Promise.resolve(false); }
    return getKey().then(function (k) {
      return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, k, unb64(box.ct)).then(function (pt) {
        var o = JSON.parse(new TextDecoder().decode(pt));
        if (o && o.perms) { S = blank(); for (var x in o) S[x] = o[x]; PERMS.forEach(function (p) { if (!(p.key in S.perms)) S.perms[p.key] = p.def; }); return true; }
        return false;
      });
    }).catch(function () { storeOk = !!window.indexedDB; return false; });
  }
  function eraseAll() {
    try { localStorage.removeItem(KEY); } catch (e) {}
    var done = function () { cryptoKey = null; S = blank(); msgs = {}; chat = []; decoded = null; pendingStore = null; bk = { step: null }; render(); };
    try { var r = indexedDB.deleteDatabase("cv-subs"); r.onsuccess = r.onerror = r.onblocked = done; } catch (e) { done(); }
  }
  /* ---------- Back up and move: an encrypted file the visitor keeps (no account, nothing sent) ----------
     The list is sealed with AES-GCM 256 under a key made from a 20-character recovery code (about 100 bits) with
     PBKDF2-SHA256, 600,000 rounds. The code is shown once and never stored; the file is safe to keep in iCloud Drive or
     Google Drive. A file read back in goes through cleanSub() before anything is shown. */
  var B32 = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789", BACKUP_FORMAT = "cyberview-subscription-tracker-backup", ITER = 600000;
  function newCode() { var b = crypto.getRandomValues(new Uint8Array(20)), out = ""; for (var i = 0; i < 20; i++) { out += B32[b[i] % 32]; if (i % 5 === 4 && i < 19) out += "-"; } return out; }
  function normCode(c) { return String(c || "").toUpperCase().replace(/[^A-Z0-9]/g, "").replace(/[O]/g, "0").replace(/[I]/g, "1"); }
  function codeKey(code, salt) {
    return crypto.subtle.importKey("raw", new TextEncoder().encode(normCode(code)), "PBKDF2", false, ["deriveKey"]).then(function (k) {
      return crypto.subtle.deriveKey({ name: "PBKDF2", salt: salt, iterations: ITER, hash: "SHA-256" }, k, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    });
  }
  function sealBackup(code) {
    var salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    var body = JSON.stringify({ subs: S.subs.filter(function (x) { return !x.example; }), ignored: S.ignored, learned: S.learned, perms: S.perms });
    return codeKey(code, salt).then(function (k) { return crypto.subtle.encrypt({ name: "AES-GCM", iv: iv }, k, new TextEncoder().encode(body)); }).then(function (ct) {
      return JSON.stringify({ format: BACKUP_FORMAT, v: 1, kdf: "PBKDF2-SHA256", iterations: ITER, cipher: "AES-GCM-256", made: new Date().toISOString().slice(0, 10), salt: b64(salt), iv: b64(iv), data: b64(ct) });
    });
  }
  function openBackup(text, code) {
    var box; try { box = JSON.parse(text); } catch (e) { return Promise.reject(new Error("notbackup")); }
    if (!box || box.format !== BACKUP_FORMAT || box.v !== 1 || typeof box.data !== "string") return Promise.reject(new Error("notbackup"));
    return codeKey(code, unb64(box.salt)).then(function (k) { return crypto.subtle.decrypt({ name: "AES-GCM", iv: unb64(box.iv) }, k, unb64(box.data)); })
      .then(function (pt) { return JSON.parse(new TextDecoder().decode(pt)); }, function () { throw new Error("wrongcode"); });
  }
  // every record from a file is rebuilt field by field, with limits, before it is used
  var STATUS = ["paid", "trial", "unconfirmed", "free", "cancelled"], CYCLES = ["month", "year", "week"], SOURCES = ["mail", "store", "passwords", "bill", "manual"];
  function str(v, n) { return typeof v === "string" ? v.slice(0, n) : ""; }
  function num(v, lo, hi) { return typeof v === "number" && isFinite(v) && v >= lo && v <= hi ? v : null; }
  function cleanSub(x) {
    if (!x || typeof x !== "object" || !str(x.name, 80).trim()) return null;
    var o = { id: str(x.id, 160) || "restored|" + str(x.name, 80), name: str(x.name, 80).trim(), status: STATUS.indexOf(x.status) >= 0 ? x.status : "unconfirmed",
      amount: num(x.amount, 0, 1e6), cycle: CYCLES.indexOf(x.cycle) >= 0 ? x.cycle : "month", next: num(x.next, 0, 4102444800000), source: SOURCES.indexOf(x.source) >= 0 ? x.source : "manual",
      tier: x.tier === "paid" ? "paid" : "mixed", via: ["Apple", "Google Play", "Amazon", "PayPal", "Google"].indexOf(x.via) >= 0 ? x.via : null, from: str(x.from, 120) || null,
      known: x.known === false ? false : undefined, bill: x.bill === true, kind: str(x.kind, 20) || undefined, share: num(x.share, 0, 1), rate: num(x.rate, 0, 100),
      autopay: typeof x.autopay === "boolean" ? x.autopay : null, cancel: /^https:\/\//.test(str(x.cancel, 300)) ? str(x.cancel, 300) : null, hint: str(x.hint, 300) || null,
      history: (Array.isArray(x.history) ? x.history : []).slice(-24).map(function (hh) { return hh && { t: num(hh.t, 0, 4102444800000), amount: num(hh.amount, 0, 1e6) }; }).filter(function (hh) { return hh && hh.amount != null; }),
      plain: (Array.isArray(x.plain) ? x.plain : []).slice(0, 5).map(function (t) { return str(t, 300); }).filter(Boolean),
      watch: (Array.isArray(x.watch) ? x.watch : []).slice(0, 3).map(function (t) { return str(t, 300); }).filter(Boolean),
      breakdown: (Array.isArray(x.breakdown) ? x.breakdown : []).slice(0, 6).map(function (b) { return b && { label: str(b.label, 60), amount: num(b.amount, 0, 1e6) }; }).filter(function (b) { return b && b.label && b.amount != null; }) };
    if (o.share == null) delete o.share;
    return o;
  }
  function restore(data, mode) {
    var subs = (Array.isArray(data.subs) ? data.subs : []).slice(0, 2000).map(cleanSub).filter(Boolean);
    if (mode === "replace" || S.example) { S.subs = []; S.example = false; }
    var added = 0; subs.forEach(function (x) { if (L.mergeEntry(S.subs, x) === "added") added++; });
    (Array.isArray(data.ignored) ? data.ignored : []).slice(0, 500).forEach(function (n) { n = str(n, 80); if (n && S.ignored.indexOf(n) < 0) S.ignored.push(n); });
    var ld = data.learned && typeof data.learned === "object" ? data.learned : {};
    Object.keys(ld).slice(0, 500).forEach(function (k) { var v = str(ld[k], 60); if (/^[a-z0-9.-]{3,80}$/.test(k) && v) { S.learned[k] = v; L.reg(k, v, "paid"); } });
    return { read: subs.length, added: added };
  }
  // hands the file to the phone's share sheet (Save to Files, Google Drive) where it can, otherwise saves it as a download
  function blobUrl(blob) { return URL.createObjectURL(blob); }
  function deliver(name, text) {
    var file = null; try { file = new File([text], name, { type: "application/json" }); } catch (e) {}
    if (file && navigator.canShare && navigator.share && /Mobi|Android|iPhone|iPad/i.test(navigator.userAgent) && navigator.canShare({ files: [file] }))
      return navigator.share({ files: [file], title: "Subscription tracker backup" }).then(function () { return "shared"; }, function (e) { if (e && e.name === "AbortError") return "cancelled"; return saveFile(name, text); });
    return Promise.resolve(saveFile(name, text));
  }
  function saveFile(name, text) {
    var a = document.createElement("a");
    a.href = blobUrl(new Blob([text], { type: "application/json" })); a.download = name; document.body.appendChild(a); a.click();
    setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 2000); return "saved";
  }
  function learnAll() { for (var d in (S.learned || {})) L.reg(d, S.learned[d], "paid"); }
  function addFound(e) { if ((S.ignored || []).indexOf(L.norm(e.name)) >= 0) return "ignored"; return L.mergeEntry(S.subs, e); }

  /* ---------- Example data, clearly labelled, so the first view shows what the tool does ---------- */
  function loadExample() {
    var t = now(), mk = function (name, amt, cyc, days, extra) { var o = { id: "ex|" + name, name: name, source: "store", via: "Apple", status: "paid", amount: amt, cycle: cyc, next: t + days * DAY, history: [], tier: "paid", example: true }; for (var k in (extra || {})) o[k] = extra[k]; return o; };
    S.subs = [mk("Netflix", 18.99, "month", 25, { via: null, source: "mail", from: "example", cancel: "https://www.netflix.com/cancelplan", history: [{ t: t - 66 * DAY, amount: 16.49 }, { t: t - 6 * DAY, amount: 18.99 }] }),
      mk("Spotify", 12.69, "month", 12, { via: null, cancel: "https://www.spotify.com/account/subscription/" }), mk("YouTube Premium", 13.99, "month", 4, { via: "Google" }),
      mk("Tinder Gold", 32.99, "month", 9), mk("iCloud+ 200 GB", 3.99, "month", 17), mk("Disney+", 12.99, "month", 2, { status: "trial", via: null, cancel: "https://www.disneyplus.com/account" }),
      mk("Amazon Prime", 99, "year", 75, { via: "Amazon" }), mk("Example Power Co.", 148.2, "month", 9, { via: null, bill: true, kind: "utility", source: "bill", autopay: false,
        plain: ["This is your utility bill from Example Power Co.", "You pay $148.20, due in 9 days.", "The biggest part is energy used."], breakdown: [{ label: "Energy used", amount: 121.4 }, { label: "Delivery", amount: 19.17 }, { label: "Tax", amount: 7.63 }], watch: [] })];
    S.example = true;
  }

  /* ---------- Tabs and hash routing (#list, #find, #ask, #perm) ---------- */
  var TABS = ["list", "find", "ask", "perm"];
  function tab() { var t = location.hash.slice(1); return TABS.indexOf(t) >= 0 ? t : "list"; }
  Array.prototype.forEach.call(tabs.querySelectorAll("button[data-tab]"), function (b) {
    b.addEventListener("click", function () { if (location.hash !== "#" + b.dataset.tab) history.replaceState(null, "", "#" + b.dataset.tab); render(); });
  });
  tabs.addEventListener("keydown", function (ev) {
    if (ev.key !== "ArrowRight" && ev.key !== "ArrowLeft") return;
    var i = TABS.indexOf(tab()), n = TABS[(i + (ev.key === "ArrowRight" ? 1 : TABS.length - 1)) % TABS.length];
    history.replaceState(null, "", "#" + n); render(); var b = $("st-tab-" + n); if (b) b.focus();
  });
  window.addEventListener("hashchange", function () { render(); });
  function render() {
    var t = tab();
    Array.prototype.forEach.call(tabs.querySelectorAll("button[data-tab]"), function (b) { var on = b.dataset.tab === t; b.setAttribute("aria-selected", on ? "true" : "false"); b.tabIndex = on ? 0 : -1; });
    view.setAttribute("aria-labelledby", "st-tab-" + t); view.dataset.tab = t;
    var parts = [];
    safe(function () { parts = t === "find" ? findView() : t === "ask" ? askView() : t === "perm" ? permView() : listView(); });
    view.replaceChildren.apply(view, parts.filter(Boolean));
  }
  function panel(title, cls) { var p = h("section", { cls: "apppanel" + (cls ? " " + cls : "") }); if (title) p.appendChild(h("h2", null, title)); for (var i = 2; i < arguments.length; i++) add(p, arguments[i]); return p; }
  function exampleNote() {
    if (!S.example) return null;
    return panel(null, "st-wide", h("div", { cls: "st-alert" }, h("span", { cls: "pill warn" }, "Example"), h("span", null, "This is example data so you can see how the tool works. The names are real services; the prices and dates are made up."),
      btn("Clear it and start with mine", function () { S.subs = []; S.example = false; S.open = null; save(); location.hash = "#find"; render(); }, "primary")));
  }

  /* ---------- My list ---------- */
  function listView() {
    var out = [exampleNote()], subs = S.subs, t0 = now();
    var mineN = subs.filter(function (x) { return !x.example; }).length;
    if (mineN >= 3 && (!S.lastBackup || S.changedSince)) out.push(panel(null, "st-wide", h("div", { cls: "st-alert" }, h("span", { cls: "pill warn" }, "Backup"),
      h("span", null, S.lastBackup ? "Your list has changed since your last backup." : "Your list lives only in this browser. Keep a backup so you do not lose it or to open it on another device."),
      btn("Back up now", function () { location.hash = "#perm"; bk = { step: "code", code: newCode(), saved: false }; render(); }, "primary"))));
    var paid = subs.filter(function (s) { return s.status === "paid" && !s.bill; });
    var m = paid.reduce(function (a, s) { return a + L.mine(s); }, 0);
    out.push(panel(null, "st-wide", h("p", { cls: "st-sub" }, "You are paying about"),
      h("p", { cls: "st-total" }, money(m * 12), h("small", null, " a year")),
      h("p", { cls: "st-sub" }, money(m) + " a month across " + paid.length + " confirmed subscription" + (paid.length === 1 ? "" : "s") + ". Cancel one and this number drops.")));
    if (S.lastScan) out.push(scanReport(S.lastScan));
    if (S.apple && S.apple.invoices && S.apple.invoices.length) out.push(applePanel());
    if (S.perms.notify) {
      var alerts = [];
      subs.forEach(function (s) {
        var go = function () { S.open = s.id; render(); var e = document.querySelector('[data-sub="' + CSS.escape(s.id) + '"]'); if (e) e.scrollIntoView({ block: "center" }); };
        var al = function (cls, label, text, fix) { return h("li", { cls: "st-alert" }, h("span", { cls: "pill " + cls }, label), h("span", null, text), btn(fix, go)); };
        if (s.status === "trial" && s.next) alerts.push(al("crit", "Trial", s.name + " trial ends " + when(s.next) + (s.amount != null ? ", then " + money(s.amount) + " " + per[s.cycle] : "") + ".", "Cancel before it charges"));
        var r = s.status === "paid" && L.priceRise(s); if (r) alerts.push(al("warn", "Price up", s.name + " went from " + money(r.from) + " to " + money(r.to) + ".", "Review or cancel"));
        if (s.status === "paid" && s.next && s.next - t0 <= 5 * DAY && s.next >= t0 - DAY) alerts.push(al("yes", s.bill ? "Due" : "Renews", s.name + (s.bill ? " is due " : " renews ") + when(s.next) + " for " + money(s.amount) + ".", s.bill ? "See the bill" : "Keep or cancel"));
      });
      if (alerts.length) out.push(panel("Needs attention", null, h("ul", { cls: "st-list" }, alerts)));
    }
    var dup = L.overlaps(subs);
    if (dup.length) out.push(panel("Paying twice for the same job", null, h("ul", { cls: "st-list" }, dup.map(function (d) {
      return h("li", { cls: "st-alert" }, h("span", { cls: "pill warn" }, d.label), h("span", null, d.names.join(" and ") + ". Dropping one saves at least " + money(d.save) + " a month, " + money(d.save * 12) + " a year."));
    }))));
    var byNext = function (a, b) { return (a.next || 9e15) - (b.next || 9e15); };
    var active = subs.filter(function (s) { return (s.status === "paid" || s.status === "trial") && !s.bill; }).sort(byNext);
    out.push(panel("Confirmed, by next renewal", null, active.length ? h("ul", { cls: "st-list" }, active.map(row)) : h("p", { cls: "appmsg" }, "Nothing confirmed yet. The Find tab shows where to look.")));
    var unc = subs.filter(function (s) { return s.status === "unconfirmed"; }), likely = unc.filter(function (s) { return s.tier === "paid"; }), maybe = unc.filter(function (s) { return s.tier !== "paid"; });
    if (likely.length) out.push(panel("Probably paying, price not found", null, h("p", { cls: "st-sub" }, "You have an account with these and they have no free plan. Not in the total until you confirm a price."), h("ul", { cls: "st-list" }, likely.map(row))));
    if (maybe.length) out.push(panel("Have an account, might be paying", null, h("p", { cls: "st-sub" }, "These have a free plan, so an account alone does not mean a charge."), h("ul", { cls: "st-list" }, maybe.map(row))));
    var bills = subs.filter(function (s) { return s.bill && s.status === "paid"; }).sort(byNext);
    if (bills.length) out.push(panel("Bills", null, h("p", { cls: "st-sub" }, money(bills.reduce(function (a, s) { return a + L.mine(s); }, 0)) + " a month across " + bills.length + " bill" + (bills.length === 1 ? "" : "s") + ". Kept apart from the subscription total."), h("ul", { cls: "st-list" }, bills.map(row))));
    var gone = subs.filter(function (s) { return s.status === "cancelled"; });
    if (gone.length) out.push(panel("Cancelled", null, h("p", { cls: "st-sub" }, "Saving " + money(gone.reduce(function (a, s) { return a + L.mine(s); }, 0) * 12) + " a year. Watch for one more charge: if it comes, the cancellation did not go through."), h("ul", { cls: "st-list" }, gone.map(row))));
    var free = subs.filter(function (s) { return s.status === "free"; }).length;
    if (free) out.push(panel(null, "st-wide", h("p", { cls: "st-sub" }, free + " account" + (free === 1 ? "" : "s") + " marked as free, not paying.")));
    return out;
  }
  var SRC = { mail: function (s) { return "Found in mail" + (s.from && s.from !== "example" ? " (" + s.from + ")" : ""); }, store: function (s) { return "From your " + (s.via || "store") + " list"; },
    passwords: function () { return "You have a saved login"; }, bill: function (s) { return "From a bill you pasted" + (s.kind ? " · " + L.KIND_WORDS[s.kind] : ""); }, manual: function () { return "Added by you"; } };
  function row(s) {
    var open = S.open === s.id, sh = L.share(s);
    var head = h("button", { type: "button", cls: "st-row", "aria-expanded": open ? "true" : "false", onclick: function () { S.open = open ? null : s.id; render(); } },
      h("span", null, h("b", null, s.name), h("span", { cls: "st-meta" }, (SRC[s.source] || SRC.manual)(s))),
      h("span", { cls: "st-amt" }, s.amount != null ? h("b", null, money(s.amount) + perShort[s.cycle || "month"]) : h("span", { cls: "st-meta" }, "Price unknown"),
        h("span", { cls: "st-meta" }, (s.status === "trial" && s.next ? "trial ends " + when(s.next) : s.status === "cancelled" ? "cancelled" : s.next ? (s.bill ? "due " : "renews ") + when(s.next) : "") +
          (s.amount != null && sh < 1 ? (sh === 0 ? " · someone else pays" : " · your share " + money(L.mine(s)) + "/mo") : ""))));
    var li = h("li", { "data-sub": s.id }, head);
    if (open) li.appendChild(detail(s));
    return li;
  }
  function detail(s) {
    var d = h("div", { cls: "st-detail" });
    if (s.plain && s.plain.length) {
      d.appendChild(h("b", null, "What this bill says, in plain words"));
      d.appendChild(h("ul", { cls: "st-steps" }, s.plain.map(function (t) { return h("li", null, t); })));
      if (s.breakdown && s.breakdown.length) d.appendChild(h("div", null, h("b", null, "Where the money goes"), h("ul", { cls: "st-steps" }, s.breakdown.map(function (b) { return h("li", null, b.label + ": " + money(b.amount)); }))));
      if (s.rate != null) d.appendChild(h("p", null, "Interest rate: " + s.rate + "%"));
      if (s.autopay != null) d.appendChild(h("p", { cls: "st-meta" }, s.autopay ? "Paid automatically." : "Not on automatic payment as far as the bill says. Check you pay it yourself."));
      if (s.watch && s.watch.length) d.appendChild(h("div", null, h("b", null, "Worth noticing"), h("ul", { cls: "st-steps" }, s.watch.map(function (t) { return h("li", null, t); }))));
    }
    if (s.history && s.history.length > 1) d.appendChild(h("p", { cls: "st-meta" }, "Price history: " + s.history.map(function (x) { return money(x.amount); }).join(" → ")));
    if (s.status === "cancelled") { d.appendChild(btn("I am still being charged", function () { s.status = "paid"; save(); render(); })); return d; }
    if (s.known === false) {
      var nm = h("input", { type: "text", id: "teach-" + s.id, maxlength: "60", placeholder: "What is this? For example, my gym", "aria-label": "Name for " + s.name });
      d.appendChild(h("p", { cls: "st-meta" }, "The tool does not know this sender yet. Name it once and it is recognized from now on, in this browser."));
      d.appendChild(h("div", { cls: "st-field appform" }, nm, btn("Name it", function () { var v = nm.value.trim(); if (!v) return; S.learned[s.name] = v; L.reg(s.name, v, "paid"); s.name = v; s.known = true; s.tier = "paid"; S.open = null; save(); render(); }, "primary")));
    }
    d.appendChild(h("b", null, s.bill ? "How to stop it" : "How to cancel"));
    d.appendChild(h("ol", { cls: "st-steps" }, L.cancelSteps(s).map(function (t) { return h("li", null, t); })));
    var cat = s.cancel || (L.catalogFor(s.name) || {}).cancel;
    if (cat && !s.via) d.appendChild(h("p", null, link(cat, "Open " + s.name + "'s cancel page")));
    else if (s.hint) d.appendChild(h("p", { cls: "st-meta" }, s.hint));
    var amt = h("input", { type: "number", step: "0.01", min: "0", id: "amt-" + s.id, value: s.amount != null ? s.amount : "", placeholder: "Price", "aria-label": "Price for " + s.name });
    var cyc = h("select", { id: "cyc-" + s.id, "aria-label": "How often" }, ["month", "year", "week"].map(function (c) { return h("option", { value: c, selected: (s.cycle || "month") === c }, "per " + c); }));
    d.appendChild(h("div", { cls: "st-field appform" }, amt, cyc, btn(s.status === "unconfirmed" ? "I pay this" : "Correct it", function () {
      var v = parseFloat(amt.value); if (!(v >= 0)) return;
      if (s.amount != null && Math.abs(v - s.amount) > 0.005) s.history = (s.history && s.history.length ? s.history : [{ t: now() - DAY, amount: s.amount }]).concat({ t: now(), amount: v });
      s.amount = v; s.cycle = cyc.value; if (s.status === "unconfirmed") { s.status = "paid"; s.next = s.next || now() + 30 * DAY; } save(); render();
    }, "primary")));
    if (s.amount != null) {
      var shs = h("select", { id: "sh-" + s.id, "aria-label": "Who pays for " + s.name, onchange: function (e) { s.share = parseFloat(e.target.value); save(); render(); } },
        [[1, "I pay all of it"], [0.5, "Split 2 ways"], [1 / 3, "Split 3 ways"], [0.25, "Split 4 ways"], [0, "Someone else pays"]].map(function (o) { return h("option", { value: o[0], selected: Math.abs(L.share(s) - o[0]) < 0.01 }, o[1]); }));
      d.appendChild(h("div", { cls: "st-field appform" }, h("span", { cls: "st-meta" }, "Shared plan?"), shs));
    }
    d.appendChild(h("div", { cls: "appactions" },
      s.status === "unconfirmed" ? btn("Free account, not paying", function () { s.status = "free"; S.open = null; save(); render(); }) : null,
      (s.status === "paid" || s.status === "trial") ? btn("I cancelled it", function () { s.status = "cancelled"; S.open = null; save(); render(); }) : null,
      btn("Not mine, do not show again", function () { S.ignored.push(L.norm(s.name)); S.subs = S.subs.filter(function (x) { return x !== s; }); S.open = null; save(); render(); }, "warn")));
    return d;
  }

  /* ---------- Find ---------- */
  var STORES = [
    { id: "apple", via: "Apple", title: "Apple", how: "On your iPhone: Settings, tap your name, Subscriptions. Take a screenshot, open it, press and hold the text, Select All, Copy, then paste it below. Covers the small Apple charges that never send an email." },
    { id: "gplay", via: "Google Play", title: "Google Play", how: "Google Play app: your profile picture, Payments and subscriptions, Subscriptions. Copy the text (a screenshot, then Google Lens or Copy text) and paste it below." },
    { id: "amazon", via: "Amazon", title: "Amazon", how: "Amazon: Account, Memberships and subscriptions. Select the page text, copy and paste it below. Covers Prime and channels added through Prime Video." },
    { id: "paypal", via: "PayPal", title: "PayPal", how: "PayPal: Settings, Payments, Automatic payments. Copy the list and paste it below: every merchant allowed to charge your PayPal." },
    { id: "google", via: "Google", title: "Google account", how: "Your Google account: Payments and subscriptions, Subscriptions. Copy and paste the list below. Covers YouTube Premium and Google One." }];
  function off(key) { return S.perms[key] ? null : h("p", { cls: "appmsg bad" }, "Turned off on the Permissions tab."); }
  function findView() {
    var out = [exampleNote()];
    out.push(panel(null, "st-wide", h("p", { cls: "st-sub" }, "No company keeps one list of everything you pay for, so the tool builds it from the places that each hold part of it. Every source is optional, read in this browser and never sent anywhere.")));
    out.push(scannerPanel());

    // 1. store lists
    var pick = h("select", { id: "stStoreWhich", "aria-label": "Which list" }, STORES.map(function (s) { return h("option", { value: s.id, selected: (pendingStore || "apple") === s.id }, s.title); }));
    var how = h("p", { cls: "st-meta", id: "stStoreHow" }, STORES.filter(function (s) { return s.id === (pendingStore || "apple"); })[0].how);
    pick.addEventListener("change", function () { pendingStore = pick.value; how.textContent = STORES.filter(function (s) { return s.id === pick.value; })[0].how; });
    var ta = h("textarea", { id: "stStoreText", rows: "6", placeholder: "Tinder Gold\nRenews December 24\n$32.99/month\niCloud+ 200 GB\nRenews January 3\n$3.99/month", "aria-label": "Pasted subscriptions list" });
    out.push(panel("1. The lists each company keeps", null, off("store"), S.perms.store ? h("div", { cls: "appform" }, h("label", { for: "stStoreWhich" }, "Which list"), pick, how, ta,
      h("div", { cls: "appactions" }, btn("Add these to my list", function () { readStore(pick.value, ta.value); }, "primary"))) : null, msg("store")));

    // 2. saved passwords
    var pw = h("input", { type: "file", id: "stPwFile", accept: ".csv,text/csv", "aria-label": "Saved-passwords export (CSV)", onchange: function (e) { readPasswords(e.target.files[0]); e.target.value = ""; } });
    out.push(panel("2. Every account you have a login for", null,
      h("p", null, "Your browser or password manager has a login for nearly every account you have made. Export it as a CSV file (Chrome: Google Password Manager, Settings, Export passwords. iPhone or Mac: the Passwords app, File, Export. 1Password or Bitwarden: Export, CSV) and choose it here."),
      h("p", { cls: "st-meta" }, "Only the site column is read; nothing else in the file is looked at, kept or sent. The export holds your passwords in plain text, so delete it once you are done."),
      S.perms.passwords ? h("div", { cls: "appform" }, pw) : h("div", { cls: "appactions" }, btn("Allow reading site names from an export", function () { S.perms.passwords = true; save(); render(); }, "primary")), msg("passwords")));

    // 3. mail
    var mail = h("input", { type: "file", id: "stMailFile", accept: ".mbox,.eml,message/rfc822,application/mbox", multiple: true, "aria-label": "Exported mail (.mbox or .eml)", onchange: function (e) { readMail(e.target.files); e.target.value = ""; } });
    var scans = Object.keys(S.sources).filter(function (k) { return k.indexOf("mail:") === 0; }).map(function (k) { return walk(S.sources[k]); });
    out.push(panel("3. Your email", null,
      h("p", null, "Export your mail and choose the file here: Gmail through Google Takeout (Mail, .mbox), Outlook, Apple Mail or Thunderbird (.mbox or saved .eml messages). It is read in this browser, never uploaded."),
      h("p", { cls: "st-meta" }, "Bank and card mail is skipped without being opened, card numbers are removed before anything is read, and only billing emails are opened. The CyberView Scanner (Scan automatically, above) reads Gmail for you without an export."),
      off("headers"), S.perms.headers ? h("div", { cls: "appform" }, mail) : null, msg("mail"), scans));

    // 4. charges
    var lines = h("textarea", { id: "stLines", rows: "4", placeholder: "APPLE.COM/BILL 4.51\nAPPLE.COM/BILL 1.46\nAMZN PRIME 11.29", "aria-label": "Statement lines" });
    out.push(panel("4. Charges you cannot place", null,
      h("p", null, "Type the lines you do not recognize from a statement, one per line, with the amount. Each is matched to your list, allowing for sales tax and for two charges billed together. Leave out card and account numbers; any that appear are removed first."),
      off("lookup"), S.perms.lookup ? h("div", { cls: "appform" }, lines, h("div", { cls: "appactions" }, btn("Explain these charges", function () { decoded = L.decodeCharges(lines.value, S.subs, S.apple && S.apple.invoices); render(); }, "primary"))) : null,
      decoded && decoded.length ? h("ul", { cls: "st-list" }, decoded.map(function (r) {
        var tag = r.kind === "exact" || r.kind === "tax" ? ["yes", "Matched"] : r.kind === "sum" ? ["yes", "Combined"] : r.kind === "likely" ? ["warn", "Likely"] : r.biller ? ["warn", "Not placed"] : ["crit", "Unknown"];
        return h("li", { cls: "st-alert" }, h("span", { cls: "pill " + tag[0] }, tag[1]), h("span", null, h("b", null, r.line), h("span", { cls: "st-meta" }, (r.biller ? r.biller + ". " : "Not in the built-in list. ") + (r.note || ""))));
      })) : null,
      h("p", { cls: "st-meta" }, "A service the tool should know? ", link("https://github.com/CyberViewTools/CyberView/issues/new?labels=tracker-service&title=Subscription%20tracker%3A%20add%20a%20service", "Report a service we missed"), ". It opens GitHub; nothing is sent unless you submit it there yourself.")));

    // 5. bills
    var bn = h("input", { type: "text", id: "stBillName", maxlength: "80", placeholder: "Who the bill is from (optional)", "aria-label": "Who the bill is from" });
    var bt = h("textarea", { id: "stBillText", rows: "6", placeholder: "Paste the text of a bill or statement: rent, mortgage, power, insurance, phone", "aria-label": "Bill text" });
    out.push(panel("5. Any other bill", null,
      h("p", null, "Rent, mortgage, power, insurance, phone: paste the text of the bill (on a phone, copy it from a screenshot or the PDF). The tool explains it in plain words and starts tracking it. Paste next month's and it shows what changed."),
      off("bills"), S.perms.bills ? h("div", { cls: "appform" }, bn, bt, h("div", { cls: "appactions" }, btn("Explain and track this bill", function () { readBill(bt.value, bn.value); }, "primary"))) : null, msg("bill")));
    out.push(panel(null, "st-wide", h("div", { cls: "appactions" }, btn("Add something by hand", function () { addManual(); }))));
    return out;
  }
  function msg(k) { return msgs[k] ? h("p", { cls: "appmsg" + (msgs[k].bad ? " bad" : " good"), "aria-live": "polite" }, msgs[k].text) : null; }
  function say(k, text, bad) { msgs[k] = { text: text, bad: !!bad }; }
  function tally(r) { return [r.added && r.added + " new", r.priced && r.priced + " price" + (r.priced === 1 ? "" : "s") + " filled in", r.known && r.known + " already listed"].filter(Boolean).join(", ") || "nothing new"; }
  function count(results) { var c = { added: 0, priced: 0, known: 0 }; results.forEach(function (r) { if (c[r] != null) c[r]++; }); return c; }
  function clearExample() { if (S.example) { S.subs = S.subs.filter(function (s) { return !s.example; }); S.example = false; } }

  function readStore(which, text) {
    var st = STORES.filter(function (s) { return s.id === which; })[0], items = L.parseStoreText(text, now());
    if (!items.length) { say("store", "No subscriptions were found in that text. Paste the whole screen, including the prices.", true); render(); return; }
    clearExample();
    var res = items.map(function (it) {
      var status = it.trial ? "trial" : it.amount != null ? "paid" : "unconfirmed", cat = L.catalogFor(it.name);
      return addFound({ id: st.id + "|" + it.name, name: it.name, source: "store", via: st.via, tier: "paid", status: status, amount: it.amount, cycle: it.cycle || "month",
        next: it.next || (it.amount != null ? now() + 30 * DAY : null), history: [], cancel: cat ? cat.cancel : null });
    });
    S.sources["store:" + st.id] = { at: now(), n: items.length };
    say("store", "Read " + items.length + " from your " + st.title + " list (" + items.map(function (i) { return i.name; }).join(", ").slice(0, 200) + "): " + tally(count(res)) + ". The text you pasted was not kept.");
    var ta = $("stStoreText"); if (ta) ta.value = "";
    save(); render();
  }
  function readPasswords(file) {
    if (!file || !S.perms.passwords) return;
    if (file.size > 20 * 1024 * 1024) { say("passwords", "That file is larger than any password export.", true); render(); return; }
    var fr = new FileReader();
    fr.onload = function () {
      var res = L.sitesFromPasswordExport(String(fr.result || ""));
      if (res.error) { say("passwords", res.error === "empty" ? "That file has no rows." : "That file has no site or web address column, so nothing was read.", true); render(); return; }
      clearExample();
      var r = res.found.map(function (m) { return addFound({ id: "pw|" + m.name, name: m.name, source: "passwords", tier: m.tier, status: "unconfirmed", amount: null, cycle: "month", next: null, history: [], cancel: m.cancel || null, hint: m.hint || null }); });
      S.sources.passwords = { at: now(), n: res.logins };
      say("passwords", "Here is what was looked at: the site name on each of " + res.logins + " saved logins. The other " + res.ignoredCols + " column" + (res.ignoredCols === 1 ? "" : "s") + ", passwords included, were not read. " + res.found.length + " match a subscription service: " + tally(count(r)) + ". Nothing from the file was kept. Delete the export now.");
      save(); render();
    };
    fr.onerror = function () { say("passwords", "That file could not be read.", true); render(); };
    fr.readAsText(file);
  }
  // Mail is read in 8 MB slices so a large Takeout export does not freeze the page; each message is kept only until scanned.
  function readMail(files) {
    if (!files || !files.length || busy || !S.perms.headers) return;
    busy = true; clearExample();
    var list = Array.prototype.slice.call(files), all = [], label = list.length === 1 ? list[0].name : list.length + " files";
    say("mail", "Reading " + label + "…"); render();
    var next = function (i) {
      if (i >= list.length) return done();
      var f = list[i], isMbox = !/\.eml$/i.test(f.name), pos = 0, carry = "", CH = 8 * 1024 * 1024;
      if (!isMbox) return f.text().then(function (t) { all.push(L.parseMessage(t.slice(0, 400000))); next(i + 1); }, function () { next(i + 1); });
      var step = function () {
        if (pos >= f.size) { if (carry.trim()) L.splitMbox(carry).forEach(function (m) { all.push(L.parseMessage(m.slice(0, 400000))); }); return next(i + 1); }
        f.slice(pos, pos + CH).text().then(function (t) {
          pos += CH; var text = carry + t, cut = text.lastIndexOf("\nFrom ");
          if (cut <= 0 && pos < f.size) { carry = text; return step(); }
          var ready = pos < f.size ? text.slice(0, cut) : text; carry = pos < f.size ? text.slice(cut + 1) : "";
          L.splitMbox(ready).forEach(function (m) { all.push(L.parseMessage(m.slice(0, 400000))); });
          say("mail", "Reading " + label + ": " + Math.min(100, Math.round(pos / f.size * 100)) + "%, " + all.length + " messages so far…"); render();
          setTimeout(step, 0);
        }, function () { next(i + 1); });
      };
      step();
    };
    var done = function () {
      var res = L.scanMessages(all, label, S.perms, now()); all = null;
      if (res.denied) { say("mail", "Not read: reading senders and subjects is turned off on the Permissions tab.", true); busy = false; render(); return; }
      S.subs = S.subs.filter(function (s) { return !(s.source === "mail" && s.from === label); });
      var r = res.subs.map(addFound);
      S.sources["mail:" + label] = { at: now(), label: label, report: { examined: res.report.examined, blockedBank: res.report.blockedBank, bodiesRead: res.report.bodiesRead, redactions: res.report.redactions, accounts: res.report.accounts }, trace: res.report.trace.slice(0, 120) };
      say("mail", "Done: " + res.report.examined + " messages looked at, " + res.report.accounts + " services found, " + tally(count(r)) + ". The mail itself was not kept.");
      busy = false; save(); render();
    };
    next(0);
  }
  // The scan walkthrough: what was looked at, message by message, and what was done with each.
  function walk(src) {
    var r = src.report || {}, say2 = { bank: "Bank or card mail. Skipped without opening.", sender: "Noted who sent it. Not opened.", held: "Looks like a bill, but opening it is turned off. Not opened.", opened: "Opened to read the price and renewal date." };
    return h("details", { open: true, cls: "st-walk" }, h("summary", null, "Here is everything the scan of " + src.label + " looked at"),
      h("ul", { cls: "st-steps" }, h("li", null, r.examined + " messages examined"), h("li", null, r.blockedBank + " bank or card messages skipped unread"), h("li", null, r.bodiesRead + " billing emails opened"), h("li", null, r.redactions + " card details removed before reading"), h("li", null, r.accounts + " services found")),
      (src.trace || []).length ? h("ol", { cls: "st-steps" }, src.trace.map(function (t) { return h("li", null, h("b", null, t.who || "unknown sender"), t.subject ? " · " + t.subject : "", h("span", { cls: "st-meta" }, say2[t.did] + (t.removed ? " " + t.removed + " card detail" + (t.removed === 1 ? " was" : "s were") + " removed first." : ""))); })) : null,
      h("p", { cls: "st-meta" }, "Nothing else was looked at, and no message was kept."));
  }
  function readBill(text, name) {
    if (!S.perms.bills || !String(text || "").trim()) return;
    var b = L.parseBill(text, now(), String(name || "").trim());
    if (!b.biller) b.biller = "Bill " + (S.subs.filter(function (s) { return s.bill; }).length + 1);
    if (b.amount == null) { say("bill", "No amount was found in that text. Paste the part of the bill that shows the total.", true); render(); return; }
    clearExample();
    var hit = null; S.subs.forEach(function (s) { if (s.bill && L.sameName(s.name, b.biller)) hit = s; });
    var fresh = { kind: b.kind, cycle: b.cycle, next: b.due || now() + 30 * DAY, plain: b.plain, watch: b.watch, breakdown: b.breakdown, rate: b.rate, autopay: b.autopay };
    var note;
    if (hit) {
      note = b.biller + " updated.";
      if (hit.amount != null && Math.abs(b.amount - hit.amount) >= 0.01) { hit.history = (hit.history && hit.history.length ? hit.history : [{ t: now() - DAY, amount: hit.amount }]).concat({ t: now(), amount: b.amount }); note = b.biller + " changed from " + money(hit.amount) + " to " + money(b.amount) + "."; }
      for (var k in fresh) hit[k] = fresh[k]; hit.amount = b.amount; hit.status = "paid"; S.open = hit.id;
    } else {
      var e = { id: "bill|" + b.biller, name: b.biller, source: "bill", bill: true, tier: "paid", status: "paid", amount: b.amount, history: [] };
      for (var k2 in fresh) e[k2] = fresh[k2]; S.subs.push(e); S.open = e.id;
      note = b.biller + " added to your bills at " + money(b.amount) + " " + per[b.cycle] + ". Open it on My list to see it explained.";
    }
    say("bill", "Read here: the amounts, dates and what the charges are for. Account and card numbers were ignored. " + note + " The text you pasted was not kept.");
    var bt = $("stBillText"); if (bt) bt.value = "";
    save(); render();
  }
  function addManual() {
    clearExample();
    var e = { id: "manual|" + now(), name: "New subscription", source: "manual", tier: "paid", status: "unconfirmed", amount: null, cycle: "month", next: null, history: [] };
    S.subs.push(e); S.open = e.id; save(); location.hash = "#list"; render();
  }

  /* ---------- Ask (rule-based, nothing sent) ---------- */
  function askView() {
    var out = [panel("Ask about your list", null, h("p", { cls: "st-sub" }, "Answers come from your list, worked out here in your browser by fixed rules. No AI model, and nothing you type is sent or kept."))];
    var log = h("div", { cls: "st-chat", "aria-live": "polite" }, chat.map(function (m) { return h("div", { cls: "st-msg " + (m.you ? "you" : "st-bot") }, m.text); }));
    var q = h("input", { type: "text", id: "stAsk", maxlength: "300", placeholder: "What renews this week?", "aria-label": "Your question" });
    var send = function (text) { text = String(text || "").trim(); if (!text) return; chat.push({ you: true, text: text }); chat.push({ text: L.answer(text, S.subs, now()) }); if (chat.length > 40) chat = chat.slice(-40); render(); var i = $("stAsk"); if (i) i.focus(); };
    out.push(panel(null, null, chat.length ? log : h("div", { cls: "appactions" }, ["What renews in the next 7 days?", "What should I cancel to save the most?", "Am I paying twice for anything?", "How much do I spend a year?"].map(function (t) { return btn(t, function () { send(t); }); })),
      h("form", { cls: "st-field appform", onsubmit: function (e) { e.preventDefault(); send(q.value); } }, q, h("button", { type: "submit", cls: "btn primary" }, "Ask")),
      chat.length ? h("div", { cls: "appactions" }, btn("Clear", function () { chat = []; render(); })) : null));
    return out;
  }

  var bk = { step: null, code: null, saved: false, file: null, text: null, msg: null, bad: false };
  function backupPanel() {
    var n = S.subs.filter(function (x) { return !x.example; }).length, last = S.lastBackup;
    var p = panel("Back up and move to another device", "st-wide", h("p", null, "No account is needed. A backup is one encrypted file that you keep: save it to iCloud Drive, Google Drive or anywhere you like, and open it on any device to bring your list back. It can only be opened with the recovery code shown when you make it; CyberView never sees the file or the code."),
      h("p", { cls: "st-meta", id: "stBackupState" }, n ? (last ? "Last backup " + L.dayName(last) + (S.changedSince ? ". Your list has changed since then." : ". Up to date.") : "Not backed up yet. " + n + " item" + (n === 1 ? "" : "s") + " would be lost if this browser's data were cleared.") : "Your list is empty, so there is nothing to back up yet."));
    var row = h("div", { cls: "appactions" });
    if (bk.step === "code") {
      p.appendChild(h("p", null, "Your recovery code. Write it down or keep it in your password manager. It is not stored anywhere, and without it the backup cannot be opened by anyone."));
      p.appendChild(h("p", { cls: "st-code", id: "stCode" }, bk.code));
      var copy = btn("Copy the code", function () { var done = function () { copy.textContent = "Copied"; }; try { navigator.clipboard.writeText(bk.code).then(done, function () { selectCode(); }); } catch (e) { selectCode(); } });
      var ok = h("input", { type: "checkbox", id: "stCodeSaved", onchange: function (e) { bk.saved = e.target.checked; save2.disabled = !bk.saved; } });
      var save2 = btn("Save the backup file", function () {
        save2.disabled = true;
        sealBackup(bk.code).then(function (text) { return deliver("cyberview-subscriptions-" + new Date().toISOString().slice(0, 10) + ".json", text); }).then(function (how) {
          if (how === "cancelled") { save2.disabled = false; return; }
          S.lastBackup = now(); S.changedSince = false; save.quiet = true; bk = { step: null, msg: (how === "shared" ? "Backup handed to your phone. Choose Save to Files or Drive if you have not." : "Backup saved to your downloads. Move it to iCloud Drive or Google Drive to keep it safe.") + " Keep your recovery code with it.", bad: false }; save(); save.quiet = false; render();
        }, function () { bk.msg = "The backup could not be made in this browser."; bk.bad = true; render(); });
      }, "primary");
      save2.disabled = !bk.saved;
      p.appendChild(h("label", { cls: "appcheck", for: "stCodeSaved" }, ok, "I have kept this code somewhere safe"));
      row.appendChild(copy); row.appendChild(save2); row.appendChild(btn("Cancel", function () { bk = { step: null }; render(); }));
    } else if (bk.step === "open") {
      var codeIn = h("input", { type: "text", id: "stRestoreCode", autocomplete: "off", spellcheck: "false", placeholder: "XXXXX-XXXXX-XXXXX-XXXXX", "aria-label": "Recovery code" });
      p.appendChild(h("p", null, "Backup file: " + bk.file + ". Type the recovery code that was shown when it was made."));
      p.appendChild(h("div", { cls: "st-field appform" }, codeIn));
      var go = function (mode) {
        openBackup(bk.text, codeIn.value).then(function (data) {
          var r = restore(data, mode); bk = { step: null, msg: "Restored " + r.read + " item" + (r.read === 1 ? "" : "s") + (mode === "add" ? " (" + r.added + " new to this list)" : "") + " from the backup. The backup file is unchanged.", bad: false };
          S.lastBackup = now(); S.changedSince = false; save.quiet = true; save(); save.quiet = false; render();
        }, function (e) { bk.msg = e && e.message === "wrongcode" ? "That code does not open this backup. Check it and try again." : "That file is not a Subscription tracker backup."; bk.bad = true; render(); var c = $("stRestoreCode"); if (c) c.value = codeIn.value; });
      };
      var hasList = S.subs.some(function (x) { return !x.example; });
      if (hasList) { row.appendChild(btn("Replace my list with the backup", function () { go("replace"); }, "primary")); row.appendChild(btn("Add the backup to my list", function () { go("add"); })); }
      else row.appendChild(btn("Restore my list", function () { go("replace"); }, "primary"));
      row.appendChild(btn("Cancel", function () { bk = { step: null }; render(); }));
    } else {
      var pick = h("input", { type: "file", id: "stRestoreFile", accept: ".json,application/json", hidden: true, onchange: function (e) {
        var f = e.target.files && e.target.files[0]; e.target.value = ""; if (!f) return;
        if (f.size > 5 * 1024 * 1024) { bk = { step: null, msg: "That file is too large to be a backup.", bad: true }; render(); return; }
        f.text().then(function (t) { bk = { step: "open", file: f.name, text: t }; render(); var c = $("stRestoreCode"); if (c) c.focus(); });
      } });
      if (n) row.appendChild(btn("Make a backup", function () { if (!(window.crypto && crypto.subtle)) { bk = { msg: "This browser cannot make an encrypted backup.", bad: true }; render(); return; } bk = { step: "code", code: newCode(), saved: false }; render(); }, "primary"));
      row.appendChild(pick); row.appendChild(btn("Open a backup", function () { pick.click(); }));
    }
    p.appendChild(row);
    if (bk.msg) p.appendChild(h("p", { cls: "appmsg" + (bk.bad ? " bad" : " good"), "aria-live": "polite" }, bk.msg));
    return p;
  }
  function selectCode() { var e = $("stCode"); if (!e) return; var r = document.createRange(); r.selectNodeContents(e); var sel = window.getSelection(); sel.removeAllRanges(); sel.addRange(r); }
  /* ---------- The CyberView Scanner (browser extension, extension/ in the repository) ----------
     The extension reads Apple and Gmail in the visitor's own signed-in browser and hands its result to this page once,
     through window.postMessage from its content script on this page only. Everything in it is treated as untrusted:
     every field is cut to a fixed length and parsed by the same rules as pasted text; nothing is stored but the
     resulting list (encrypted, as always), the Apple receipts (date, total, item names and prices) and the scan report. */
  var booted = false, wantReady = false;
  function scannerHere() { return document.documentElement.getAttribute("data-cv-scanner"); }
  function askScanner() { if (!booted) { wantReady = true; return; } window.postMessage({ cvPage: "ready" }, location.origin); }
  window.addEventListener("message", function (e) {
    if (e.source !== window || e.origin !== location.origin || !e.data || e.data.cvScanner !== 1) return;
    if (e.data.hello) { askScanner(); return; }
    if (e.data.pkg) safe(function () { importScan(e.data.pkg); });
  });
  function day(t) { return new Date(t).toDateString().slice(4); }
  var SCAN_WORDS = { ok: "Read", empty: "Read, nothing found", signin: "Not read: you were not signed in. Sign in in the tab the Scanner opened, then scan again", off: "Not read: turned off in the Scanner" };
  function importScan(pkg) {
    if (!pkg || typeof pkg !== "object" || pkg.v !== 1 || !pkg.sources || typeof pkg.sources !== "object") return;
    var t0 = now(), src = pkg.sources, report = { at: t0, parts: [] };
    var status = function (x) { return x && ["ok", "empty", "signin", "off"].indexOf(x.status) >= 0 ? x.status : "empty"; };
    if (!S.perms.scanner) { report.parts.push({ title: "Scan", text: "Not taken in: scans from the Scanner are turned off on the Permissions tab." }); S.lastScan = report; save(); render(); return; }
    clearExample();
    var a = src.apple_subs;
    if (a && typeof a === "object") {
      if (status(a) === "ok") {
        var items = L.parseStoreText(str(a.text, 60000), t0).slice(0, 200), r1 = items.map(function (it) {
          var cat = L.catalogFor(it.name);
          return addFound({ id: "apple|" + it.name, name: it.name, source: "store", via: "Apple", tier: "paid", status: it.trial ? "trial" : it.amount != null ? "paid" : "unconfirmed", amount: it.amount, cycle: it.cycle || "month",
            next: it.next || (it.amount != null ? t0 + 30 * DAY : null), history: [], cancel: cat ? cat.cancel : null });
        });
        S.sources["store:apple"] = { at: t0, n: items.length };
        report.parts.push({ title: "Apple subscriptions", text: "Read the subscriptions list on your Apple account: " + items.length + " found" + (items.length ? " (" + items.map(function (i) { return i.name; }).join(", ").slice(0, 160) + ")" : "") + ", " + tally(count(r1)) + "." });
      } else report.parts.push({ title: "Apple subscriptions", text: SCAN_WORDS[status(a)] + "." });
    }
    var hh = src.apple_history;
    if (hh && typeof hh === "object") {
      if (status(hh) === "ok") {
        var inv = L.parseApplePurchases(str(hh.text, 120000), t0).slice(0, 300).map(function (v) {
          return { t: num(v.t, 0, 4102444800000) || t0, total: num(v.total, 0, 1e5) || 0, items: v.items.slice(0, 20).map(function (x) { return { name: str(x.name, 90), amount: num(x.amount, 0, 1e5) || 0 }; }) };
        });
        S.apple = { at: t0, invoices: inv };
        var renew = L.appleRenewals(inv), r2 = renew.map(function (x) {
          return addFound({ id: "apple|" + x.name, name: x.name, source: "store", via: "Apple", tier: "paid", status: "paid", amount: x.amount, cycle: x.cycle, next: L.rollForward(x.last, x.cycle, t0), history: [], cancel: null });
        });
        var small = inv.filter(function (v) { return v.total > 0 && v.total < 5; }).length;
        report.parts.push({ title: "Apple purchase history", text: "Read " + inv.length + " Apple receipts. " + renew.length + (renew.length === 1 ? " renews" : " renew") + " on a schedule (" + tally(count(r2)) + "); " + small + " were under " + money(5) + ". Each receipt's total is the amount on your card; see Your Apple charges below." });
      } else report.parts.push({ title: "Apple purchase history", text: SCAN_WORDS[status(hh)] + "." });
    }
    var g = src.gmail;
    if (g && typeof g === "object") {
      if (status(g) === "ok" && S.perms.headers) {
        var mail = (Array.isArray(g.messages) ? g.messages : []).slice(0, 300).map(function (m) { return m && typeof m === "object" ? { from: str(m.from, 300), subject: str(m.subject, 200), t: num(m.t, 0, 4102444800000), body: str(m.body, 400) } : null; }).filter(Boolean);
        var res = L.scanMessages(mail, "Gmail", S.perms, t0), skipped = num(g.skippedBank, 0, 100000) || 0;
        S.subs = S.subs.filter(function (x) { return !(x.source === "mail" && x.from === "Gmail"); });
        var r3 = res.subs.map(addFound);
        S.sources["mail:Gmail"] = { at: t0, label: "Gmail (read by the Scanner)", report: { examined: res.report.examined + skipped, blockedBank: res.report.blockedBank + skipped, bodiesRead: res.report.bodiesRead, redactions: res.report.redactions, accounts: res.report.accounts }, trace: res.report.trace.slice(0, 120) };
        report.parts.push({ title: "Gmail", text: "Searched your inbox for receipts and renewals: " + (res.report.examined + skipped) + " results, " + (res.report.blockedBank + skipped) + " bank or card message" + ((res.report.blockedBank + skipped) === 1 ? "" : "s") + " skipped, no email opened. " + res.report.accounts + " services found, " + tally(count(r3)) + "." });
      } else report.parts.push({ title: "Gmail", text: status(g) === "ok" ? "Not taken in: reading senders and subjects is turned off on the Permissions tab." : SCAN_WORDS[status(g)] + "." });
    }
    S.lastScan = report; save(); history.replaceState(null, "", "#list"); render();
  }
  function scanReport(rep) {
    return panel("What the Scanner read on " + day(rep.at), "st-wide", h("ul", { cls: "st-steps" }, (rep.parts || []).slice(0, 6).map(function (x) { return h("li", null, h("b", null, str(x.title, 40) + ": "), str(x.text, 400)); })),
      h("p", { cls: "st-meta" }, "The pages it read were not kept. Only your list and the Apple receipts it found are saved, encrypted in this browser."),
      h("div", { cls: "appactions" }, btn("Dismiss", function () { S.lastScan = null; save(); render(); })));
  }
  function scannerPanel() {
    var here = scannerHere();
    return panel("Scan automatically", "st-wide",
      h("p", null, here ? "The CyberView Scanner is installed. Click its icon in your browser's toolbar, say yes to the places it may read, and press Scan now. What it finds is added here by itself."
        : "The CyberView Scanner is a browser extension that reads your Apple subscriptions, your Apple purchase history and your Gmail receipts, in your own signed-in browser, and fills this list for you. You type nothing, and nothing is sent to CyberView or anyone else."),
      here ? null : h("p", { cls: "st-meta" }, "Coming soon to the Chrome Web Store and Firefox Add-ons. Until then, use the sources below."));
  }
  function applePanel() {
    return panel("Your Apple charges", null, h("p", { cls: "st-sub" }, "Each line is one charge on your card (APPLE.COM/BILL) and what it was for."),
      h("ul", { cls: "st-list" }, S.apple.invoices.slice(0, 8).map(function (v) {
        return h("li", { cls: "st-alert" }, h("span", { cls: "pill" + (v.total < 5 ? " warn" : "") }, money(v.total)), h("span", null, h("b", null, day(v.t)), h("span", { cls: "st-meta" }, " " + v.items.map(function (x) { return x.name + " " + money(x.amount); }).join(", "))));
      })));
  }

  /* ---------- Permissions ---------- */
  function permView() {
    var yn = function (p) {
      var set = function (v) { S.perms[p.key] = v; save(); render(); };
      return h("span", { cls: "st-yn", role: "group", "aria-label": p.label }, h("button", { type: "button", cls: "yes", "aria-pressed": S.perms[p.key] ? "true" : "false", onclick: function () { set(true); } }, "Yes"),
        h("button", { type: "button", cls: "no", "aria-pressed": S.perms[p.key] ? "false" : "true", onclick: function () { set(false); } }, "No"));
    };
    var erase = h("div", { cls: "appactions" }, btn("Erase everything", function () {
      erase.replaceChildren(h("span", { cls: "st-meta" }, "This deletes your list and its key from this browser. It cannot be undone."), btn("Erase it", function () { eraseAll(); }, "warn"), btn("Keep it", function () { render(); }));
    }, "warn"));
    return [
      panel("What you allow", null, h("p", { cls: "st-sub" }, "Each answer changes what the tool does, and you can change it at any time."), h("div", { cls: "st-list" }, PERMS.map(function (p) { return h("div", { cls: "st-perm" }, h("div", null, h("b", null, p.label), h("p", null, p.why)), yn(p)); }))),
      panel("What the tool never does", null, h("p", { cls: "st-sub" }, "These are fixed. No setting turns them on."), h("div", { cls: "st-list" }, NEVER.map(function (n) { return h("div", { cls: "st-perm" }, h("div", null, n), h("span", { cls: "st-never" }, "Never")); }))),
      backupPanel(),
      panel("Where your list is kept", "st-wide", h("p", null, storeOk ? "On this device only, in this browser, encrypted with AES-256 under a key this browser created and cannot export. CyberView does not store it and cannot see it, and there is no account. Clearing this browser's data, or opening the tool in another browser or on another device, starts empty: use Back up and move to keep a copy." : "This browser does not allow saving here (private browsing or blocked storage), so your list lasts only until you close this tab. Nothing is sent anywhere. Use Back up and move to keep a copy."), erase)
    ];
  }

  /* ---------- Start ---------- */
  var boot = function () { booted = true; if (wantReady || scannerHere()) askScanner(); };
  load().then(function (had) { learnAll(); if (!had && !S.subs.length) loadExample(); render(); boot(); }, function () { loadExample(); render(); boot(); });
})();
