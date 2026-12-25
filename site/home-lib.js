// The home page's selection: how events are ranked and which ones are headlined. Shared by the live page (app.js) and by
// scripts/home-page.mjs, which writes the same picture into the deployed home page's HTML, so the two cannot disagree.
// Pure: no page, no storage, no network (tests/unit/home-page.test.mjs).
(function (root) {
  "use strict";
  var L = {};
  L.TOP = 5;       // "What matters now"
  L.NEWEST = 12;   // the newest checked events the HTML lists under it
  L.WINDOW = 7;    // the page's default window, in days

  function isDay(s) { return /^\d{4}-\d{2}-\d{2}$/.test(s || ""); }
  function ymd(d) { return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0"); }
  function dayFrom(now, back) { var d = new Date(now); d.setHours(12, 0, 0, 0); d.setDate(d.getDate() - back); return ymd(d); }
  /** "N days" is today and the N-1 calendar days before it (tomorrow allowed, for time zones ahead). */
  L.inWindow = function (date, win, now) { return date >= dayFrom(now, win - 1) && date <= dayFrom(now, -1); };
  /** When it happened, in milliseconds: the reported time, else noon of its day. */
  L.timeOf = function (occurred, date) { var t = Date.parse(occurred || ""); if (isFinite(t)) return t; var p = String(date).split("-"); return new Date(+p[0], +p[1] - 1, +p[2], 12).getTime(); };
  /** Confidence 0 to 3 from the event's status and what the source check found. */
  L.confOf = function (status, checked) {
    var ok = status === "confirmed" || status === "official";
    if (!checked) return status === "claimed" ? 1 : 0;
    if (checked === "corroborated") return ok ? 3 : status === "developing" ? 2 : 1;
    if (checked === "single_source") return status === "claimed" ? 1 : 2;
    return 1;
  };
  L.priority = function (e, now) {
    var s = e.severity * 20;
    if (e.wl) s += 60; if (e.hp.length) s += 45; if (e.kev) s += 15; if (e.tags.indexOf("zero-day") >= 0) s += 15; if (e.epss >= .5) s += 10;
    if (e.status === "claimed") s -= 30; else if (e.conf >= 3) s += 6;
    if (e.action) s += 5; if (e.category === "incident" || e.category === "vuln") s += 8; if (e.category === "outage") s += 4;
    var age = isFinite(e.t) ? (now - e.t) / 864e5 : 7;
    return s - Math.min(7, Math.max(0, age)) * 4;
  };
  /** High priority: attackers are using it now or it is top severity (hp, decided at the build), or it matches the visitor's own list. */
  L.urgent = function (e) { return e.status !== "claimed" && (e.hp.length > 0 || !!(e.wl && e.severity >= 2)); };
  /** Firm enough to headline: never a claim, nothing disputed, nothing a second review flagged. */
  L.solid = function (e) {
    var v = e.val && e.val.state;
    return e.status !== "claimed" && v !== "disputed" && v !== "unconfirmed_claim" && !(e.review && e.review.state === "flagged");
  };
  function byId(a, b) { return a.id < b.id ? -1 : a.id > b.id ? 1 : 0; }
  function byDay(a, b) { return a.date < b.date ? 1 : a.date > b.date ? -1 : 0; }
  /** Priority first; each event carries its score in `pri`. */
  L.byPriority = function (a, b) { return b.pri - a.pri || byDay(a, b) || byId(a, b); };
  L.byNewest = function (a, b) { return byDay(a, b) || (b.t - a.t) || b.severity - a.severity || byId(a, b); };
  /** "What matters now", from a list already sorted by priority. */
  L.whatMatters = function (list) { return list.filter(function (e) { return L.urgent(e) && L.solid(e); }).slice(0, L.TOP); };
  /** How many publishers an event rests on, in the words every card uses. */
  L.sourceLabel = function (e) {
    var n = e.np || 1;
    if (n > 1 && e.val && e.val.state === "single_source") return n + " links, 1 source";
    return n === 1 ? (e.tier === "primary" ? "1 primary source" : "1 source") : n + " sources";
  };

  /** A record of data/bundle.json cut to what ranking needs, by the same rules as app.js's clean(); null when the page would drop it. */
  L.fromRecord = function (d) {
    if (!d || typeof d !== "object" || !/^[a-z0-9][a-z0-9-]{2,119}$/.test(d.id || "")) return null;
    if (d.duplicate_of || d.out_of_scope || !isDay(d.date)) return null;
    var str = function (v, n) { return typeof v === "string" ? v.slice(0, n) : ""; };
    var list = function (a) { return Array.isArray(a) ? a : []; };
    var status = ["confirmed", "official", "claimed", "developing"].indexOf(d.status) >= 0 ? d.status : "developing";
    var cves = list(d.cve_meta).filter(function (c) { return c && c.id; }).slice(0, 8);
    var hp = list(d.hp).map(function (x) { return str(x, 160).trim(); }).filter(Boolean).slice(0, 4);
    var val = d.validation && typeof d.validation === "object" ? { state: str(d.validation.state, 30) } : null;
    var np = typeof d.np === "number" && d.np >= 1 && d.np <= 99 ? d.np
      : new Set(list(d.sources).map(function (s) { return String((s && s.url) || "").split("/")[2]; }).filter(Boolean)).size || 1;
    return {
      id: d.id, title: str(d.title, 200) || "Untitled event", date: d.date, t: L.timeOf(str(d.occurred_at, 40), d.date),
      category: str(d.category, 20), severity: Math.min(3, Math.max(1, Math.round(+d.severity) || 1)), status: status,
      hp: hp, routine: hp.length ? "" : str(d.routine, 200), np: np, tier: str(d.source_tier, 20), val: val,
      review: d.review && typeof d.review === "object" ? { state: str(d.review.state, 20) } : null,
      conf: L.confOf(status, val && val.state), action: str(d.action, 300), summary: str(d.summary, 900), plain: str(d.plain, 260),
      tags: list(d.tags).map(function (c) { return str(c, 28).toLowerCase(); }).filter(Boolean).slice(0, 6),
      kev: cves.some(function (c) { return c.kev === true; }) ? 1 : 0,
      epss: cves.reduce(function (m, c) { return typeof c.epss === "number" && c.epss >= 0 && c.epss <= 1 && c.epss > m ? c.epss : m; }, -1),
    };
  };

  /** The default view a first-time visitor gets (7 days, no claims, no routine items), counted and headlined.
   *  Returns { total, high, top, newest }; top and newest hold only events firm enough to headline, none twice. */
  L.select = function (records, now) {
    var view = (Array.isArray(records) ? records : []).map(L.fromRecord).filter(function (e) {
      return e && L.inWindow(e.date, L.WINDOW, now) && e.status !== "claimed" && !e.routine;
    });
    view.forEach(function (e) { e.pri = L.priority(e, now); });
    var top = L.whatMatters(view.slice().sort(L.byPriority)), shown = new Set(top.map(function (e) { return e.id; }));
    var newest = view.filter(function (e) { return L.solid(e) && !shown.has(e.id); }).sort(L.byNewest).slice(0, L.NEWEST);
    return { total: view.length, high: view.filter(L.urgent).length, top: top, newest: newest };
  };

  root.CVHome = L;   // a global in the page; Node imports this file for the same global
})(typeof window !== "undefined" ? window : globalThis);
