// Hoot's engine (owner, 2026-11-29; docs/superpowers/specs/2026-11-29-hoot-assistant-design.md). No AI model.
// Pure functions over Hoot's knowledge file (data/hoot.json: brain + kb). No DOM, no network, no storage: it runs in a
// Web Worker on the page (site/hoot-worker.js) and in Node for the tests (scripts/lib/hoot-load.mjs). Nothing a visitor
// types leaves the browser.
(function (root) {
  "use strict";

  // ---------- understanding ----------
  // the same tokenizer as scripts/hoot-build.mjs (tests/unit/hoot-engine.test.mjs checks they agree)
  var STOP = {};
  "a an and are as at be been but by can do does for from had has have how i if in into is it its me my no not of on or our so than that the their them then there these they this to up us was we were what when where which who why will with you your about any all also get got just more most some very would could should did done".split(" ").forEach(function (w) { STOP[w] = 1; });
  function fold(text) { return String(text == null ? "" : text).normalize("NFKD").replace(/[̀-ͯ]/g, "").toLowerCase(); }
  function tokenize(text) {
    var s = fold(text), out = [], re = /cve-\d{4}-\d{4,7}|[a-z0-9]+/g, m;
    while ((m = re.exec(s))) { if (m[0].length > 1 && !STOP[m[0]]) out.push(m[0]); }
    return out;
  }
  function clip(text) { var s = String(text == null ? "" : text).replace(/\s+/g, " ").trim(); return s.length > 500 ? s.slice(0, 500) : s; }
  // words with single spaces around them, for phrase look-ups (" new york ")
  function phrase(text) { return " " + fold(text).replace(/[^a-z0-9]+/g, " ").trim() + " "; }

  function vocab(kb, brain) {
    if (kb && kb._vocab) return kb._vocab;
    var v = { has: {}, byFirst: {} };
    function add(t) { if (!t || v.has[t] || /^cve-/.test(t) || /^\d+$/.test(t)) return; v.has[t] = 1; (v.byFirst[t[0]] || (v.byFirst[t[0]] = [])).push(t); }
    Object.keys((kb && kb.index) || {}).forEach(add);
    var syn = (brain && brain.synonyms) || {};
    ["countries", "categories", "sectors", "pages", "words"].forEach(function (k) { Object.keys(syn[k] || {}).forEach(function (p) { tokenize(p).forEach(add); }); });
    (((brain && brain.intents) || {}).intents || []).forEach(function (it) { (it.patterns || []).forEach(function (p) { tokenize(p).forEach(add); }); });
    if (kb) Object.defineProperty(kb, "_vocab", { value: v, enumerable: false });
    return v;
  }
  // Damerau-Levenshtein (optimal string alignment), stopping once past max
  function dist(a, b, max) {
    if (Math.abs(a.length - b.length) > max) return max + 1;
    var d = [], i, j;
    for (i = 0; i <= a.length; i++) { d[i] = [i]; }
    for (j = 0; j <= b.length; j++) d[0][j] = j;
    for (i = 1; i <= a.length; i++) {
      var best = 1e9;
      for (j = 1; j <= b.length; j++) {
        var c = a[i - 1] === b[j - 1] ? 0 : 1;
        d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + c);
        if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
        if (d[i][j] < best) best = d[i][j];
      }
      if (best > max) return max + 1;
    }
    return d[a.length][b.length];
  }
  function correct(tokens, v) {
    return tokens.map(function (t) {
      if (t.length < 5 || v.has[t] || /^cve-|\d/.test(t)) return t;
      var max = t.length >= 8 ? 2 : 1, found = null, bestD = max + 1, tie = false;
      (v.byFirst[t[0]] || []).forEach(function (w) {
        var dd = dist(t, w, max);
        if (dd < bestD) { bestD = dd; found = w; tie = false; } else if (dd === bestD && dd <= max) tie = true;
      });
      return found && bestD <= max && !tie ? found : t;
    });
  }

  function lookup(map, p) {
    // longest phrase first, so "south korea" beats "korea"
    var keys = Object.keys(map || {}).sort(function (a, b) { return b.length - a.length; });
    for (var i = 0; i < keys.length; i++) { if (p.indexOf(" " + fold(keys[i]).replace(/[^a-z0-9]+/g, " ").trim() + " ") >= 0) return { key: keys[i], value: map[keys[i]] }; }
    return null;
  }
  function actorNames(kb) {
    if (kb._actors) return kb._actors;
    var list = [];
    (kb.docs || []).forEach(function (d) {
      if (d.t !== "actor") return;
      [d.title].concat(d.tags || []).forEach(function (n) { var p = phrase(n).trim(); if (p.length >= 4 && p !== "actor") list.push([p, d.title]); });
    });
    list.sort(function (a, b) { return b[0].length - a[0].length; });
    Object.defineProperty(kb, "_actors", { value: list, enumerable: false });
    return list;
  }
  function entities(q, kb, brain) {
    var e = {}, syn = (brain && brain.synonyms) || {}, raw = String(q || "");
    var cve = raw.match(/cve[-\s]?(\d{4})[-\s]?(\d{4,7})/i);
    if (cve) e.cve = "CVE-" + cve[1] + "-" + cve[2];
    var toks = tokenize(raw), p = " " + (kb ? correct(toks, vocab(kb, brain)) : toks).join(" ") + " ", full = phrase(raw);
    var c = lookup(syn.countries, full) || lookup(syn.countries, p);
    if (c) { e.country = c.value[0]; e.country_code = c.value[1]; }
    var cat = lookup(syn.categories, full) || lookup(syn.categories, p); if (cat) e.category = cat.value;
    var sec = lookup(syn.sectors, full) || lookup(syn.sectors, p); if (sec) e.sector = sec.value;
    var pg = lookup(syn.pages, full); if (pg) e.page = pg.value;
    if (kb) { var al = actorNames(kb); for (var i = 0; i < al.length; i++) { if (full.indexOf(" " + al[i][0] + " ") >= 0) { e.actor = al[i][1]; break; } } }
    if (/\btoday\b|\bright now\b|\blast 24 hours\b|\bthis morning\b|\btonight\b/.test(full)) e.window = { days: 1, label: "today" };
    else if (/\byesterday\b/.test(full)) e.window = { days: 2, label: "since yesterday" };
    else if (/\bthis week\b|\blast 7 days\b|\bpast week\b|\blast week\b|\bthe week\b/.test(full)) e.window = { days: 7, label: "this week" };
    else if (/\bthis month\b|\blast 30 days\b|\bpast month\b|\blast month\b/.test(full)) e.window = { days: 30, label: "this month" };
    return e;
  }

  // ---------- search (BM25 over the prebuilt index) ----------
  function stats(kb) {
    if (kb._stats) return kb._stats;
    var n = (kb.docs || []).length, tot = 0;
    (kb.docs || []).forEach(function (d) { tot += d.len || 20; });
    var s = { n: n, avg: n ? tot / n : 20 };
    Object.defineProperty(kb, "_stats", { value: s, enumerable: false });
    return s;
  }
  function dayMinus(now, days) { return new Date(now - days * 864e5).toISOString().slice(0, 10); }
  function passes(d, f) {
    if (!f) return true;
    if (f.t && f.t.indexOf(d.t) < 0) return false;
    if (f.country) { var dc = (d.country || "").toLowerCase(); if (dc !== String(f.country).toLowerCase() && dc !== String(f.country_code || "").toLowerCase()) return false; }
    if (f.category && (d.tags || [])[0] !== f.category) return false;
    if (f.sector && (d.tags || []).indexOf(f.sector) < 0) return false;
    if (f.actor && d.actor !== f.actor && d.title !== f.actor) return false;
    if (f.cve && (d.cves || []).indexOf(f.cve) < 0) return false;
    if (f.window && f.now && (d.date || "") < dayMinus(f.now, f.window.days)) return false;
    if (f.minSev && (d.sev || 0) < f.minSev) return false;
    return true;
  }
  function search(kb, tokens, filters, limit) {
    limit = limit || 5;
    if (!kb || !kb.docs) return [];
    var st = stats(kb), score = {}, k1 = 1.2, b = 0.75, seen = {};
    (tokens || []).forEach(function (t) {
      if (seen[t]) return; seen[t] = 1;
      var post = kb.index[t]; if (!post) return;
      var df = post.length / 2, idf = Math.log(1 + (st.n - df + 0.5) / (df + 0.5));
      for (var i = 0; i < post.length; i += 2) {
        var d = kb.docs[post[i]], w = post[i + 1], len = d.len || 20;
        score[post[i]] = (score[post[i]] || 0) + idf * (w * (k1 + 1)) / (w + k1 * (1 - b + b * len / st.avg));
      }
    });
    var out = [];
    var keys = Object.keys(score);
    if (!keys.length && filters && (filters.t || filters.country || filters.category || filters.sector || filters.actor || filters.cve || filters.window)) {
      // no words to rank by: the filtered records, newest first
      kb.docs.forEach(function (d) { if (passes(d, filters)) out.push({ doc: d, score: 0 }); });
      out.sort(function (x, y) { return (y.doc.date || "") < (x.doc.date || "") ? -1 : (y.doc.date || "") > (x.doc.date || "") ? 1 : (y.doc.sev || 0) - (x.doc.sev || 0); });
      return out.slice(0, limit);
    }
    keys.forEach(function (i) { var d = kb.docs[i]; if (passes(d, filters)) out.push({ doc: d, score: score[i] }); });
    out.sort(function (x, y) { return y.score - x.score || ((y.doc.date || "") < (x.doc.date || "") ? -1 : 1); });
    return out.slice(0, limit);
  }

  root.HootEngine = { tokenize: tokenize, clip: clip, fold: fold, phrase: phrase, vocab: vocab, correct: correct, entities: entities, search: search, passes: passes };
})(typeof self !== "undefined" ? self : this);
