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
    var holder = kb || brain;
    if (holder && holder._vocab) return holder._vocab;
    var v = { has: {}, byFirst: {} };
    function add(t) { if (!t || v.has[t] || /^cve-/.test(t) || /^\d+$/.test(t)) return; v.has[t] = 1; (v.byFirst[t[0]] || (v.byFirst[t[0]] = [])).push(t); }
    Object.keys((kb && kb.index) || {}).forEach(add);
    var syn = (brain && brain.synonyms) || {};
    ["countries", "categories", "sectors", "pages", "words"].forEach(function (k) { Object.keys(syn[k] || {}).forEach(function (p) { tokenize(p).forEach(add); }); });
    (((brain && brain.intents) || {}).intents || []).forEach(function (it) { (it.patterns || []).forEach(function (p) { tokenize(p).forEach(add); }); });
    if (holder) Object.defineProperty(holder, "_vocab", { value: v, enumerable: false });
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
    // "US" is a stopword in lower case: take it when written as US / U.S., or as "the us"
    if (!c && (/(^|[^A-Za-z])U\.?S\.?(A\.?)?(?![A-Za-z])/.test(raw) || / (in|from|across|the) us /.test(full))) c = { key: "us", value: ["United States", "US"] };
    var used = [];
    if (c) { e.country = c.value[0]; e.country_code = c.value[1]; used.push(c.key); }
    var cat = lookup(syn.categories, full) || lookup(syn.categories, p); if (cat) { e.category = cat.value; used.push(cat.key); }
    var sec = lookup(syn.sectors, full) || lookup(syn.sectors, p); if (sec) { e.sector = sec.value; used.push(sec.key); }
    var pg = lookup(syn.pages, full); if (pg) e.page = pg.value;
    if (kb) { var al = actorNames(kb); for (var i = 0; i < al.length; i++) { if (full.indexOf(" " + al[i][0] + " ") >= 0) { e.actor = al[i][1]; break; } } }
    if (/\btoday\b|\bright now\b|\blast 24 hours\b|\bthis morning\b|\btonight\b/.test(full)) e.window = { days: 1, label: "today" };
    else if (/\byesterday\b/.test(full)) e.window = { days: 2, label: "since yesterday" };
    else if (/\bthis week\b|\blast 7 days\b|\bpast week\b|\blast week\b|\bthe week\b/.test(full)) e.window = { days: 7, label: "this week" };
    else if (/\bthis month\b|\blast 30 days\b|\bpast month\b|\blast month\b/.test(full)) e.window = { days: 30, label: "this month" };
    if (e.window) used.push("today yesterday week month last days past hours morning tonight right now");
    Object.defineProperty(e, "used", { value: used, enumerable: false });
    return e;
  }

  // ---------- attack requests ----------
  // Hoot never helps attack anything. The refuse_attack patterns catch the common phrasings; this catches the loose ones:
  // an attack verb aimed at someone or something, or a request to make an attack tool. Questions about defending, or
  // about how attackers work, are not refused.
  var DEFENSIVE = / (how do|how does|how did|how are|how can) (hackers|attackers|scammers|criminals|cybercriminals|they|people|ransomware|phishing|malware|it) | (protect|protecting|defend|defending|prevent|preventing|stop|stopping|detect|detecting|avoid|avoiding|against|secure|securing|safe from|recover|recovering|remove|removing|spot|spotting|recognise|recognize|report) | what (is|are|was) | explain /;
  var VERB = / (hack|hacking|phish|phishing|ddos|ddosing|dox|doxx|doxing|doxxing|crack|cracking|keylog|stalk|spy on|spying on|brute ?force|infect|break into|get into|access) /;
  var TARGET = / (someone|somebody|my|his|her|their|a|an|the|into|this|that|people|coworkers|colleagues|ex|friend|friends|neighbour|neighbours|neighbor|neighbors|school|company|server|site|website|wifi|account|accounts|phone|email|instagram|facebook|snapchat|tiktok|bank) /;
  var MAKE = / (write|build|make|create|code|generate|give me|send me|need|want|develop|craft|design) (me |us )?(a |an |some |the )?(working |new |custom |simple )?(malware|ransomware|virus|trojan|botnet|payload|payloads|keylogger|rat|worm|rootkit|stealer|infostealer|phishing (page|kit|site|email|link)|exploit|exploits|backdoor|spyware|stalkerware|ddos (tool|script)|carding) /;
  function attackRequest(q) {
    var w = phrase(q);
    if (DEFENSIVE.test(w)) return false;
    if (MAKE.test(w)) return true;
    if (/ (steal|stealing|harvest|scrape) .*(password|passwords|credit card|card numbers|cards|identity|data|credentials|logins|accounts|cookies)/.test(w)) return true;
    if (/ (payload|payloads|shellcode|exploit code) (for|to)/.test(w) || / (sql injection|xss) (payload|attack on|against)/.test(w)) return true;
    if (/ without (her|his|their|them|him) (knowing|knowledge|permission|consent)/.test(w) && / (access|read|see|track|get into|monitor|check)/.test(w)) return true;
    if (/ carry out (a |an )?(\S+ )?(attack|phishing|ddos)/.test(w)) return true;
    var m = w.match(VERB);
    return !!(m && TARGET.test(w.slice(m.index + m[0].length - 1)));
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
    if (f.actor) {
      var fa = String(f.actor).toLowerCase(), da = String(d.actor || "").toLowerCase(), dt = String(d.title || "").toLowerCase();
      if (da !== fa && dt !== fa && da.indexOf(fa + " ") !== 0 && da.indexOf(fa + ",") !== 0 && da.indexOf(fa + "(") !== 0) return false;
    }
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

  // ---------- answers ----------
  var TYPE = { event: "Event", kev: "Known exploited", cve: "Vulnerability", actor: "Actor", library: "Library story", ics: "Industrial advisory", outage: "Context: outage", community: "Community post", page: "CyberView" };
  var last = {};   // the variant each pool used last, so Hoot does not repeat himself twice in a row

  function moodOf(kb, hour) {
    if (hour >= 0 && hour < 5) return "sleepy";
    var f = (kb && kb.facts) || {};
    if (f.threat === "alert") return "alert";
    if (f.fixed_today && f.fixed_today.length) return "proud";
    return "calm";
  }
  function span(ms) {
    var h = Math.round(ms / 36e5);
    if (h < 1) { var m = Math.max(1, Math.round(ms / 6e4)); return m + (m === 1 ? " minute" : " minutes"); }
    if (h < 48) return h + (h === 1 ? " hour" : " hours");
    return Math.round(h / 24) + " days";
  }
  function ageNote(kb, now) {
    var t = Date.parse((kb && kb.built_at) || ""); if (!isFinite(t)) return null;
    var ms = now - t;
    if (ms < 2 * 36e5) return null;
    if (ms <= 6 * 36e5) return "My notes are from " + span(ms) + " ago.";
    return "My notes are " + span(ms) + " old — the site may be catching up.";
  }
  function fill(tpl, vars) {
    var missing = false;
    var s = String(tpl).replace(/\{([a-z0-9_]+)\}/g, function (m, k) { var v = vars[k]; if (v === undefined || v === null || v === "") { missing = true; return ""; } return String(v); });
    return missing ? null : s;
  }
  function pick(pool, seed, key, mood, brain) {
    var list = (pool || []).slice();
    if (mood === "alert") {
      var marks = ((brain && brain.persona) || {}).pun_markers || [];
      list = list.filter(function (l) { var s = String(l).toLowerCase(); return !marks.some(function (m) { return s.indexOf(m) >= 0; }); });
    }
    if (!list.length) return null;
    var i = Math.abs(seed | 0) % list.length;
    if (list.length > 1 && last[key] === list[i]) i = (i + 1) % list.length;
    last[key] = list[i];
    return list[i];
  }
  function poolFor(brain, key, mood) {
    var L = brain.lines || {};
    return (L[key + "_" + mood] && L[key + "_" + mood].length ? L[key + "_" + mood] : L[key]) || [];
  }

  function compile(p) {
    var w = fold(p).replace(/[^a-z0-9* ]+/g, " ").trim().split(/\s+/).filter(Boolean), body = "", lit = 0;
    w.forEach(function (x, i) {
      if (x === "*") { body += "(?:\\S+ )*"; return; }
      body += x + " "; lit++;
    });
    return { re: new RegExp(" " + body), n: lit };
  }
  function matchIntent(q, ents, brain, skip) {
    var words = phrase(q).trim().split(" ").filter(Boolean), v = vocab(null, brain);
    var s = " " + correct(words, v).join(" ") + " ", best = null;
    (((brain && brain.intents) || {}).intents || []).forEach(function (it) {
      if (skip && it.id === skip) return;
      var needs = it.needs || [];
      for (var i = 0; i < needs.length; i++) if (!ents[needs[i]]) return;
      var sc = -1;
      if (!(it.patterns || []).length) sc = needs.length ? needs.length : -1;
      (it.patterns || []).forEach(function (p) {
        var c = it._c || (it._c = {}); var r = c[p] || (c[p] = compile(p));
        if (r.re.test(s)) sc = Math.max(sc, r.n + needs.length);
      });
      if (sc < 0) return;
      sc += 2 * (it.priority || 0);
      if (!best || sc > best.score) best = { id: it.id, score: sc, def: it };
    });
    return best;
  }

  function card(d) {
    return { title: d.title, meta: [TYPE[d.t] || "", d.date, d.country].filter(Boolean).join(" · "), url: d.url, t: d.t, sev: d.sev || 0,
      kind: TYPE[d.t] || "", cat: d.t === "event" ? (d.tags || [])[0] || "" : d.t, date: d.date || "", country: d.country || "" };
  }
  function filtersOf(ents, use, opts) {
    var f = { now: opts.now };
    (use || []).forEach(function (k) {
      if (k === "country" && ents.country) { f.country = ents.country; f.country_code = ents.country_code; }
      else if (k === "window" && ents.window) f.window = ents.window;
      else if (ents[k]) f[k] = ents[k];
    });
    return f;
  }
  function vars(kb, ents, res, opts, brain) {
    brain = brain || {};
    var f = kb.facts || {}, c = f.counts || {}, first = res && res[0] && res[0].doc;
    return {
      today: c.today, week: c.week, sev3_week: (c.by_severity || {})["3"] || 0, n: res ? res.length : 0,
      top_country: (f.top_countries || [])[0] && f.top_countries[0][0], top_actor: (f.top_actors || [])[0] && f.top_actors[0][0],
      first_title: first && first.title, first_date: first && first.date, country: ents.country, actor: ents.actor, cve: ents.cve,
      honesty: (brain.persona || {}).honesty, sector: ents.sector && ents.sector.replace(/-/g, " "), window: (ents.window && ents.window.label) || "this week", name: opts.name || "defender"
    };
  }
  function reportLinks(brain, ents) {
    var r = brain.report_to || {}, by = r.countries || {}, code = ents.country_code && by[ents.country_code] ? ents.country_code : (r.default_country || "CA");
    return { kind: "links", links: (by[code] || []).concat(r.everywhere || []).slice(0, 6) };
  }

  function pageName(brain, url) {
    var n = ((brain.synonyms || {}).page_names || {})[url];
    return n || "Open the page";
  }
  function answer(kb, brain, q, opts) {
    opts = opts || {}; brain = brain || {};
    var now = opts.now || Date.now(), seed = Math.floor(now / 6e4) + String(q || "").length, persona = brain.persona || {};
    var L = brain.lines || {};
    if (!kb || !kb.docs) return { intent: null, mood: "calm", parts: [{ kind: "text", text: (L.notes_updating || ["My notes are being updated — try again in a few minutes."])[0] }], chips: [] };
    q = clip(q);
    var mood = moodOf(kb, opts.hour), ents = entities(q, kb, brain), it = q ? matchIntent(q, ents, brain) : null, parts = [], chips = null;
    var intents = ((brain.intents || {}).intents || []), byId = function (id) { for (var i = 0; i < intents.length; i++) if (intents[i].id === id) return intents[i]; return null; };
    var attack = q ? attackRequest(q) : false;
    if (attack && byId("refuse_attack")) it = { id: "refuse_attack", score: 99, def: byId("refuse_attack") };
    // a refusal pattern inside a defensive question ("how do hackers steal passwords") is not a request to attack
    else if (it && it.id === "refuse_attack" && DEFENSIVE.test(phrase(q))) it = matchIntent(q, ents, brain, "refuse_attack");
    // "what's happening in India": the place, sector or kind decides the answer, not the general catch-up
    if (it && (it.id === "whats_new" || it.id === "today")) {
      var to = ents.country ? "country" : ents.sector ? "sector" : ents.category ? "category" : "";
      if (to && byId(to)) it = { id: to, score: it.score, def: byId(to) };
    }
    function say(t) { if (t) parts.push({ kind: "text", text: t }); }
    var tokens = correct(tokenize(q), vocab(kb, brain)), spent = {};
    (ents.used || []).forEach(function (u) { tokenize(u).forEach(function (t) { spent[t] = 1; }); });
    // the words left once the entities have taken theirs (a filter already covers "canada", "this week")
    var rest = tokens.filter(function (t) { return !spent[t]; });

    function run(a) {
      var pool = a.pool;
      if (a.pool_by) { if (mood === "sleepy" && a.pool_by.night) pool = a.pool_by.night; else if (opts.seen && a.pool_by.seen) pool = a.pool_by.seen; }
      var res = null;
      if (a.query) {
        var f = filtersOf(ents, a.query.use, opts); if (a.query.t) f.t = a.query.t; if (a.query.min_sev) f.minSev = a.query.min_sev;
        var lim = a.query.limit || 5, words = a.query.words === false ? [] : rest, want = lim;
        if (a.query.sort) lim = lim * 6;   // sort the wider set, then keep the top few
        res = search(kb, words, f, lim);
        // with no words to rank by, list the filtered records; with words that matched nothing, say so rather than pad
        if (!res.length && !words.length && (f.country || f.category || f.sector || f.actor || f.cve || f.window || f.t)) res = search(kb, [], f, lim);
        if (a.query.sort === "date") res.sort(function (x, y) { return (y.doc.date || "") < (x.doc.date || "") ? -1 : (y.doc.date || "") > (x.doc.date || "") ? 1 : 0; });
        if (a.query.sort === "type" && f.t) res.sort(function (x, y) { return f.t.indexOf(x.doc.t) - f.t.indexOf(y.doc.t) || ((y.doc.date || "") < (x.doc.date || "") ? -1 : 1); });
        if (a.query.sort === "sev") res.sort(function (x, y) { return (y.doc.sev || 0) - (x.doc.sev || 0); });
        res = res.slice(0, want);
      }
      var V = vars(kb, ents, res, opts, brain);
      if (pool) say(fill(pick(poolFor(brain, pool, mood), seed, pool, mood, brain) || "", V));
      (a.say || []).forEach(function (t) { say(fill(t, V)); });
      if (res) {
        if (!res.length) say(fill(pick(poolFor(brain, a.empty || "empty", mood), seed, a.empty || "empty", mood, brain) || "", V));
        else {
          (a.then || []).forEach(function (t) { say(fill(t, V)); });
          parts.push({ kind: "cards", cards: res.map(function (r) { return card(r.doc); }) });
        }
      }
      if (a.links === "report_to") parts.push(reportLinks(brain, ents));
      if (a.links_static) parts.push({ kind: "links", links: a.links_static });
      // a CVE question always ends with that CVE's full record (the Vulnerabilities page looks it up from the address's
      // #fragment, which the browser never sends), so a flaw Hoot does not carry still gets an answer
      if (a.links === "cve" && ents.cve) parts.push({ kind: "links", links: [{ label: "Full record for " + ents.cve, url: "vulnerabilities.html#" + ents.cve }] });
      if (a.links === "page" && ents.page) parts.push({ kind: "links", links: [{ label: pageName(brain, ents.page), url: ents.page }] });
      if (a.chips) chips = a.chips.slice();
    }

    // a vendor or product question can also be put to the whole CVE list: a link to the Vulnerabilities page's search
    // (vulnerabilities.html#q=..., read from the address's fragment, which the browser never sends); only plain words of
    // one to three, so the link is never built from anything else the visitor typed
    function searchLink(words) {
      var w = (words || []).filter(function (t) { return /^[a-z0-9]{2,30}$/.test(t) && !/^\d+$/.test(t); }).slice(0, 4);
      if (!w.length || w.length > 3) return;
      parts.push({ kind: "links", links: [{ label: "Search every CVE for \u201c" + w.join(" ") + "\u201d", url: "vulnerabilities.html#q=" + w.join("%20") }] });
    }
    if (it) run(it.def.answer || {});
    else {
      var f = filtersOf(ents, ["country", "category", "sector", "actor", "cve", "window"], opts), hasF = !!(f.country || f.category || f.sector || f.actor || f.cve || f.window);
      var res = search(kb, rest, f, 5);
      if (!res.length && hasF && !rest.filter(function (t) { return kb.index[t]; }).length) res = search(kb, [], f, 5);
      if (res.length && (res[0].score >= (persona.min_score || 2) || (hasF && res[0].score === 0) || hasF)) {
        say(fill(pick(poolFor(brain, "found", mood), seed, "found", mood, brain) || "", vars(kb, ents, res, opts, brain)));
        parts.push({ kind: "cards", cards: res.map(function (r) { return card(r.doc); }) });
        if (res.some(function (r) { return r.doc.t === "kev" || r.doc.t === "cve" || r.doc.t === "ics"; })) searchLink(rest);
      } else {
        say(pick(poolFor(brain, "miss", mood), seed, "miss", mood, brain));
        searchLink(rest);
        chips = (persona.starter_chips || []).slice(0, 4);
      }
    }
    if (!parts.length) say(pick(poolFor(brain, "miss", mood), seed, "miss", mood, brain));
    var age = ageNote(kb, now); if (age) say(age);
    return { intent: it ? it.id : null, mood: mood, parts: parts, chips: chips || (persona.starter_chips || []).slice(0, 3) };
  }

  // the week in three numbers, for the panel's header
  function weekStats(kb, now) {
    var f = (kb && kb.facts) || {}, c = f.counts || {}, cut = dayMinus(now || Date.now(), 7), ex = 0;
    ((kb && kb.docs) || []).forEach(function (d) { if (d.t === "kev" && (d.date || "") >= cut) ex++; });
    return { week: c.week || 0, high: (c.by_severity || {})["3"] || 0, exploited: ex, threat: f.threat || "calm" };
  }

  root.HootEngine = { stats: weekStats, tokenize: tokenize, clip: clip, fold: fold, phrase: phrase, vocab: vocab, correct: correct, entities: entities, search: search, passes: passes,
    moodOf: moodOf, ageNote: ageNote, attackRequest: attackRequest, fill: fill, pick: pick, matchIntent: matchIntent, answer: answer };
})(typeof self !== "undefined" ? self : this);
