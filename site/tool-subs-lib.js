// CyberView Subscription tracker: the logic (tool-subs.html, owner 2026-12-15). Pure functions, no page access, no
// network: the page script (tool-subs.js) calls these on what the visitor chooses to give it, in the browser only.
// Also loads in Node (module.exports) for the unit tests. Nothing here stores or sends anything.
(function (root) {
  "use strict";
  var DAY = 86400000;

  /* ---------- Service catalog: sender or site domain -> service. tier "paid": no free plan, so an account almost
     always means a charge; "mixed": has a free plan. cancel: the service's own cancel page (https only). ---------- */
  var CATALOG = {};
  var STORE_HINT = "Usually billed through the App Store or Google Play. Cancel it in your phone's subscription settings.";
  function reg(domains, name, tier, extra) {
    domains.split(" ").forEach(function (d) { var o = { name: name, tier: tier }; for (var k in (extra || {})) o[k] = extra[k]; CATALOG[d] = o; });
  }
  reg("netflix.com", "Netflix", "paid", { cancel: "https://www.netflix.com/cancelplan" });
  reg("spotify.com", "Spotify", "mixed", { cancel: "https://www.spotify.com/account/subscription/" });
  reg("amazon.com amazon.ca primevideo.com", "Amazon Prime", "mixed", { cancel: "https://www.amazon.com/mc" });
  reg("youtube.com", "YouTube Premium", "mixed", { cancel: "https://www.youtube.com/paid_memberships" });
  reg("anthropic.com claude.ai", "Claude", "mixed", { cancel: "https://claude.ai/settings/billing" });
  reg("openai.com chatgpt.com", "ChatGPT", "mixed");
  reg("gotinder.com tinder.com", "Tinder", "mixed", { hint: STORE_HINT });
  reg("bumble.com", "Bumble", "mixed", { hint: STORE_HINT });
  reg("hinge.co", "Hinge", "mixed", { hint: STORE_HINT });
  reg("match.com", "Match", "paid");
  reg("disneyplus.com", "Disney+", "paid", { cancel: "https://www.disneyplus.com/account" });
  reg("crave.ca", "Crave", "paid"); reg("hulu.com", "Hulu", "paid"); reg("max.com hbomax.com", "Max", "paid");
  reg("paramountplus.com", "Paramount+", "paid"); reg("peacocktv.com", "Peacock", "mixed"); reg("dazn.com", "DAZN", "paid");
  reg("sportsnet.ca", "Sportsnet+", "paid"); reg("tsn.ca", "TSN+", "paid"); reg("crunchyroll.com", "Crunchyroll", "mixed");
  reg("apple.com icloud.com", "Apple", "mixed", { hint: "Cancel it on your iPhone: Settings, your name, Subscriptions." });
  reg("adobe.com", "Adobe Creative Cloud", "mixed", { cancel: "https://account.adobe.com/plans" });
  reg("microsoft.com office.com live.com", "Microsoft 365", "mixed", { cancel: "https://account.microsoft.com/services" });
  reg("google.com", "Google One", "mixed", { cancel: "https://one.google.com/settings" });
  reg("dropbox.com", "Dropbox", "mixed", { cancel: "https://www.dropbox.com/account/plan" });
  reg("nytimes.com", "The New York Times", "mixed", { cancel: "https://www.nytimes.com/account" });
  reg("theglobeandmail.com", "The Globe and Mail", "mixed"); reg("wsj.com", "The Wall Street Journal", "paid");
  reg("washingtonpost.com", "The Washington Post", "mixed"); reg("economist.com", "The Economist", "paid"); reg("theathletic.com", "The Athletic", "paid");
  reg("audible.com audible.ca", "Audible", "paid"); reg("siriusxm.com siriusxm.ca", "SiriusXM", "paid"); reg("tidal.com", "Tidal", "paid"); reg("deezer.com", "Deezer", "mixed");
  reg("scribd.com", "Scribd", "paid"); reg("masterclass.com", "MasterClass", "paid"); reg("skillshare.com", "Skillshare", "paid"); reg("coursera.org", "Coursera", "mixed");
  reg("midjourney.com", "Midjourney", "paid"); reg("github.com", "GitHub", "mixed"); reg("notion.so notion.com", "Notion", "mixed");
  reg("evernote.com", "Evernote", "mixed"); reg("canva.com", "Canva", "mixed"); reg("figma.com", "Figma", "mixed"); reg("grammarly.com", "Grammarly", "mixed");
  reg("1password.com", "1Password", "paid"); reg("lastpass.com", "LastPass", "mixed"); reg("dashlane.com", "Dashlane", "mixed");
  reg("nordvpn.com nordaccount.com", "NordVPN", "paid"); reg("expressvpn.com", "ExpressVPN", "paid"); reg("surfshark.com", "Surfshark", "paid"); reg("protonvpn.com", "Proton VPN", "mixed");
  reg("zoom.us zoom.com", "Zoom", "mixed"); reg("slack.com", "Slack", "mixed"); reg("linkedin.com", "LinkedIn", "mixed");
  reg("duolingo.com", "Duolingo", "mixed"); reg("calm.com", "Calm", "mixed"); reg("headspace.com", "Headspace", "paid");
  reg("strava.com", "Strava", "mixed"); reg("onepeloton.com onepeloton.ca", "Peloton", "paid"); reg("myfitnesspal.com", "MyFitnessPal", "mixed"); reg("whoop.com", "WHOOP", "paid");
  reg("playstation.com sonyentertainmentnetwork.com", "PlayStation Plus", "mixed"); reg("xbox.com", "Xbox Game Pass", "mixed");
  reg("nintendo.com", "Nintendo Switch Online", "mixed"); reg("ea.com", "EA Play", "mixed"); reg("twitch.tv", "Twitch", "mixed");
  reg("discord.com", "Discord Nitro", "mixed"); reg("x.com twitter.com", "X Premium", "mixed");
  reg("patreon.com", "Patreon", "mixed"); reg("substack.com", "Substack", "mixed"); reg("medium.com", "Medium", "mixed");
  reg("hellofresh.com hellofresh.ca", "HelloFresh", "paid"); reg("chefsplate.com", "Chefs Plate", "paid"); reg("makegoodfood.ca", "Goodfood", "paid");
  reg("instacart.com instacart.ca", "Instacart+", "mixed"); reg("doordash.com", "DoorDash DashPass", "mixed"); reg("uber.com ubereats.com", "Uber One", "mixed");
  reg("skipthedishes.com", "SkipThe Dishes", "mixed"); reg("costco.com costco.ca", "Costco membership", "paid"); reg("walmart.com walmart.ca", "Walmart+", "mixed");
  reg("shopify.com", "Shopify", "paid"); reg("squarespace.com", "Squarespace", "paid"); reg("wix.com", "Wix", "mixed");
  reg("godaddy.com", "GoDaddy", "paid"); reg("namecheap.com", "Namecheap", "paid"); reg("cloudflare.com", "Cloudflare", "mixed");
  reg("ring.com", "Ring Protect", "mixed"); reg("ancestry.com ancestry.ca", "Ancestry", "paid");
  reg("goodlifefitness.com", "GoodLife Fitness", "paid"); reg("planetfitness.com planetfitness.ca", "Planet Fitness", "paid");
  reg("dollarshaveclub.com", "Dollar Shave Club", "paid");

  /* ---------- The banking and card-data guard. Mail from these senders, or with these subjects, is never opened. ---------- */
  var BANK_DOMAINS = ["td.com", "tdbank.com", "rbc.com", "rbcroyalbank.com", "scotiabank.com", "bmo.com", "cibc.com", "tangerine.ca", "nbc.ca", "desjardins.com",
    "simplii.com", "eqbank.ca", "atb.com", "pcfinancial.ca", "chase.com", "bankofamerica.com", "wellsfargo.com", "citi.com", "capitalone.com", "usbank.com",
    "americanexpress.com", "aexp.com", "discover.com", "visa.com", "mastercard.com", "interac.ca", "wealthsimple.com", "questrade.com", "koho.ca", "neofinancial.com"];
  var BANK_SUBJECT = /\b(e-?statement|account balance|credit card statement|card statement|wire transfer|e-?transfer|direct deposit|overdraft|line of credit|low balance|account alert)\b/i;
  var BILLING_SUBJECT = /\b(receipt|invoice|payment|renew|renewal|membership|subscription|billing|charged|trial|price|order confirmation|your plan)\b/i;
  var TWO_PART = ["co.uk", "com.au", "co.jp", "com.br", "co.nz", "co.in", "com.mx"];

  function registrable(host) {
    var p = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
    if (p.length < 2) return p.join(".");
    var two = p.slice(-2).join(".");
    return TWO_PART.indexOf(two) >= 0 && p.length > 2 ? p.slice(-3).join(".") : two;
  }
  function domainOf(sender) { var m = /@([a-z0-9.-]+)/i.exec(sender || ""); return m ? registrable(m[1]) : ""; }
  function luhn(d) { var s = 0, alt = false; for (var i = d.length - 1; i >= 0; i--) { var n = +d[i]; if (alt) { n *= 2; if (n > 9) n -= 9; } s += n; alt = !alt; } return s % 10 === 0; }
  /** Removes card numbers (checked with the Luhn sum), security codes and expiry dates. */
  function redact(text) {
    var n = 0;
    var out = String(text || "").replace(/\b(?:\d[ -]?){13,19}\b/g, function (m) { var d = m.replace(/\D/g, ""); if (d.length >= 13 && d.length <= 19 && luhn(d)) { n++; return "[card number removed]"; } return m; });
    out = out.replace(/\b(cvv|cvc|cid|security code)\b\s*[:#]?\s*\d{3,4}/gi, function () { n++; return "[security code removed]"; });
    out = out.replace(/\b(exp(?:iry|ires|\.)?|valid thru)\b\s*[:#]?\s*\d{1,2}\s*\/\s*\d{2,4}/gi, function () { n++; return "[expiry removed]"; });
    return { text: out, count: n };
  }
  function guard(msg) {
    if (BANK_DOMAINS.indexOf(domainOf(msg.from)) >= 0) return "bank_sender";
    if (BANK_SUBJECT.test(msg.subject || "")) return "bank_subject";
    return null;
  }

  /* ---------- Money, cycles and dates ---------- */
  var MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, sept: 8, oct: 9, nov: 10, dec: 11 };
  function cycleOf(t) {
    if (/\b(annual|annually|yearly|per year|a year|\/\s?yr|\/\s?year|12 months|1 year)\b/i.test(t)) return "year";
    if (/\b(weekly|per week|a week|\/\s?wk|\/\s?week)\b/i.test(t)) return "week";
    return "month";
  }
  function amountOf(t) { var m = /(?:CA|US|C|A|NZ)?\$\s?(\d{1,3}(?:,\d{3})*(?:\.\d{2})?|\d+(?:\.\d{2})?)/.exec(t); return m ? parseFloat(m[1].replace(/,/g, "")) : null; }
  function monthly(amount, cycle) { if (amount == null) return 0; return cycle === "year" ? amount / 12 : cycle === "week" ? amount * 52 / 12 : amount; }
  function rollForward(t, cycle, now) { var step = cycle === "year" ? 365 * DAY : cycle === "week" ? 7 * DAY : 30.4375 * DAY, x = t + step; while (x <= now) x += step; return x; }
  /** A date written the usual ways ("December 24", "Dec 24, 2026", "24 Dec 2026", "2026-12-24", "12/24/2026"); a date
   *  with no year that has passed is taken as next year. Returns a timestamp (local noon) or null. */
  function dateIn(t, now) {
    var s = String(t || ""), y, mo, d, m;
    if ((m = /\b(20\d\d)-(\d\d)-(\d\d)\b/.exec(s))) { y = +m[1]; mo = +m[2] - 1; d = +m[3]; }
    else if ((m = /\b([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?(?:\s+(20\d\d))?\b/.exec(s)) && MONTHS[m[1].toLowerCase().slice(0, 4) in MONTHS ? m[1].toLowerCase().slice(0, 4) : m[1].toLowerCase().slice(0, 3)] != null) {
      mo = MONTHS[m[1].toLowerCase().slice(0, 4) in MONTHS ? m[1].toLowerCase().slice(0, 4) : m[1].toLowerCase().slice(0, 3)]; d = +m[2]; y = m[3] ? +m[3] : null;
    }
    else if ((m = /\b(\d{1,2})\s+([A-Za-z]{3,9})\.?,?(?:\s+(20\d\d))?\b/.exec(s)) && MONTHS[m[2].toLowerCase().slice(0, 3)] != null) { d = +m[1]; mo = MONTHS[m[2].toLowerCase().slice(0, 3)]; y = m[3] ? +m[3] : null; }
    else if ((m = /\b(\d{1,2})\/(\d{1,2})\/(20\d\d)\b/.exec(s))) { mo = +m[1] - 1; d = +m[2]; y = +m[3]; }
    else return null;
    if (!(d >= 1 && d <= 31)) return null;
    var base = new Date(now), yr = y || base.getFullYear(), at = new Date(yr, mo, d, 12).getTime();
    if (!y && at < now - DAY) at = new Date(yr + 1, mo, d, 12).getTime();
    return at;
  }

  /* ---------- Matching and merging ---------- */
  function norm(s) { return String(s || "").toLowerCase().replace(/\b(premium|plus|gold|pro|membership|subscription|plan|monthly|annual)\b/g, "").replace(/[^a-z0-9]/g, ""); }
  function sameName(a, b) { var x = norm(a), y = norm(b); return !!x && !!y && (x === y || (x.length > 3 && y.indexOf(x) >= 0) || (y.length > 3 && x.indexOf(y) >= 0)); }
  /** Adds one found entry. A priced entry fills in an unpriced one with the same name; a duplicate is dropped. */
  function mergeEntry(subs, e) {
    var hit = null;
    for (var i = 0; i < subs.length; i++) if (!!subs[i].bill === !!e.bill && sameName(subs[i].name, e.name)) { hit = subs[i]; break; }
    if (!hit) { subs.push(e); return "added"; }
    if (e.amount != null && hit.amount == null) {
      hit.status = e.status === "trial" ? "trial" : "paid"; hit.amount = e.amount; hit.cycle = e.cycle; hit.next = e.next; if (e.via) hit.via = e.via;
      if ((e.name || "").length > (hit.name || "").length) hit.name = e.name;
      return "priced";
    }
    return "known";
  }
  function catalogFor(name) {
    for (var d in CATALOG) if (sameName(CATALOG[d].name, name)) return CATALOG[d];
    return null;
  }

  /* ---------- Source 1: text copied from a store's subscription screen (iPhone Live Text, Android copy text) ---------- */
  var DETAIL = /^(\d+\s?(gb|tb)|individual|family|duo|student|standard|basic|premium|plus|annual|monthly|ad[- ]supported|with ads|\d+ screens?)\b/i;
  var SKIP = /^(subscriptions?|active|manage|edit|see all|done|settings|cancel subscription|payment method|payments and subscriptions|memberships and subscriptions|automatic payments|your subscriptions)$/i;
  /** Text as it reads on the store's screen -> [{name, amount, cycle, next, trial}]. Stops at an "Expired"/"Inactive" heading. */
  function parseStoreText(text, now) {
    var lines = String(text || "").split(/\r?\n/).map(function (l) { return l.replace(/\s+/g, " ").trim(); }).filter(Boolean);
    var out = [], cur = null;
    function push() { if (cur && cur.name && cur.name.length > 1) out.push(cur); cur = null; }
    for (var i = 0; i < lines.length; i++) {
      var l = redact(lines[i]).text;
      if (/^(expired|inactive|cancelled|canceled|past subscriptions)$/i.test(l)) break;
      if (SKIP.test(l)) continue;
      var amt = amountOf(l), when = /\b(renews?|renewal|next (payment|billing|charge)|expires?|ends?|billed|trial ends?|free until)\b/i.test(l) ? dateIn(l, now) : null;
      var trial = /\b(free trial|trial ends?|free until)\b/i.test(l);
      var before = amt != null ? l.slice(0, l.search(/(?:CA|US|C|A|NZ)?\$/)).replace(/[-–—·:|,]+\s*$/, "").trim() : "";
      if (amt != null && before.length > 1 && !/\b(renews?|for|then|after)\b/i.test(before)) { push(); cur = { name: before.slice(0, 80), amount: amt, cycle: cycleOf(l), next: when, trial: trial }; continue; }
      if (amt != null && cur) { if (cur.amount == null) { cur.amount = amt; cur.cycle = cycleOf(l); } if (when) cur.next = when; if (trial) cur.trial = true; continue; }
      if (when && cur) { cur.next = when; if (trial) cur.trial = true; continue; }
      if (trial && cur) { cur.trial = true; continue; }
      if (cur && cur.amount == null && cur.next == null && DETAIL.test(l)) { cur.name = (cur.name + " " + l).slice(0, 80); continue; }
      if (/^[\d\s$.,/:-]+$/.test(l)) continue;
      push(); cur = { name: l.slice(0, 80), amount: null, cycle: "month", next: null, trial: false };
    }
    push();
    return out;
  }

  /* ---------- Source 2: a saved-passwords export (CSV). Reads ONLY the site column. ---------- */
  function parseCSV(text) {
    var rows = [], row = [], cur = "", q = false;
    for (var i = 0; i < text.length; i++) {
      var c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { cur += '"'; i++; } else q = false; } else cur += c; }
      else if (c === '"') q = true;
      else if (c === ",") { row.push(cur); cur = ""; }
      else if (c === "\n" || c === "\r") { if (c === "\r" && text[i + 1] === "\n") i++; row.push(cur); cur = ""; if (row.length > 1 || row[0] !== "") rows.push(row); row = []; }
      else cur += c;
    }
    row.push(cur); if (row.length > 1 || row[0] !== "") rows.push(row);
    return rows;
  }
  function sitesFromPasswordExport(text) {
    var rows = parseCSV(String(text || "").replace(/^﻿/, ""));
    if (rows.length < 2) return { error: "empty", found: [], logins: 0, ignoredCols: 0 };
    var head = rows[0].map(function (x) { return x.trim().toLowerCase(); });
    var col = -1, names = ["url", "website", "login_uri", "web site", "uri", "urls", "login url", "site"];
    for (var i = 0; i < head.length; i++) if (names.indexOf(head[i]) >= 0) { col = i; break; }
    if (col < 0) for (i = 0; i < head.length; i++) if (head[i] === "name" || head[i] === "title") { col = i; break; }
    if (col < 0) return { error: "no_site_column", found: [], logins: 0, ignoredCols: 0 };
    var seen = {}, logins = 0;
    for (var r = 1; r < rows.length; r++) {
      var raw = String(rows[r][col] || "").trim().toLowerCase(); if (!raw) continue; logins++;
      var meta = null, m = /^(?:[a-z][a-z0-9+.-]*:\/\/)?(?:[^@\/\s]*@)?([a-z0-9.-]+\.[a-z]{2,})/.exec(raw);
      if (m && raw.indexOf("android://") !== 0) meta = CATALOG[registrable(m[1])] || null;
      if (!meta && raw.indexOf("android://") === 0) {
        var parts = raw.split("@").pop().replace(/\/$/, "").split(".");
        for (var d in CATALOG) { var brand = d.split(".")[0]; if (brand.length > 3 && parts.indexOf(brand) >= 0) { meta = CATALOG[d]; break; } }
      }
      if (meta) seen[meta.name] = meta;
    }
    return { found: Object.keys(seen).map(function (k) { return seen[k]; }), logins: logins, ignoredCols: head.length - 1 };
  }

  /* ---------- Source 3: exported mail (.mbox or .eml), read in the browser ---------- */
  function decodeQP(s) { return s.replace(/=\r?\n/g, "").replace(/=([0-9A-F]{2})/gi, function (_, h) { return String.fromCharCode(parseInt(h, 16)); }); }
  function decodeB64(s) { try { var b = (typeof atob === "function" ? atob : function (x) { return Buffer.from(x, "base64").toString("binary"); })(s.replace(/[^A-Za-z0-9+/=]/g, "")); try { return decodeURIComponent(escape(b)); } catch (e) { return b; } } catch (e) { return ""; } }
  function headerOf(head, name) { var m = new RegExp("^" + name + ":[ \\t]*(.*(?:\\r?\\n[ \\t].*)*)", "im").exec(head); return m ? m[1].replace(/\r?\n[ \t]+/g, " ").trim() : ""; }
  function decodeWords(s) { return String(s || "").replace(/=\?[^?]+\?([BQ])\?([^?]*)\?=/gi, function (_, enc, t) { return enc.toUpperCase() === "B" ? decodeB64(t) : decodeQP(t.replace(/_/g, " ")); }); }
  /** One raw message (headers, blank line, body) -> its sender, subject, time and readable text. The body is decoded
   *  only for the text parts and cut to 20,000 characters; attachments are never decoded. */
  function parseMessage(raw) {
    var cut = raw.search(/\r?\n\r?\n/), head = cut < 0 ? raw : raw.slice(0, cut), body = cut < 0 ? "" : raw.slice(cut).replace(/^\r?\n\r?\n/, "");
    var msg = { from: decodeWords(headerOf(head, "From")), subject: decodeWords(headerOf(head, "Subject")), t: Date.parse(headerOf(head, "Date")) || null, body: "" };
    msg.readBody = function () { return textOf(head, body, 0).slice(0, 20000); };
    return msg;
  }
  function textOf(head, body, depth) {
    var ct = headerOf(head, "Content-Type") || "text/plain", enc = headerOf(head, "Content-Transfer-Encoding").toLowerCase();
    var bm = /boundary="?([^";]+)"?/i.exec(ct);
    if (/multipart\//i.test(ct) && bm && depth < 4) {
      var parts = body.split("--" + bm[1]), plain = "", html = "";
      for (var i = 1; i < parts.length; i++) {
        var p = parts[i].replace(/^\r?\n/, ""); if (/^--/.test(p)) break;
        var c = p.search(/\r?\n\r?\n/); if (c < 0) continue;
        var ph = p.slice(0, c), pb = p.slice(c).replace(/^\r?\n\r?\n/, ""), pct = headerOf(ph, "Content-Type") || "text/plain";
        if (/attachment/i.test(headerOf(ph, "Content-Disposition"))) continue;
        if (/multipart\//i.test(pct)) { var t = textOf(ph, pb, depth + 1); if (t) return t; }
        else if (/text\/plain/i.test(pct) && !plain) plain = textOf(ph, pb, depth + 1);
        else if (/text\/html/i.test(pct) && !html) html = textOf(ph, pb, depth + 1);
      }
      return plain || html;
    }
    if (!/text\//i.test(ct)) return "";
    var t2 = enc === "base64" ? decodeB64(body) : enc === "quoted-printable" ? decodeQP(body) : body;
    if (/text\/html/i.test(ct)) t2 = t2.replace(/<(style|script)[\s\S]*?<\/\1>/gi, " ").replace(/<br\s*\/?>|<\/(p|div|tr|li|h\d)>/gi, "\n").replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/g, " ").replace(/&amp;/g, "&").replace(/&#36;|&dollar;/g, "$").replace(/&[a-z#0-9]+;/gi, " ");
    return t2.replace(/[ \t]+/g, " ");
  }
  /** Splits an mbox's text into raw messages (each starts at a line beginning "From "). */
  function splitMbox(text) { return String(text || "").split(/\r?\n(?=From [^\r\n]*\r?\n)/).map(function (m) { return m.replace(/^From [^\r\n]*\r?\n/, ""); }).filter(function (m) { return m.trim(); }); }

  /** perms: {headers, knownBodies, unknownBodies}. messages: parseMessage results. Returns {subs, report}; report.trace
   *  says, message by message, what was done, for the walkthrough the visitor sees. */
  function scanMessages(messages, label, perms, now) {
    var report = { examined: 0, blockedBank: 0, redactions: 0, bodiesRead: 0, accounts: 0, trace: [] }, by = {};
    if (!perms.headers) return { subs: [], report: report, denied: true };
    messages.forEach(function (msg) {
      report.examined++;
      if (guard(msg)) { report.blockedBank++; if (report.trace.length < 400) report.trace.push({ who: domainOf(msg.from), did: "bank" }); return; }
      var d = domainOf(msg.from); if (!d) return;
      var known = CATALOG[d], key = known ? known.name : d;
      var svc = by[key] || (by[key] = { name: key, known: !!known, meta: known || {}, bills: [], trial: null });
      var billing = BILLING_SUBJECT.test(msg.subject || ""), may = billing && (known ? perms.knownBodies : perms.unknownBodies);
      if (!may) { if (report.trace.length < 400) report.trace.push({ who: key, subject: (msg.subject || "").slice(0, 120), did: billing ? "held" : "sender" }); return; }
      report.bodiesRead++;
      var r = redact(msg.readBody ? msg.readBody() : msg.body || ""); report.redactions += r.count;
      if (report.trace.length < 400) report.trace.push({ who: key, subject: (msg.subject || "").slice(0, 120), did: "opened", removed: r.count });
      var text = (msg.subject || "") + " " + r.text, t = msg.t || now;
      var tr = /(\d+)[- ]day free trial/i.exec(text);
      if (tr) { svc.trial = { ends: t + parseInt(tr[1], 10) * DAY, amount: amountOf(text.slice(text.search(/after|then|charged|billed/i) > 0 ? text.search(/after|then|charged|billed/i) : 0)), cycle: cycleOf(text) }; return; }
      var a = amountOf(text);
      if (a != null && a > 0 && a < 5000) svc.bills.push({ t: t, amount: a, cycle: cycleOf(text) });
    });
    var subs = [];
    Object.keys(by).forEach(function (k) {
      var svc = by[k]; report.accounts++;
      var base = { id: "mail|" + label + "|" + svc.name, name: svc.name, source: "mail", from: label, known: svc.known, tier: svc.meta.tier || "mixed", cancel: svc.meta.cancel || null, hint: svc.meta.hint || null, history: [] };
      if (svc.bills.length) {
        svc.bills.sort(function (x, y) { return x.t - y.t; }); var last = svc.bills[svc.bills.length - 1];
        base.status = "paid"; base.amount = last.amount; base.cycle = last.cycle; base.next = rollForward(last.t, last.cycle, now);
        base.history = svc.bills.map(function (b) { return { t: b.t, amount: b.amount }; });
      } else if (svc.trial && svc.trial.ends > now) { base.status = "trial"; base.amount = svc.trial.amount; base.cycle = svc.trial.cycle; base.next = svc.trial.ends; }
      else { base.status = "unconfirmed"; base.amount = null; base.cycle = "month"; base.next = null; }
      subs.push(base);
    });
    return { subs: subs, report: report };
  }

  /* ---------- Source 4: statement lines the visitor cannot place ---------- */
  var DESCRIPTORS = [
    [/APPLE\.COM\s*\/\s*BILL|APL\*\s*ITUNES|ITUNES\.COM|APPLE\s+SERVICES/i, "Apple", "App Store or Apple services. Apple can combine several purchases into one charge."],
    [/GOOGLE\s*\*\s*YOUTUBE/i, "YouTube Premium", "Billed through Google."],
    [/GOOGLE\s*\*\s*GOOGLE\s*ONE|GOOGLE\s+STORAGE/i, "Google One", "Google's storage plan."],
    [/GOOGLE\s*\*/i, "Google Play", "An app or subscription billed through Google Play. The text after the star is usually the app."],
    [/AMZN\s*PRIME|AMAZON\s*PRIME|PRIME\s*VIDEO/i, "Amazon Prime", "Prime membership or a Prime Video channel."],
    [/AMZN|AMAZON/i, "Amazon", "An Amazon order, Prime or a channel. Amazon's Memberships page lists the recurring ones."],
    [/NETFLIX/i, "Netflix", ""], [/SPOTIFY/i, "Spotify", ""], [/ANTHROPIC|CLAUDE\.AI/i, "Claude", ""], [/OPENAI|CHATGPT/i, "ChatGPT", ""],
    [/DISNEY/i, "Disney+", ""], [/CRAVE|BELL\s*MEDIA/i, "Crave", ""], [/ADOBE/i, "Adobe", ""], [/DROPBOX/i, "Dropbox", ""], [/TINDER/i, "Tinder", ""],
    [/MSFT|MICROSOFT/i, "Microsoft", "Often Microsoft 365 or Xbox Game Pass."], [/AUDIBLE/i, "Audible", ""], [/UBER\s*ONE|UBER\s*\*\s*PASS/i, "Uber One", ""],
    [/DOORDASH|DASHPASS/i, "DoorDash DashPass", ""], [/PATREON/i, "Patreon", ""], [/PLAYSTATION|SONY\s*INTERACTIVE/i, "PlayStation", ""],
    [/PAYPAL\s*\*/i, "PayPal", "A merchant paid through PayPal. The text after the star is the merchant. PayPal's automatic payments page lists them."],
    [/SQ\s*\*/i, "Square", "A small business that takes payment through Square. The text after the star is the business."]
  ];
  function lookupLine(line) { for (var i = 0; i < DESCRIPTORS.length; i++) if (DESCRIPTORS[i][0].test(line)) return { name: DESCRIPTORS[i][1], why: DESCRIPTORS[i][2] }; return null; }
  var APPLE_POINTS = [[1.29, "iCloud+ 50 GB"], [3.99, "iCloud+ 200 GB"], [12.99, "iCloud+ 2 TB"], [16.95, "Apple One Individual"], [22.95, "Apple One Family"]];
  /** Does a charge of `amount` fit a price, exactly or with sales tax (4% to 16%) on top? */
  function priceFits(amount, price) { if (price == null || !(price > 0)) return null; if (Math.abs(amount - price) < 0.02) return "exact"; var r = amount / price; return r > 1.04 && r < 1.16 ? "tax" : null; }
  function decodeCharges(text, subs, appleInvoices) {
    var out = [];
    String(text || "").split(/\n/).forEach(function (rawLine) {
      var line = redact(rawLine).text.trim().slice(0, 120); if (!line) return;
      var nums = line.match(/\d{1,5}\.\d{2}(?!\d)/g), amount = nums ? parseFloat(nums[nums.length - 1]) : null, who = lookupLine(line);
      var res = { line: line, amount: amount, biller: who ? who.name : null, kind: "none", matches: [], note: who ? who.why : "" };
      if (who && amount != null) {
        var store = ["Apple", "Google Play", "Amazon", "PayPal"].indexOf(who.name) >= 0;
        var pool = subs.filter(function (s) { return s.amount != null && (s.status === "paid" || s.status === "trial") && (store ? (s.via === who.name || sameName(s.name, who.name)) : sameName(s.name, who.name)); });
        var rc = who.name === "Apple" ? appleReceiptFor(amount, appleInvoices) : null;
        if (rc) { res.kind = "exact"; res.matches = rc.items.map(function (x) { return x.name; }); res.note = "Your Apple receipt of " + new Date(rc.t).toDateString().slice(4) + ": " + rc.items.map(function (x) { return x.name + " (" + x.amount.toFixed(2) + ")"; }).join(", ").slice(0, 300) + "."; out.push(res); return; }
        var one = null; for (var i = 0; i < pool.length; i++) if (priceFits(amount, pool[i].amount)) { one = pool[i]; break; }
        if (one) { res.kind = priceFits(amount, one.amount); res.matches = [one.name]; res.note = res.kind === "tax" ? "Matches " + one.name + " at " + one.amount.toFixed(2) + " plus sales tax." : "Matches " + one.name + "."; }
        else {
          var pair = null;
          for (i = 0; i < pool.length && !pair; i++) for (var j = i + 1; j < pool.length; j++) if (priceFits(amount, pool[i].amount + pool[j].amount)) { pair = [pool[i], pool[j]]; break; }
          if (pair) { res.kind = "sum"; res.matches = [pair[0].name, pair[1].name]; res.note = "Two charges combined: " + pair[0].name + " and " + pair[1].name + "."; }
          else if (who.name === "Apple") {
            var pt = null; for (i = 0; i < APPLE_POINTS.length; i++) if (priceFits(amount, APPLE_POINTS[i][0])) { pt = APPLE_POINTS[i]; break; }
            if (pt) { res.kind = "likely"; res.matches = [pt[1]]; res.note = "Not on your list yet, but this is the usual price of " + pt[1] + (priceFits(amount, pt[0]) === "tax" ? " plus sales tax" : "") + ". Check Settings, your name, iCloud."; }
            else res.note = "Nothing on your list matches this amount. It is most likely an in-app purchase, a rental or a subscription not added yet. reportaproblem.apple.com lists every Apple charge by name.";
          }
          else res.note = "From " + who.name + ", but nothing on your list matches this amount." + (store ? " Add your " + who.name + " list on the Find tab to place it." : "");
        }
      }
      out.push(res);
    });
    return out;
  }

  /* ---------- Source 6: Apple's purchase history (reportaproblem.apple.com), read by the CyberView Scanner extension
     from the page text in the visitor's own signed-in browser. Each receipt is one charge on the card statement: its
     total is the APPLE.COM/BILL amount, its lines say what that charge was for. ---------- */
  var APPLE_SKIP = /^(order id|document no|report a problem|purchase history|billed to|apple account|apple id|load more|search|request a refund|subscriptions|receipt|view receipt|sign out|account|cancel|done|more|less|free|get|pending|refunded)\b/i;
  var CARDISH = /\b(visa|mastercard|master card|amex|american express|discover|interac|apple card|paypal|apple pay|card ending|ending in|[•*·]{2,}\s*\d{2,4})\b/i;
  /** Text of the purchase-history page -> [{t, total, items: [{name, amount}]}], newest first, at most 300. */
  function parseApplePurchases(text, now) {
    var lines = redact(text).text.split(/\r?\n/).map(function (l) { return l.replace(/\s+/g, " ").trim(); }).filter(Boolean);
    var out = [], inv = null, name = [];
    var close = function () { if (inv && inv.items.length) { if (inv.total == null) inv.total = Math.round(inv.items.reduce(function (a, b) { return a + b.amount; }, 0) * 100) / 100; out.push(inv); } inv = null; name = []; };
    for (var i = 0; i < lines.length && out.length < 300; i++) {
      var l = lines[i].slice(0, 160), amt = amountOf(l), when = /\d/.test(l) && l.length < 40 && amt == null ? dateIn(l, now + 400 * DAY) : null;
      if (when && !/[a-z]{3,}\s+[a-z]{3,}\s+[a-z]{3,}/i.test(l.replace(/^[a-z]+day,?\s*/i, ""))) { close(); inv = { t: when > now + DAY ? when - 365 * DAY : when, total: null, items: [] }; continue; }
      if (CARDISH.test(l)) continue;
      if (/^(total|billed|order total|amount)\b/i.test(l)) { var tt = amt != null ? amt : (lines[i + 1] ? amountOf(lines[i + 1]) : null); if (inv && tt != null) inv.total = tt; if (amt == null) i++; continue; }
      if (/^(subtotal|tax|gst|hst|pst|qst|vat|sales tax)\b/i.test(l)) { if (amt == null) i++; continue; }
      if (amt != null) {
        var before = l.slice(0, l.search(/(?:CA|US|C|A|NZ)?\$/)).trim(), nm = (before.length > 1 ? before : name.length === 2 && name[1].toLowerCase().indexOf(name[0].toLowerCase()) === 0 ? name[1] : name.join(" — ")).slice(0, 90);
        if (inv && nm && amt >= 0 && amt < 5000) inv.items.push({ name: nm, amount: amt });
        name = []; continue;
      }
      if (APPLE_SKIP.test(l) && l.length < 30) continue;
      if (/^[\d\s.,:/-]+$/.test(l) || !/[a-z0-9]/i.test(l)) continue;
      if (name.length < 2) name.push(l); else name = [name[1], l];
    }
    close();
    return out.sort(function (a, b) { return b.t - a.t; });
  }
  /** Items that renew: the same name in receipts at least 25 days apart. -> [{name, amount, cycle, last}] */
  function appleRenewals(invoices) {
    var by = {};
    invoices.forEach(function (inv) { inv.items.forEach(function (it) { if (!(it.amount > 0)) return; var k = norm(it.name.split(" — ")[0]) || norm(it.name); (by[k] = by[k] || { name: it.name.split(" — ")[0], seen: [] }).seen.push({ t: inv.t, amount: it.amount }); }); });
    var out = [];
    Object.keys(by).forEach(function (k) {
      var x = by[k]; if (x.seen.length < 2) return; x.seen.sort(function (a, b) { return a.t - b.t; });
      var gap = (x.seen[x.seen.length - 1].t - x.seen[0].t) / (x.seen.length - 1) / DAY; if (gap < 25) return;
      out.push({ name: x.name.slice(0, 80), amount: x.seen[x.seen.length - 1].amount, cycle: gap > 300 ? "year" : gap < 10 ? "week" : "month", last: x.seen[x.seen.length - 1].t });
    });
    return out;
  }
  /** An Apple statement amount -> the receipt with that total (exact, newest first), or null. */
  function appleReceiptFor(amount, invoices) {
    for (var i = 0; i < (invoices || []).length; i++) if (Math.abs(invoices[i].total - amount) < 0.005) return invoices[i];
    return null;
  }

  /* ---------- Source 5: any other bill, pasted as text. Rule-based, no AI model. ---------- */
  var KINDS = [["rent", /\b(rent|lease|tenant|landlord)\b/i], ["mortgage", /\bmortgage\b/i], ["insurance", /\b(insurance|policy|premium|insurer)\b/i],
    ["utility", /\b(electric|electricity|kwh|hydro|power|energy|natural gas|water|sewer|utility)\b/i], ["phone", /\b(wireless|mobile|cellular|phone plan|talk and text)\b/i],
    ["internet", /\b(internet|broadband|fibre|fiber|wi-?fi)\b/i], ["loan", /\b(loan|financing|instalment|installment)\b/i], ["tax", /\b(property tax|tax bill|assessment)\b/i]];
  var KIND_WORDS = { rent: "rent", mortgage: "mortgage payment", insurance: "insurance bill", utility: "utility bill", phone: "phone bill", internet: "internet bill", loan: "loan payment", tax: "tax bill", other: "bill" };
  function parseBill(text, now, nameGiven) {
    var t = redact(text).text, lines = t.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
    var kind = "other"; for (var i = 0; i < KINDS.length; i++) if (KINDS[i][1].test(t)) { kind = KINDS[i][0]; break; }
    var amount = null, due = null, totalRe = /\b(amount due|total due|total amount due|balance due|new balance|payment due|amount owing|total to pay|monthly payment|payment amount|rent due|premium due|total)\b/i;
    for (i = 0; i < lines.length && amount == null; i++) if (totalRe.test(lines[i])) amount = amountOf(lines[i]) != null ? amountOf(lines[i]) : (lines[i + 1] ? amountOf(lines[i + 1]) : null);
    if (amount == null) { var all = (t.match(/\$\s?\d[\d,]*(?:\.\d{2})?/g) || []).map(amountOf).filter(function (x) { return x != null; }); if (all.length) amount = Math.max.apply(null, all); }
    for (i = 0; i < lines.length && due == null; i++) if (/\b(due date|due on|due by|payment due|pay by|withdrawn on|will be withdrawn|next payment)\b/i.test(lines[i])) due = dateIn(lines[i], now) || (lines[i + 1] ? dateIn(lines[i + 1], now) : null);
    var rate = null, rm = /\b(?:interest|rate)\b[^%\n]{0,40}?(\d{1,2}(?:\.\d{1,3})?)\s?%/i.exec(t) || /(\d{1,2}(?:\.\d{1,3})?)\s?%[^\n]{0,30}\b(?:interest|rate|fixed|variable)\b/i.exec(t);
    if (rm) rate = parseFloat(rm[1]);
    var autopay = /\b(pre-?authori[sz]ed|automatic payment|autopay|auto-?pay|automatic withdrawal|will be withdrawn)\b/i.test(t) ? true : null;
    var breakdown = [];
    lines.forEach(function (l) { if (breakdown.length >= 6 || totalRe.test(l)) return; var a = amountOf(l), lab = l.replace(/(?:CA|US|C)?\$\s?[\d,]+(?:\.\d{2})?.*$/, "").replace(/[.:\-–\s]+$/, "").trim();
      if (a != null && lab.length > 2 && lab.length < 50 && !/\b(account|card|balance forward|previous|payment received|thank you)\b/i.test(lab)) breakdown.push({ label: lab, amount: a }); });
    var guessName = nameGiven || (lines.filter(function (l) { return /^[A-Z][A-Za-z&.' -]{2,40}$/.test(l) && !totalRe.test(l) && !/\b(bill|statement|invoice|account|page)\b/i.test(l); })[0] || "");
    var word = KIND_WORDS[kind], plain = [];
    plain.push("This is your " + word + (guessName ? " from " + guessName : "") + ".");
    if (amount != null) plain.push("You pay " + money(amount) + (due ? ", due " + dayName(due) : "") + ".");
    if (autopay) plain.push("It is taken automatically, so you do not need to pay it by hand.");
    if (breakdown.length) plain.push("The biggest part is " + breakdown.slice().sort(function (a, b) { return b.amount - a.amount; })[0].label.toLowerCase() + ".");
    var watch = [];
    if (/\b(rate (change|increase)|renewal|term ends|maturity)\b/i.test(t)) watch.push("The bill mentions a renewal or rate change. Check the date it takes effect.");
    if (/\b(late (fee|payment charge)|interest charged|penalty)\b/i.test(t)) watch.push("There is a late fee or interest charge on this bill.");
    if (/\b(increase|new rate|price change)\b/i.test(t)) watch.push("The bill mentions an increase.");
    return { biller: guessName.slice(0, 80), kind: kind, amount: amount, cycle: cycleOf(t), due: due, autopay: autopay, rate: rate, breakdown: breakdown, plain: plain, watch: watch };
  }

  /* ---------- Insights ---------- */
  function priceRise(sub) { var h = sub.history || []; if (h.length < 2) return null; var a = h[h.length - 2].amount, b = h[h.length - 1].amount; return b > a ? { from: a, to: b } : null; }
  var OVERLAP = [["Music streaming", /spotify|apple music|youtube (music|premium)|tidal|deezer|amazon music/i], ["Cloud storage", /icloud|google one|dropbox|onedrive|microsoft 365/i],
    ["VPN", /vpn|surfshark/i], ["Password manager", /1password|lastpass|dashlane|bitwarden/i], ["AI assistant", /claude|chatgpt|gemini|copilot/i],
    ["Video streaming", /netflix|disney|crave|hulu|max\b|paramount|peacock|prime video/i], ["Delivery pass", /dashpass|uber one|instacart|skip/i],
    ["Meal kit", /hellofresh|chefs plate|goodfood/i], ["Meditation app", /\bcalm\b|headspace/i]];
  function share(s) { return s.share == null ? 1 : s.share; }
  function mine(s) { return monthly(s.amount, s.cycle) * share(s); }
  function overlaps(subs) {
    var out = [];
    OVERLAP.forEach(function (o) {
      var g = subs.filter(function (s) { return !s.bill && (s.status === "paid" || s.status === "trial") && s.amount != null && o[1].test(s.name); });
      if (o[0] === "Video streaming" ? g.length > 2 : g.length > 1) out.push({ label: o[0], names: g.map(function (s) { return s.name; }), save: Math.min.apply(null, g.map(mine)) });
    });
    return out;
  }

  /** How to cancel one subscription, by who bills it. */
  function cancelSteps(s) {
    var n = s.name;
    if (s.via === "Apple" || n === "Apple") return ["On your iPhone, open Settings and tap your name at the top.", "Tap Subscriptions.", "Tap " + n + ".", "Tap Cancel Subscription, then Confirm. If there is no Cancel button, it is already cancelled and ends on the date shown."];
    if (s.via === "Google Play") return ["Open the Google Play app and tap your profile picture.", "Tap Payments and subscriptions, then Subscriptions.", "Tap " + n + ".", "Tap Cancel subscription and follow the prompts."];
    if (s.via === "Amazon") return ["On Amazon, open Account, then Memberships and subscriptions.", "Find " + n + " and choose Manage or Cancel subscription.", "Confirm. Amazon shows the date it ends."];
    if (s.via === "PayPal") return ["In PayPal, open Settings, Payments, Automatic payments.", "Select " + n + ".", "Choose Cancel. This stops PayPal paying it.", "Cancel with " + n + " directly too, so the account itself closes."];
    if (s.via === "Google") return ["Open your Google account: Payments and subscriptions, then Subscriptions.", "Choose " + n + ", then Manage.", "Choose Cancel and confirm."];
    if (s.bill) return ["Bills like this are usually stopped by contacting " + n + " directly, not by cancelling online.", "Ask what notice they need and whether there is a fee to end early.", "Keep the confirmation in writing."];
    if (s.cancel || (catalogFor(n) || {}).cancel) return ["Open the cancel page below and sign in.", "Choose Cancel and decline the offers to stay.", "Keep the confirmation email. No email usually means it did not go through."];
    return ["Sign in to " + n + " on its website, not the app.", "Look under Account, Billing, Membership or Plan.", "Choose Cancel. If there is no option, it is probably billed through Apple, Google Play or PayPal: check those lists.", "Keep the confirmation email."];
  }

  /* ---------- Ask: answers from the visitor's own list, by rule. No AI model, nothing sent. ---------- */
  function money(n) { return "$" + Number(n).toFixed(2); }
  function dayName(t) { var d = new Date(t); return d.toLocaleDateString("en-CA", { month: "long", day: "numeric" }); }
  function inDays(t, now) { return Math.max(0, Math.ceil((t - now) / DAY)); }
  function answer(q, subs, now) {
    var s = String(q || "").toLowerCase(), live = subs.filter(function (x) { return (x.status === "paid" || x.status === "trial") && !x.bill; });
    var bills = subs.filter(function (x) { return x.bill && x.status === "paid"; });
    if (!subs.length) return "Your list is empty. Start on the Find tab: paste your Apple or Google Play subscriptions screen, or add a saved-passwords export.";
    var named = null; subs.forEach(function (x) { var n = norm(x.name); if (n.length > 2 && norm(s).indexOf(n) >= 0 && (!named || n.length > norm(named.name).length)) named = x; });
    if (/\bcancel\b|\bstop\b|get rid/.test(s) && named) return "To cancel " + named.name + ":\n" + cancelSteps(named).map(function (t, i) { return (i + 1) + ". " + t; }).join("\n");
    if (/trial/.test(s)) { var tr = live.filter(function (x) { return x.status === "trial"; }); return tr.length ? tr.map(function (x) { return x.name + ": free trial ends in " + inDays(x.next, now) + " days" + (x.amount != null ? ", then " + money(x.amount) + " a " + x.cycle : "") + "."; }).join("\n") : "No free trials on your list right now."; }
    if (/twice|double|duplicate|overlap|same thing/.test(s)) { var ov = overlaps(subs); return ov.length ? ov.map(function (o) { return o.label + ": " + o.names.join(" and ") + ". Dropping one saves at least " + money(o.save * 12) + " a year."; }).join("\n") : "Nothing on your list does the same job twice."; }
    if (/price|went up|increase|raised/.test(s)) { var pr = live.filter(priceRise); return pr.length ? pr.map(function (x) { var r = priceRise(x); return x.name + " went from " + money(r.from) + " to " + money(r.to) + "."; }).join("\n") : "No price increases found in what you have added."; }
    var m = /(\d+)\s*(day|week|month)/.exec(s), win = m ? +m[1] * (m[2] === "week" ? 7 : m[2] === "month" ? 30 : 1) : /week/.test(s) ? 7 : /month/.test(s) ? 30 : /today|tomorrow/.test(s) ? 1 : null;
    if (/renew|coming|due|charge|charged|next/.test(s) && win != null) {
      var soon = subs.filter(function (x) { return (x.status === "paid" || x.status === "trial") && x.next && x.next - now <= win * DAY && x.next >= now - DAY; }).sort(function (a, b) { return a.next - b.next; });
      return soon.length ? "In the next " + win + " days:\n" + soon.map(function (x) { return x.name + ", " + (x.amount != null ? money(x.amount) : "price unknown") + ", in " + inDays(x.next, now) + " days" + (x.status === "trial" ? " (trial ends)" : "") + "."; }).join("\n") + "\nTotal " + money(soon.reduce(function (a, x) { return a + (x.amount || 0) * share(x); }, 0)) + "." : "Nothing on your list renews in the next " + win + " days.";
    }
    if (/save|cut|expensive|biggest|most|cancel/.test(s)) {
      var top = live.filter(function (x) { return x.amount != null; }).sort(function (a, b) { return mine(b) - mine(a); }).slice(0, 3);
      return top.length ? "Your three biggest subscriptions:\n" + top.map(function (x) { return x.name + ": " + money(mine(x) * 12) + " a year."; }).join("\n") + "\nCancelling all three would save " + money(top.reduce(function (a, x) { return a + mine(x) * 12; }, 0)) + " a year. Ask how to cancel any of them by name." : "Nothing on your list has a confirmed price yet.";
    }
    if (/bill|rent|mortgage|utility|insurance/.test(s)) return bills.length ? "Your bills come to " + money(bills.reduce(function (a, x) { return a + mine(x); }, 0)) + " a month:\n" + bills.map(function (x) { return x.name + ": " + money(x.amount) + " a " + x.cycle + "."; }).join("\n") : "No bills added yet. Paste one on the Find tab.";
    if (/total|how much|spend|spending|cost/.test(s)) { var mo = live.reduce(function (a, x) { return a + mine(x); }, 0); return "You pay about " + money(mo * 12) + " a year (" + money(mo) + " a month) across " + live.filter(function (x) { return x.amount != null; }).length + " subscriptions with a confirmed price." + (bills.length ? " Bills are on top of that." : ""); }
    if (named) return named.name + ": " + (named.amount != null ? money(named.amount) + " a " + named.cycle : "price not confirmed") + (named.next ? ", next charge in " + inDays(named.next, now) + " days" : "") + ". Ask how to cancel it if you want to stop it.";
    var who = lookupLine(q); if (who) return "That looks like " + who.name + ". " + (who.why || "") + " Put the amount on the Find tab's statement lines box to match it to your list.";
    return "I can answer from your list: what renews in the next week or month, your total, your biggest subscriptions, free trials, price increases, what you pay for twice, your bills, and how to cancel something by name.";
  }

  var api = { DAY: DAY, CATALOG: CATALOG, reg: reg, registrable: registrable, domainOf: domainOf, redact: redact, guard: guard, cycleOf: cycleOf, amountOf: amountOf,
    monthly: monthly, rollForward: rollForward, dateIn: dateIn, norm: norm, sameName: sameName, mergeEntry: mergeEntry, catalogFor: catalogFor,
    parseStoreText: parseStoreText, sitesFromPasswordExport: sitesFromPasswordExport, parseMessage: parseMessage, splitMbox: splitMbox, scanMessages: scanMessages,
    lookupLine: lookupLine, decodeCharges: decodeCharges, parseApplePurchases: parseApplePurchases, appleRenewals: appleRenewals, appleReceiptFor: appleReceiptFor, parseBill: parseBill, priceRise: priceRise, overlaps: overlaps, share: share, mine: mine,
    cancelSteps: cancelSteps, answer: answer, money: money, dayName: dayName, inDays: inDays, KIND_WORDS: KIND_WORDS };
  if (typeof module !== "undefined" && module.exports) module.exports = api; else root.SubsLib = api;
})(this);
