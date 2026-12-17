// CyberView Subscription Scanner: the background worker. It opens each place the person turned on, in a background tab
// of their own browser, runs that place's reader on the page, closes the tab and holds the result in the browser's
// session memory (storage.session: memory only, never written to disk) for up to ten minutes, until the tracker page
// takes it once. It makes no network request of its own and sends nothing anywhere.
"use strict";
if (typeof importScripts === "function") importScripts("sources.js");
var B = typeof browser !== "undefined" ? browser : chrome;
var HOLD_MS = 10 * 60 * 1000, TRACKER = "https://cyberview.tools/tool-subs.html#find";
var running = false;

function waitForLoad(tabId, ms) {
  return new Promise(function (resolve) {
    var done = false, t = setTimeout(finish, ms);
    function finish() { if (done) return; done = true; clearTimeout(t); B.tabs.onUpdated.removeListener(on); resolve(); }
    function on(id, info) { if (id === tabId && info.status === "complete") setTimeout(finish, 1500); }
    B.tabs.onUpdated.addListener(on);
  });
}
async function progress(text) { try { await B.storage.session.set({ status: { text: String(text).slice(0, 200), at: Date.now(), running: running } }); } catch (e) {} }

async function readOne(src) {
  if (!(await B.permissions.contains({ origins: [src.origin] }))) return { status: "off" };
  var tab = await B.tabs.create({ url: src.url, active: false });
  try {
    await waitForLoad(tab.id, 30000);
    var res = await B.scripting.executeScript({ target: { tabId: tab.id }, files: ["lib/tool-subs-lib.js", src.reader] });
    var r = res && res[res.length - 1] && res[res.length - 1].result;
    if (!r || typeof r !== "object") throw new Error("no result");
    if (r.signin) { await B.tabs.update(tab.id, { active: true }); tab = null; return { status: "signin" }; }
    return r;
  } catch (e) {
    // the page could not be read: most often the site sent the tab to its sign-in page, which the scanner has no
    // permission to touch. Show the person that tab so they can sign in, then scan again.
    try { await B.tabs.update(tab.id, { active: true }); tab = null; } catch (e2) {}
    return { status: "signin" };
  } finally { if (tab) { try { await B.tabs.remove(tab.id); } catch (e3) {} } }
}

async function scan(ids) {
  if (running) return { busy: true };
  running = true;
  var pkg = { v: 1, at: Date.now(), sources: {} };
  try {
    for (var i = 0; i < CV_SOURCES.length; i++) {
      var s = CV_SOURCES[i]; if (ids.indexOf(s.id) < 0) continue;
      await progress("Reading " + s.title + "…");
      pkg.sources[s.id] = await readOne(s);
    }
    await B.storage.session.set({ pending: pkg });
    running = false; await progress("Done. Opening your tracker…");
    var got = Object.keys(pkg.sources).some(function (k) { return pkg.sources[k].status === "ok"; });
    if (got) await B.tabs.create({ url: TRACKER, active: true });
    return { ok: true, sources: Object.keys(pkg.sources).reduce(function (o, k) { o[k] = pkg.sources[k].status; return o; }, {}) };
  } finally { running = false; }
}

async function take() {
  var o = await B.storage.session.get("pending"), p = o && o.pending;
  await B.storage.session.remove("pending");
  if (!p || !(Date.now() - p.at < HOLD_MS)) return null;
  return p;
}

B.runtime.onMessage.addListener(function (msg, sender, reply) {
  if (!msg || typeof msg !== "object") return false;
  var fromPopup = sender && sender.id === B.runtime.id && !sender.tab;
  var fromTracker = sender && sender.id === B.runtime.id && sender.tab && typeof sender.url === "string" && sender.url.indexOf("https://cyberview.tools/tool-subs.html") === 0;
  if (msg.t === "scan" && fromPopup && Array.isArray(msg.ids)) { scan(msg.ids.filter(function (x) { return typeof x === "string"; })).then(reply, function () { reply({ ok: false }); }); return true; }
  if (msg.t === "take" && fromTracker) { take().then(reply, function () { reply(null); }); return true; }
  return false;
});
