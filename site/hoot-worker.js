// Hoot's worker (owner, 2026-11-29). Loads Hoot's notes (data/hoot.json) once and answers questions with the engine
// (hoot-engine.js), off the page's main thread so typing never stutters. Nothing a visitor types leaves the browser:
// the only request this worker makes is for the public notes file. No AI model.
importScripts("hoot-engine.js");
var data = null, loading = null;
function load() {
  if (!loading) {
    loading = fetch("data/hoot.json", { cache: "no-cache" })
      .then(function (r) { return r.ok ? r.json() : null; })
      .catch(function () { return null; })
      .then(function (d) { data = d && d.kb && d.brain ? d : null; if (!data) loading = null; return data; });
  }
  return loading;
}
self.onmessage = function (ev) {
  var m = ev.data || {};
  load().then(function (d) {
    var reply;
    try {
      reply = self.HootEngine.answer(d && d.kb, (d && d.brain) || {}, String(m.q == null ? "" : m.q).slice(0, 500),
        { now: Date.now(), hour: typeof m.hour === "number" ? m.hour : new Date().getHours(), lang: "en", seen: !!m.seen, page: String(m.page || "").slice(0, 40) });
    } catch (e) {
      reply = { intent: null, mood: "calm", parts: [{ kind: "text", text: "Something went wrong on my perch. Try that again?" }], chips: [] };
    }
    var st = null; try { st = d ? self.HootEngine.stats(d.kb, Date.now()) : null; } catch (e) { st = null; }
    self.postMessage({ id: m.id, reply: reply, built_at: d ? d.built_at : "", stats: st });
  });
};
load();
