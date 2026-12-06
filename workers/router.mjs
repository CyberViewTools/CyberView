// The CyberView Worker ("cyberview" in wrangler.toml): one script, two routes on cyberview.tools.
//   /api/cams/*  the World cams image relay (workers/cams)
//   /api/pq/*    the post-quantum check on the Tools page (workers/pq)
// and a cron trigger (workers/clock): starts the no-AI collection every 15 minutes, since GitHub's own schedule runs late.
import cams from "./cams/src/index.mjs";
import pq from "./pq/src/index.mjs";
import clock from "./clock/src/index.mjs";

export default {
  fetch(req, env, ctx) {
    return new URL(req.url).pathname.startsWith("/api/pq/") ? pq.fetch(req, env, ctx) : cams.fetch(req, env, ctx);
  },
  scheduled(event, env, ctx) {
    return clock.scheduled(event, env, ctx);
  },
};
