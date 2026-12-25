// The CyberView Worker ("cyberview" in wrangler.toml): one script, three routes on cyberview.tools.
//   /api/cams/*  the World cams image relay (workers/cams)
//   /api/pq/*    the post-quantum check on the Tools page (workers/pq)
//   /.well-known/http-message-signatures-directory   the collectors' Web Bot Auth public keys (workers/botdir)
// and a cron trigger (workers/clock): starts the no-AI collection every 15 minutes, since GitHub's own schedule runs late.
import cams from "./cams/src/index.mjs";
import pq from "./pq/src/index.mjs";
import { directory, PATH as BOT_DIR } from "./botdir/src/index.mjs";
import clock from "./clock/src/index.mjs";

export default {
  fetch(req, env, ctx) {
    const { pathname } = new URL(req.url);
    if (pathname === BOT_DIR) return directory(req, env);
    return pathname.startsWith("/api/pq/") ? pq.fetch(req, env, ctx) : cams.fetch(req, env, ctx);
  },
  scheduled(event, env, ctx) {
    return clock.scheduled(event, env, ctx);
  },
};
