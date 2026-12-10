// Cloudflare's TCP socket API, loaded by workers/pq/src/index.mjs only when the probe route runs, so the rest of the Worker
// (and the Node unit tests, where "cloudflare:sockets" does not exist) never depends on it.
export { connect } from "cloudflare:sockets";
