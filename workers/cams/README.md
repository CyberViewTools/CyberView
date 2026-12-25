# World cams image relay (Worker `cyberview`)

Image relay for the World cams layer. The page asks for `/api/cams/img/<src>/<id>`; the Worker looks the id up in
`https://cyberview.tools/data/cams-img.json` (built from `config/cams-sources.json`), fetches that image itself, and
returns it from cyberview.tools with a 60-second cache. It sends nothing of the visitor upstream and never takes a URL from the request.

The allowlist is `config/cams-sources.json` itself, bundled into the Worker at deploy (the workflow redeploys when that file
changes): a source is served only while it is `enabled`, only from its `img_hosts`, only on a path matching `img_path`, and
with no query string unless the source pins the exact shape in `img_query` (both patterns anchored with `^` and `$`; today
Madrid's version number and Vitoria-Gasteiz's camera id). Redirects are refused, so an address that sends the relay elsewhere
shows "not available". The image is labelled by its own first bytes (JPEG, PNG, GIF, WebP)
when they show a format, because some operators send one format under another's name. Adding a source needs no change here: its entry in the config is the change. The allowlist test is the
same one the collector uses (`imgAllowed` in `scripts/cams.mjs`); the unit tests hold the two to one answer.

Deploy: from GitHub, `.github/workflows/cams-worker.yml` runs `npx wrangler deploy` (config: `wrangler.toml` at the
repository root, Worker `cyberview`) after the Worker's unit tests, on every merge to `main` that touches the Worker, and by
hand (Run workflow). It needs the repository secret `CLOUDFLARE_API_TOKEN` ("Edit Cloudflare Workers" template, account plus
the cyberview.tools zone).

Tests: `node --test tests/unit/cams-worker.test.mjs` (part of `npm run unit`).
