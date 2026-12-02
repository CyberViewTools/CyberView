# World cams image relay (Worker `cyberview`)

Image relay for the World cams layer. The page asks for `/api/cams/img/<src>/<id>`; the Worker looks the id up in
`https://cyberview.tools/data/cams-img.json` (built from `config/cams-sources.json`), fetches that image itself, and
returns it from cyberview.tools with a 60-second cache. It sends nothing of the visitor upstream and never takes a URL from the request.

Deploy: from GitHub, `.github/workflows/cams-worker.yml` runs `npx wrangler deploy` (config: `wrangler.toml` at the
repository root, Worker `cyberview`) after the Worker's unit tests, on every merge to `main` that touches the Worker, and by
hand (Run workflow). It needs the repository secret `CLOUDFLARE_API_TOKEN` ("Edit Cloudflare Workers" template, account plus
the cyberview.tools zone).

Tests: `node --test tests/unit/cams-worker.test.mjs` (part of `npm run unit`).
