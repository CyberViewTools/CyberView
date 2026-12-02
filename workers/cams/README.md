# World cams image relay (Worker `cyberview`)

Image relay for the World cams layer. The page asks for `/api/cams/img/<src>/<id>`; the Worker looks the id up in
`https://cyberview.tools/data/cams-img.json` (built from `config/cams-sources.json`), fetches that image itself, and
returns it from cyberview.tools with a 60-second cache. It sends nothing of the visitor upstream and never takes a URL from the request.

Deploy: Cloudflare Workers Builds, Worker `cyberview`, connected to this repository at its root (config: `wrangler.toml`
at the repository root), production branch `main`, deploy command `npx wrangler deploy`. Every merge to `main` redeploys it;
pull requests get a preview build. No secrets are needed.

Tests: `node --test tests/unit/cams-worker.test.mjs` (part of `npm run unit`).
