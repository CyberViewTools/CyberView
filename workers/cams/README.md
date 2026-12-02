# cyberview-cams

Image relay for the World cams layer. The page asks for `/api/cams/img/<src>/<id>`; the Worker looks the id up in
`https://cyberview.tools/data/cams-img.json` (built from `config/cams-sources.json`), fetches that image itself, and
returns it from cyberview.tools with a 60-second cache. It sends nothing of the visitor upstream and never takes a URL from the request.

Deploy: Cloudflare dashboard → Workers & Pages → Create → Import a repository → `CyberViewTools/CyberView`,
root directory `workers/cams`, production branch `main`. Every merge to `main` then redeploys it. No secrets are needed.

Tests: `node --test tests/unit/cams-worker.test.mjs` (part of `npm run unit`).
