# World cams (phase 1) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A "World cams" layer on the globe: official agency cameras, toggled in the layers panel, each opened as a still image served from cyberview.tools through our own Cloudflare Worker, so no camera operator ever sees a visitor.

**Architecture:** `scripts/cams.mjs` (no AI) reads each source in `config/cams-sources.json` once a day (feeds.yml) into `data/cams/cameras.json`. `scripts/build.mjs` validates it into `site/data/cams.json`, which is kept out of the bundle and loaded only when the layer is turned on. A Worker at `cyberview.tools/api/cams/img/{src}/{id}` looks the id up in the published `cams.json`, fetches that image server-side with no visitor headers, and caches it at the edge. The CSP is unchanged.

**Tech Stack:** Node 22 ESM scripts and `node --test`, the vanilla JS and D3 globe in `site/app.js`, a Cloudflare Worker (module syntax, wrangler), and the Playwright browser suite.

**Spec:** `docs/superpowers/specs/2026-12-01-world-cams-design.md`

## Global Constraints

- No visitor request ever goes to a camera host. `img-src` stays `'self' data:`, and `connect-src` stays as it is.
- The Worker fetches only `img` URLs found in its own copy of `cams.json`, and only on that source's `img_hosts`. It never fetches a URL a request supplies. It sends no cookie, referrer or client IP upstream and returns only `image/*` bodies of 2 MB or less.
- The layer is off by default, drawn in neutral dashed ink, and labelled "context, not a cyber event" (CLAUDE.md rule 9).
- Sources at launch are only those whose real feed has been read: TfL JamCams and Caltrans districts 1–12. Ontario 511 needs a key, and DriveBC could not be reached from here; both are listed as `enabled:false` with the reason.
- Every record passes through a `clean*()` function with length limits, and DOM is built from nodes only (no innerHTML) (rules 1, 2).
- Canadian spelling. Bump `BUILD.version` in site/app.js. Docs (layout.md, about.json, privacy.html with `legal_updated`) go in the same PR.
- Commits are authored by `Xander Hutchison <xanderhutch@users.noreply.github.com>`, with no AI attribution.

## Review Focus

- The Worker receives a path for an id not in the list, or an id containing `../`, `%2F` or a URL: it returns 404 and fetches nothing.
- The upstream returns HTML, a 5 MB file or a redirect to another host: the Worker returns 502 and nothing reaches the visitor.
- One source fails or changes shape: its old cameras are kept, marked stale, and the other sources still update.
- About 4,000 pins at globe zoom: they are drawn as grid-cell clusters with counts, never all at once.
- The Worker is not deployed yet (404 from `/api/cams/…`): the card says the image is unavailable, and the page keeps working.

---

### Task 1: Camera sources and collector

**Files:** Create `config/cams-sources.json`, `scripts/cams.mjs`, `tests/unit/cams.test.mjs`, `tests/fixtures/cams/tfl.json`, `tests/fixtures/cams/caltrans-d4.json` (records copied verbatim from the live feeds on 2026-12-02). Modify `.github/workflows/feeds.yml` to add a daily-gated, `continue-on-error` step.

**Interfaces:** Produces `parseTfl(json) -> Cam[]`, `parseCaltrans(json, district) -> Cam[]`, `mergeSource(oldItems, newItems|Error) -> {items, ok, error}`, with `Cam = {id, src, name, lat, lng, img, page, refresh_s}`. The id matches `/^[A-Za-z0-9._-]{1,60}$/`. Output: `data/cams/cameras.json` `{fetched_at, sources:{<src>:{ok,error,fetched_at,count}}, items:Cam[]}`.

- [ ] Tests: TfL fixture gives 2 cams with ids `00002.00865` and `00001.02151` and img `https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00002.00865.jpg`; `available:"false"` is dropped. Caltrans fixture gives `id` `d4-tv102i580westofsr24` with name `TV102 -- I-580 : West of SR-24` and refresh 300; `inService:"false"` is dropped; an img host not in config is dropped. A wrong shape throws `bad_shape`. `mergeSource(old, Error)` keeps old and sets ok false.
- [ ] Implement. Run `node --test tests/unit/cams.test.mjs` until it passes, then commit.

### Task 2: Build output

**Files:** Modify `scripts/build.mjs` to write `site/data/cams.json` (`{built_at, sources, attributions, items}`, capped at 20,000, each item revalidated against config hosts). Keep it out of `bundle.json`. Test in `tests/unit/cams.test.mjs` (`cleanCamsForSite`, exported from scripts/cams.mjs).

- [ ] Test: an item with a non-https img, an off-list host, lat 91 or an id with `/` is dropped.
- [ ] Implement, run `npm run build && npm run unit`, then commit.

### Task 3: Image Worker

**Files:** Create `workers/cams/src/index.mjs`, `wrangler.toml` at the repository root, Worker `cyberview` (route `cyberview.tools/api/cams/*`), `tests/unit/cams-worker.test.mjs`, `.github/workflows/cams-worker.yml` (deploy on main for `workers/cams/**`; skipped with a notice when `CLOUDFLARE_API_TOKEN` is not set).

**Interfaces:** `export default { fetch(req, env, ctx) }` plus pure exports `parsePath(pathname) -> {src,id}|null` and `lookup(list, src, id, cfg) -> url|null`. The list comes from `https://cyberview.tools/data/cams.json` (cache 1 h).

- [ ] Tests: `parsePath("/api/cams/img/tfl/00001.07450")` returns `{src:"tfl",id:"00001.07450"}`; `..`, `%2F`, empty or extra segments return null; `lookup` refuses unknown ids and off-host URLs; a handler with a stubbed `fetch` returns 404 for an unknown id, 502 for `text/html` or more than 2 MB, and 200 with `cache-control: public, max-age=60` and no `set-cookie`. The upstream request has no `cookie`, `referer`, `cf-connecting-ip` or `x-forwarded-for`. Non-GET returns 405.
- [ ] Implement, run the unit tests, then commit.

### Task 4: Globe layer

**Files:** Modify `site/app.js` (CTX_DEFS `cams`, `cleanCams`, lazy `loadCams()` on first toggle, `drawCams()` gridding by screen cell, camera card, BUILD bump) and `site/index.html` CSS. Modify `tests/test_all.py` to add a browser check.

- [ ] Browser test: the layer is off at load with no request for `data/cams.json`; toggling on fetches it once and draws `.camm` marks; opening one shows `.camcard img` with src starting `/api/cams/img/`; there are no console errors; and no request goes to any host but the page's own.
- [ ] Implement, run `npm run ci`, then commit.

### Task 5: Docs and policy

**Files:** `config/about.json` (context entry covers `cams`), `docs/layout.md`, `legal/privacy.html` and `config/site.json` `legal_updated`, `README.md` if it lists layers.

- [ ] Run `npm run about && npm run docs && npm run security`, commit, then open the PR.
