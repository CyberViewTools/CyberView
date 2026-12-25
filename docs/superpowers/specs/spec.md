# World cams layer — design

Date: 2026-12-01 · Status: awaiting owner approval

## Intent

A "World cams" context layer on the CyberView globe, toggled from the Map layers panel like the
IODA, GDACS and grid layers. Tapping a camera shows its latest still image, where it is, who runs
it and a link to the source. The owner wants a world-cams layer (comparable to the CCTV layer
on osirisai.live) and has approved loosening the CSP so camera images can load.

## Goals

- Public cameras worldwide on the map, behind one toggle (off by default).
- Official government traffic and weather cameras first, with Windy Webcams filling the rest of the world.
- No API key in the page. No added Claude or AI usage.
- Visitors' IPs never reach a camera operator or Windy: every camera image is fetched by CyberView's own
  Cloudflare Worker and served from cyberview.tools (owner, 2026-12-01).

## Non-goals

- Live video. Neither source offers it on a free tier.
- Recording, archiving or analysing camera images.
- Linking cameras to cyber events. Cameras are context and never count as events.

## Anti-goals (a failure even if it works)

- Showing unsecured or private cameras (Insecam-style lists). Only cameras their operator publishes on purpose.
- A page that calls third parties on load, or a Windy key visible in the page source.
- A globe that stutters because tens of thousands of pins are drawn at once.

## Approaches considered

- A. Official agency cams only: free, no key, stable image URLs, zero running cost; thin outside North America, the UK and parts of Asia.
- B. Windy Webcams only: about 65k cameras worldwide; free-tier image links expire after 10 minutes, so a key-holding proxy is needed, and every image must link to Windy.
- **C. Both (chosen by the owner).** Build A first, then add Windy through a Cloudflare Worker.

## Design

### Phase 1: official cams (no key)

- New `scripts/cams.mjs`, no AI, run from the existing `feeds.yml` workflow once a day (camera lists rarely
  change). It writes `data/context/cams.json` in the same shape as the other context files
  (`{ layer, source, fetched_at, ok, error, items[] }`), keeping the old items with `ok:false` when a source fails.
- Item: `{ id, src, name, lat, lon, img, page, operator, country, refresh_s }`, all cleaned and length-limited.
  `img` must be https and on that source's allow-listed host.
- First sources to evaluate (each kept only if its feed is open, keyless and allows display with attribution):
  Ontario 511, DriveBC, Québec 511, Alberta 511, Caltrans, NYC DOT, TfL JamCams, Singapore LTA (data.gov.sg),
  Hong Kong Transport Department. The builder records each one's licence line in `config/cams-sources.json`.
- `site/app.js`: add `cams` to `CTX_DEFS` with `clean` and `draw` functions following the grid layer's pattern.
  Neutral ink with a camera glyph, no category colour (rule 4). Camera counts appear in the layers panel only.
- Density: at globe zoom, cameras group into cells with a count. Single pins appear once zoomed in. The
  builder picks the cell size by measuring frame time.
- Tap or click on a pin opens a small glass card with the image, loaded from `/api/cams/img/{src}/{id}`
  (refreshed while the card is open at the source's interval), name, operator, "updated X ago" and a source link.
  Images stay at their original size or smaller.

### Image proxy (Cloudflare Worker, needed from phase 1)

- Worker on the cyberview.tools zone at `/api/cams/*`. `GET /api/cams/img/{src}/{id}` looks the camera up in the
  published `cams.json`, fetches that exact image URL server-side (never a URL supplied by the visitor, to prevent SSRF), checks it is
  an image under 2 MB, and returns it from cyberview.tools. It sends no visitor headers (no IP, cookies or referrer) upstream.
- Edge cache for each image is the source's refresh interval (60 s at least), so one upstream fetch serves every viewer.
  Rate-limit per IP. GET only.
- Kept only for sources whose licence allows redisplay (open-government licences generally do). The builder records this in
  `config/cams-sources.json`.

### Phase 2: Windy Webcams (via Worker)

- A Cloudflare Worker on the cyberview.tools zone at `/api/cams/*`, so `connect-src` stays `'self'`.
  - `GET /api/cams/windy?bbox=…&zoom=…` proxies Windy's map-clusters endpoint with the key from a Worker secret and
    returns only id, lat, lon and title.
  - `GET /api/cams/windy/{id}` returns a fresh preview URL plus the Windy webcam page URL when a pin is opened.
  - Cache responses at the edge (cluster lists 1 h, image lookups 5 min), rate-limit per IP, and accept only GET from the site's origin.
- Each Windy image links to its Windy webcam page and is labelled "Webcam by Windy.com", as their terms require.
- The page asks for Windy cameras only for the visible area and only while the layer is on.
- If official and Windy pins fall within about 50 m, show only the official one.

### CSP

- No change. Images come from cyberview.tools itself, so `img-src 'self' data:` stays as it is (this replaces
  the earlier plan to allow camera hosts).

### Housekeeping

- Add a `config/about.json` entry, which `about.mjs check` requires.
- Privacy policy: camera images come through CyberView's own server, so camera operators never see visitors.
- Unit tests for the parsers and the cleaner, using real feed samples saved as fixtures from the live sources (owner rule: test data from the sources).
  Add a browser test for toggle on/off, card open and the CSP check.

### More sources (2026-12-25)

- Sources are added from replies captured from each source, after its terms and robots.txt are read. A source is enabled only
  once one of its images has been fetched; until then it is in `config/cams-sources.json` with `enabled: false` and `why_not`.
- Format readers (ArcGIS layer query, GeoJSON/WFS, JSON arrays, CSV, KML, DATEX II) with a field map per source in config
  replace one parser per source. ArcGIS paging follows the layer's own maxRecordCount at run time.
- A query string in an image address stays refused, except in the exact shape a source pins (`img_query`), checked by the
  collector, the build and the Worker alike. Sources whose image address changes with every capture (Singapore, NOAA buoys)
  stay off: the relay's table is daily, and a live lookup would be a different relay.
- The list is capped at 20,000 cameras and 5,000 a source; past the total, every source is cut to the same ceiling and the
  page says how many are not shown. The page tests each camera against the far side of the globe without trigonometry,
  projects only the near side and makes marks only for cells on screen. The selector is by country, then source.

## Decided by the owner

- World-cams layer with a toggle, approach C, and a looser CSP for camera image hosts.
- He will provide a free Windy API key and accepts a Cloudflare Worker.

## Builder's calls (flagged for the owner)

- Images load only when a camera is opened, with no thumbnails on the map (for speed and fewer Worker requests).
- The layer is off by default.
- Official camera lists refresh daily rather than hourly.

## Needs the owner

- Phase 1: a Cloudflare API token (Workers edit on the cyberview.tools zone) added as a GitHub secret so the Worker can
  deploy from CI. Or the owner deploys it once from the dashboard.
- Phase 2: a Windy key stored as a Worker secret. Also open: Windy's terms say to use images only through the URLs its API provides,
  so proxying Windy images needs their written OK (or a professional plan) first.
