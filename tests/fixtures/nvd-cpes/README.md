# NVD Products API replies

Real replies of NVD's Products API 2.0 (`https://services.nvd.nist.gov/rest/json/cpes/2.0?keywordSearch=<term>`, 200 products
each), saved unmodified. Fetched from a GitHub Actions runner at 2026-11-28T22:10:40Z (see `FETCHED_AT`), because NVD cannot
be reached from the build session. Search terms: `pan-os`, `openssh`, `log4j`, `ios-xe`, `connect-secure`.

`windows-10-base.json` (5 products, the base product microsoft:windows_10) and `windows-10-22h2.json` (348 products) were
fetched the same way at 2026-11-28T22:33:06Z, for the release-family tests (match schema 3.5); `FETCHED_AT` holds the time of
the first five.

Used by `tests/unit/match-products.test.mjs` (scripts/lib/products.mjs: nvdRows, mergeNvd, fetchNvdProducts, the
dictionary build). Do not edit these files; replace them with newer saved replies when needed.
