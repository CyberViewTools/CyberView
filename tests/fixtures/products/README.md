# Product dictionary fixtures (real source documents, unmodified)

Used by `tests/unit/match-products.test.mjs` and `tests/unit/match-name-rules.test.mjs`. Every file is a copy of the source document as fetched; none is edited or
written by hand. NVD Products API replies are in `../nvd-cpes/` (see its README).

- `cvelist/`: CVE List records (CVE JSON 5) from `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json`.
  CVE-2023-44487, CVE-2024-21413, CVE-2024-3400 and CVE-2024-6387 fetched 2026-11-28T21:50Z; CVE-2021-44228, CVE-2023-20198,
  CVE-2025-0282, CVE-2024-38063, CVE-2024-30078 and CVE-2024-43491 fetched 2026-11-28T22:12Z; CVE-2026-56779 fetched
  2026-11-28T22:08Z (from the CVE List change log sample, cves/deltaLog.json); CVE-2026-123158 and CVE-2026-104935 fetched
  2026-11-28T22:19Z.
- `cvelist-packages/`: CVE List records whose affected entries carry `packageName` and `collectionURL` (npm, PyPI, Maven,
  RubyGems, Go, NuGet, Packagist, Hex, CPAN, a GitHub repository and a project home page), same source, fetched
  2026-11-28T22:06Z-22:10Z from the change log sample.
- `osv/GHSA-jfh8-c2jp-5v3q.json`: the OSV record for CVE-2021-44228 from the GitHub Advisory Database
  (`https://raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed/2021/12/GHSA-jfh8-c2jp-5v3q/GHSA-jfh8-c2jp-5v3q.json`),
  fetched 2026-11-28T21:56Z.
- `csaf/`: CSAF 2.0 examples published by the OASIS CSAF TC (`https://raw.githubusercontent.com/oasis-tcs/csaf/master/csaf_2.0/examples/csaf/<file>`):
  `cisco-sa-20180328-smi2.json` and `rhsa-2019_1862.json`, fetched 2026-11-28T21:56Z. `rhsa-2024_4312.json` is Red Hat's own
  CSAF advisory RHSA-2024:4312 (`https://security.access.redhat.com/data/csaf/v2/advisories/2024/rhsa-2024_4312.json`, with
  product_identification_helper CPEs and purls), fetched unmodified from a GitHub Actions runner at 2026-11-28T22:33:06Z.
- `name-rules/`: CVE List records whose product names have the shapes the name-shape rules read (scripts/lib/name-rules.mjs), from `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json`, fetched 2026-11-29T06:03Z: CVE-2023-52927 (Siemens order-number variants in the siemens-SADP container), CVE-2022-47454 (a Unisoc slash list), CVE-2019-7068 ("Adobe Acrobat and Reader"), CVE-2019-1367 ("Internet Explorer 11 on Windows ..."), CVE-2019-15276 ("Cisco Wireless LAN Controller (WLC)") and CVE-2024-8522 (a WordPress tagline).
- `name-rules-dictionary/products.json`: 22 product records copied unmodified from CyberView's published product dictionary on the data branch (`data/products/products/<shard>.json`, built 2026-11-29T03:31:49Z from NVD's product list) at 2026-11-29T06:05Z, inside a new `{_source, products}` wrapper: the base products the names above join to. NVD cannot be reached from the build session, so they stand in for NVD's own entries.
- `kev/`: CyberView's own known-exploited files from the data branch (`data/kev/<CVE>.json`, written by scripts/feeds.mjs
  from CISA's catalog and NVD's CPE ranges): CVE-2021-44228 (no NVD ranges in it) copied 2026-11-28T22:14Z, CVE-2026-123158
  and CVE-2026-104935 copied 2026-11-28T22:19Z.
