# Range source fixtures (real source documents, unmodified)

Used by `tests/unit/match-sources.test.mjs` (match schema sections 4.3 CSAF, 4.4 OSV, 4.5 KEV). Every file is a copy of
the source document exactly as fetched on 2026-11-28 (UTC); none is edited or written by hand. The expected ranges in the
tests are written out by hand from these documents.

- `csaf/`: CSAF 2.0 advisories published by CISA in its own repository (`cisagov/CSAF`, branch `develop`), fetched from
  `https://raw.githubusercontent.com/cisagov/CSAF/develop/csaf_files/OT/white/<year>/<file>`:
  `icsa-25-014-02.json` (22:59:58Z), `icsa-19-155-03.json` (23:00:00Z), `icsa-24-347-05.json` and `icsa-26-316-01.json`
  (23:00:05Z), `icsa-26-155-04.json` (23:00:06Z), `icsa-24-326-03.json` and `icsa-26-169-04.json` (23:04:33Z),
  `icsa-26-085-01.json` (23:04:37Z). The index they were picked from was the repository's `changes.csv` at 22:5xZ.
  Red Hat's own CSAF advisory RHSA-2024:4312 and the OASIS Cisco example are used from `../products/csaf/` (see that
  README: the Red Hat document was fetched unmodified from a GitHub Actions runner).
- `osv/`: OSV records. `GHSA-*.json` from the GitHub Advisory Database
  (`https://raw.githubusercontent.com/github/advisory-database/main/advisories/github-reviewed/<yyyy>/<mm>/<id>/<id>.json`):
  GHSA-7rjr-3q55-vv33 and GHSA-qppj-fm5r-hxr3 (22:59:10Z), GHSA-35jh-r3h4-6jhm and GHSA-36p3-wjmg-h94x (22:59:15Z),
  GHSA-jh3w-4vvf-mjgr (22:59:28Z). `GO-2022-0969.json` from the Go vulnerability database
  (`https://raw.githubusercontent.com/golang/vulndb/master/data/osv/GO-2022-0969.json`, 22:59:27Z).
  `UBUNTU-CVE-2024-6387.json` from Canonical's repository
  (`https://raw.githubusercontent.com/canonical/ubuntu-security-notices/main/osv/cve/2024/UBUNTU-CVE-2024-6387.json`,
  22:59:28Z). GHSA-jfh8-c2jp-5v3q is used from `../products/osv/`.
- `kev/known_exploited_vulnerabilities.json.gz`: CISA's known-exploited catalog (catalogVersion 2026.11.27, 1,808
  entries) from CISA's own mirror `https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json`
  (23:05:25Z), compressed with `gzip -9 -n` only so the repository stays small; the uncompressed file is the fetched file
  byte for byte (SHA-256 05be4bfcfd70004c57756f02231e308e4273cd0c0ae513695c91bf45de483b3d, 1,903,958 bytes).
- `cvelist/`: CVE List records (CVE JSON 5) for two known-exploited CVEs, from
  `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json`: CVE-2021-27104 (no
  versions at all) and CVE-2022-26134 (two product names that KEV writes as one), both 23:05:24Z-23:05:25Z. Other CVE
  List records are used from `../products/cvelist/` and `../cve-ranges/`.
- Fetched unmodified from a GitHub Actions runner at 2026-11-28T23:29:46Z (the session that wrote the tests cannot reach
  these hosts):
  - `csaf/cisco-sa-nginx-nov-2026-e8jska2s.json`: `https://www.cisco.com/.well-known/csaf/2026/cisco-sa-nginx-nov-2026-e8jska2s.json`
  - `csaf/abb-2nga002995.json`: ABB PSIRT's CSAF document `https://psirt.abb.com/csaf/2026/2nga002995.json`
  - `csaf/ssa-443410.json`: Siemens ProductCERT's CSAF document `https://cert-portal.siemens.com/productcert/csaf/ssa-443410.json`
  - `osv/DEBIAN-CVE-2024-6387.json`: `https://osv-vulnerabilities.storage.googleapis.com/Debian/DEBIAN-CVE-2024-6387.json`
  - `osv/OSV-2020-111.json` (OSS-Fuzz, a GIT range): `https://api.osv.dev/v1/vulns/OSV-2020-111`
  - `osv-index/ecosystems.txt`: `https://osv-vulnerabilities.storage.googleapis.com/ecosystems.txt`
  - `osv-index/all-zip-sizes.txt`: the size in bytes of `https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`
    for each ecosystem in config/match/osv.json, as the runner measured it (the zips themselves are not kept)
- Measured on a GitHub Actions runner at 2026-11-28T23:41:47Z (the time the runner recorded as FETCHED_AT-measure):
  - `osv-index/shares.txt`: for every ecosystem in config/match/osv.json except Ubuntu, its all.zip
    (`https://osv-vulnerabilities.storage.googleapis.com/<ecosystem>/all.zip`) downloaded and counted: size, records,
    records whose id, aliases or upstream name a CVE (not withdrawn), the size of `<ecosystem>/modified_id.csv`, and the
    compressed bytes of the CVE records. Ubuntu's zip was not downloaded; only its modified_id.csv size is given.
  - `osv-index/npm-modified_id.head.csv` and `osv-index/Debian-modified_id.head.csv`: the first 65,536 bytes, byte for
    byte, of `https://osv-vulnerabilities.storage.googleapis.com/npm/modified_id.csv` and
    `https://osv-vulnerabilities.storage.googleapis.com/Debian/modified_id.csv` (the last line is cut by the byte range,
    as in the collector's own head reads).
