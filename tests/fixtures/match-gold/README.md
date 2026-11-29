# Gold and silver set fixtures (real source documents, unmodified)

Used by `tests/unit/match-gold.test.mjs` (match schema 12.4: the silver rule needs the CVE record's assigner, NVD and the
vendor's own CSAF or OSV for the same CVE and product). Every file is a copy of a real document exactly as fetched on
2026-11-29 between 00:54:21Z and 00:54:51Z; none is edited or written by hand. The expected answers in the tests are
written out by hand from these documents.

- `cvelist/`: CVE List records (CVE JSON 5) from
  `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json`:
  CVE-2023-39325 (the Go team's record: net/http and golang.org/x/net/http2, semver ranges; 00:54:51Z),
  CVE-2025-69421 (OpenSSL; 00:54:23Z), CVE-2024-8306 (Schneider Electric Vijeo Designer, versions written as words;
  00:54:21Z).
- `nvd-mirror/`: NVD's CVE API 2.0 `cve` object for the same three CVEs. NVD itself cannot be reached from the session
  that wrote the tests, so these come from the public mirror of NVD's API that FKIE-CAD publishes on GitHub,
  `https://raw.githubusercontent.com/fkie-cad/nvd-json-data-feeds/main/CVE-<year>/CVE-<year>-<nnn>xx/<id>.json`
  (the API's `vulnerabilities[0].cve` object, as NVD serves it), fetched at the same times. To replace them with NVD's own
  replies, fetch from a GitHub Actions runner and keep `vulnerabilities[0].cve` of:
  - `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-39325`
  - `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-69421`
  - `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-8306`
- `osv/GO-2023-2102.json`: the Go vulnerability database's OSV record for CVE-2023-39325, from
  `https://raw.githubusercontent.com/golang/vulndb/master/data/osv/GO-2023-2102.json` (00:54:51Z).

SHA-256: GO-2023-2102.json 93c3b91adf807365aa4b74e05f71627f1f8e7fe6d2feeedcb37284377b0d5301,
cvelist/CVE-2023-39325.json 5d234350a5937abbfc58540b1aa7ff4389f565231105bc65a5e7f3c4257f7833,
nvd-mirror/CVE-2023-39325.json fecbeba21e39bf95d3c00445de39059c32b98dfcff5461bc0caa46e3c339ed85.

The CSAF document the OpenSSL test pairs with (CISA's ICSA-26-155-04, Hitachi Energy RTU500) is used from
`../ranges/csaf/`. The advisory page the labeller tests read (GL.iNet's own write-up) and its CVE record are used from
`../match-desk/`.
