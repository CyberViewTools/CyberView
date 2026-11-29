# Gold and silver set fixtures (real source documents, unmodified)

Used by `tests/unit/match-gold.test.mjs` (match schema 11 and 12.4: the silver rule needs the CVE record's assigner, NVD and
the vendor's own CSAF or OSV for the same CVE and product; the ground-truth test compares the other sources with NVD; the
gold labellers read the vendor's own advisory). Every file is a copy of a real document exactly as fetched; none is edited or
written by hand. The expected answers in the tests are written out by hand from these documents.

- `cvelist/`: CVE List records (CVE JSON 5) from
  `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json`, fetched 2026-11-29:
  CVE-2023-39325 (the Go team's record: net/http and golang.org/x/net/http2, semver ranges; 00:54:51Z),
  CVE-2025-69421 (OpenSSL; 00:54:23Z), CVE-2024-8306 (Schneider Electric Vijeo Designer, versions written as words;
  00:54:21Z).
- `fetched-2026-11-29/`: fetched unmodified from a GitHub Actions runner, finished at 2026-11-29T01:20:41Z (the session that
  wrote the tests cannot reach these hosts):
  - `CVE-2023-39325.json`: NVD's CVE API 2.0 reply `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2023-39325`
  - `CVE-2025-69421.json`: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2025-69421`
  - `CVE-2024-8306.json`: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2024-8306`
  - `go-GO-2023-2102.html`: the Go team's own advisory `https://pkg.go.dev/vuln/GO-2023-2102`, which the CVE-2023-39325
    record links (untagged) and config/match/advisory-hosts.json names as the Go assigner's advisory pages.
  The tests read each NVD reply's `vulnerabilities[0].cve`.
- `osv/GO-2023-2102.json`: the Go vulnerability database's OSV record for CVE-2023-39325, from
  `https://raw.githubusercontent.com/golang/vulndb/master/data/osv/GO-2023-2102.json` (2026-11-29T00:54:51Z).

SHA-256: fetched-2026-11-29/CVE-2023-39325.json 197c07da88b0ce50b5ad4a7c0fe1f0aa611ab52aa7d4de3e1206bcb215fbe39c,
CVE-2025-69421.json 2abb1540c869534cefa41b20368beafe58ec3e429be96736dcbc49fce7606799,
CVE-2024-8306.json 0ab63c1c08702ee4b79f39ede3658df68811b6f473ec37097a755e6365138f64,
go-GO-2023-2102.html 3112067626b68aaae7da7399759edb1f66cb0bb7ae6804c58e07d146dc5c4812;
osv/GO-2023-2102.json 93c3b91adf807365aa4b74e05f71627f1f8e7fe6d2feeedcb37284377b0d5301,
cvelist/CVE-2023-39325.json 5d234350a5937abbfc58540b1aa7ff4389f565231105bc65a5e7f3c4257f7833.

The CSAF document the OpenSSL test pairs with (CISA's ICSA-26-155-04, Hitachi Energy RTU500) is used from
`../ranges/csaf/`. GL.iNet's own advisory and its CVE record are used from `../match-desk/`.
