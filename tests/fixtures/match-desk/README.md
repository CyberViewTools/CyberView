# Matching desk fixtures (real source documents, unmodified)

Used by `tests/unit/match-desk.test.mjs`. Every file here is a copy of a real document as fetched or as built by CyberView's
own code from real data; none is written or edited by hand. The model replies the tests feed the desks are not here: they are
written inside the tests (no model is ever called in a test), and every quote in them is copied from the advisory below.

- `records/`: CVE List records (CVE JSON 5) from
  `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<n>xxx/<id>.json`, fetched 2026-11-28 between
  23:00Z and 23:02Z: CVE-2026-136869 and CVE-2026-136873 (GL.iNet, versions "n/a", vendor write-ups on GitHub),
  CVE-2026-1467 (Red Hat, defaultStatus affected with no versions), CVE-2026-109480 (Microsoft cloud service, version "-",
  MSRC page tagged vendor-advisory), CVE-2026-1200 (live555, `lessThan: "*"` only, no vendor advisory link) and CVE-2025-6031
  (Amazon Cloud Cam, `lessThanOrEqual: "*"` only, AWS security bulletin tagged vendor-advisory). Picked from 3,000 records of
  the CVE List change log (`cves/deltaLog.json`) and from the corpus sample as CVEs with a product but no usable version.
- `gl-inet-libcmcollect-set_traffic_config.md`: GL.iNet's own write-up linked from CVE-2026-136869 (reference
  `https://github.com/gl-inet/CVE-issues/blob/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md`),
  read as the desk reads it, from its raw address
  (`https://raw.githubusercontent.com/gl-inet/CVE-issues/main/4.0.0/libcmcollect.set_traffic_config%20Null%20Pointer%20Dereference%20Denial-of-Service%20Vulnerability%20After%20Authentication.md`),
  fetched 2026-11-28T23:13:00Z.
- `dictionary/`: a slice of the product dictionary that `node scripts/products.mjs build` (Round 1, scripts/lib/products.mjs)
  wrote on 2026-11-28T22:28:02Z from a corpus sample of 6,174 CVE rows (2014, 2019, 2021, 2025 and 2026): six of its 2,062
  unresolved names (`unresolved/m.json`: Linux|Linux, Microsoft Windows 11 Version 26H2 (ambiguous), Microsoft Office LTSC
  2021, Microsoft 365 Apps for Enterprise, Mozilla Thunderbird, Apple visionOS), the 60 product records that are their
  candidates or rule-made ids (`products/all.json`) and the alias entries that point at them (`aliases/all.json`), copied
  unchanged from that build's files.

- `records/CVE-2026-1940.json` (Red Hat's record for a GStreamer flaw, linking gstreamer's own advisory) and
  `records/CVE-2021-44160.json` (TWCERT/CC's record for a hospital's report system, versions "unknown"), same source, fetched
  2026-11-28T23:00:53Z and 23:00:56Z.
- `fetched-2026-11-28/`: four advisory pages the proxy here could not reach, fetched unmodified from a GitHub Actions runner at
  2026-11-28T23:31:57Z (`FETCHED_AT`):
  - `aws-2025-013.html` (297 KB): `https://aws.amazon.com/security/security-bulletins/AWS-2025-013/`, the bulletin CVE-2025-6031
    tags vendor-advisory ("Affected version: ALL": an all-versions statement);
  - `twcert-cp-132-5429-4185b-1.html`: `https://www.twcert.org.tw/tw/cp-132-5429-4185b-1.html` (CVE-2021-44160; the page asks
    readers to contact the hospital for the affected versions);
  - `gstreamer-sa-2026-0001.html`: `https://gstreamer.freedesktop.org/security/sa-2026-0001.html` (CVE-2026-1940, "GStreamer
    gst-plugins-good < 1.28.1");
  - `msrc-CVE-2026-109480.html`: `https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-109480`, a script-rendered
    shell whose only text is its title.
- `fetched-2026-11-29/openssl-NEWS.md` (116,880 bytes): OpenSSL's own release notes from the vendor's repository,
  `https://raw.githubusercontent.com/openssl/openssl/master/NEWS.md`, fetched unmodified at 2026-11-29T07:11:01Z
  (SHA-256 9a2756f931f137e59d6cb8618e6bac12131aca45acdf60720e14b200c754dccd). A long real vendor page (114,438 characters of
  text) that states the fix of CVE-2025-69421 ("OpenSSL 3.6.1 is a security patch release", about 1,000 characters above the
  CVE's own line). The CVE record (`../match-gold/cvelist/CVE-2025-69421.json`) does not link this file; it is used to prove
  that what a model is given of a long page (`excerpt`) still holds the lines that decide, and that the quote check runs
  against the whole page.
