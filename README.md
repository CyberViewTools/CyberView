<p align="center"><img src="site/icon-512.png" alt="CyberView logo: Hoot, the CyberView owl" width="128"></p>

# CyberView

**Live site: https://cyberview.tools** · [Archive](https://cyberview.tools/archive.html) · [Trends](https://cyberview.tools/trends.html)

A live, verified picture of cyber threats worldwide for defenders: what happened, what is being exploited, and the outages around it, updated around the clock.

CyberView is always growing; its full, current description is generated from [`config/about.json`](config/about.json) and published on the [About page](https://cyberview.tools/about.html#what), and CI fails if a new page, view, map layer or routine is added without an entry there.

- **Map, Timeline and Correlation views**, a known-exploited feed with patch deadlines, and a daily brief.
- **Every CVE, searchable.** Search all CVEs since 1999 by CVE id, vendor or product on the Vulnerabilities page (updated hourly), with every entry in CISA's known-exploited catalog. The whole corpus is also published once a day as a dated, immutable GitHub release (`cve-corpus-<day>`) with checksums and a signed provenance.
- **Sources first.** Events are reviewed against original government and vendor documents where possible; corrections are logged; unverified attacker claims are hidden unless you ask for them.
- **My environment.** Drop in a software or asset inventory (CSV), an SBOM (CycloneDX or SPDX), `package.json`, `requirements.txt` or a plain list, or tick common platforms. The file is read in your browser and never uploaded. Matching is whole-word, and the profile can be copied to another device or a colleague.
- **Patch deadlines in your calendar.** One click saves the open deadlines for known-exploited flaws (only those matching your environment, if you set one) as a calendar file with a reminder 3 days before.
- **Desktop notifications.** Turn on "Notify me on this device" and get a notification when a new event or exploited flaw matches your environment, while CyberView is open in a tab.
- **Exposure check.** Your environment drives a report: known-exploited flaws with patch deadlines (overdue ones flagged), this week's matching events, and matches across the whole archive. It runs in your browser; the list never leaves your device.
- **Share.** Every event has a link (`#e=<id>`) and a Copy link button.
- **Post-quantum, checked and signed.** The site agrees a post-quantum key exchange (ML-KEM) with every up-to-date browser, and the [Post-quantum check](https://cyberview.tools/tool-pq.html) app grades any domain, its subdomains, mail, VPN and SSH ports (with its own handshake test listing every post-quantum group a server supports, run from outside Cloudflare's network for sites on it), turns the results into a readiness plan with the deadlines that apply and a CycloneDX CBOM, checks many at once, and tracks 90 banks, governments, utilities, health, telecom and tech organizations worldwide week by week. Each publish signs the fingerprint list of all data files with ML-DSA-65; the [Verify our data](https://cyberview.tools/tool-verify.html) app checks a downloaded file. Every tool opens as its own app from the [Tools](https://cyberview.tools/tools.html) launcher.
- **Subscription tracker.** The [Subscription tracker](https://cyberview.tools/tool-subs.html) finds the subscriptions and bills you pay for from what you choose to give it, explains small charges you cannot place and shows how to cancel each one; the optional CyberView Scanner browser extension (`extension/`, [docs/extension.md](docs/extension.md)) reads Apple and Gmail in your own signed-in browser so you type nothing; it runs in your browser, sends nothing and keeps your list encrypted on your device.
- **Trends.** [What is moving](https://cyberview.tools/trends.html): this week against last by event type, sector, country, actor, product and theme, with daily counts and an honest caveat while history is short.
- **Time-lapse and deep search.** Play the window day by day on the map; searches also point to older matches in the archive.
- **Runs itself, in the open.** The [About page](https://cyberview.tools/about.html#flow) shows how the data flows and where it comes from; collectors read about 7,000 government, vendor and news feeds (among them banks, central banks and financial regulators, critical-infrastructure operators and crypto security firms), official breach registers, SlowMist's crypto-hack archive and 60 grid sources, so the AI jobs start from leads instead of web searches.
- **Globe and context layers.** Switch the map to a globe you can turn (G), and open the layers panel (L) for internet-disruption signals (IODA) and orange and red disaster alerts (GDACS). Each layer shows its source, its age and whether it is live, stale or offline. They are context, never counted as cyber events. The Cams view (beside Grid) shows public traffic cameras from Transport for London, Caltrans (California), Fintraffic (Finland) and Hong Kong's Transport Department; opening one shows its latest image, fetched by CyberView's own Cloudflare Worker (workers/cams) so the camera operator never sees the visitor.
- **Optional accounts.** Sign in with an email link to sync your environment across devices (encrypted in your browser with your own passphrase) and get email alerts when something matches it. Export or delete everything yourself at any time. See [privacy](https://cyberview.tools/privacy.html) and [docs/accounts.md](docs/accounts.md).
- **Static site.** One HTML page reading one JSON bundle. No cookies, no advertising, no account needed; page views are counted with cookieless Cloudflare Web Analytics (not on the Vulnerabilities or account pages, see the privacy page); your environment stays in your browser unless you choose to sync it.

## How it stays current

Scheduled Claude jobs and GitHub workflows research new events and commit JSON files to the `data` branch, which every checkout mounts at `./data`. Each data push starts the deploy (`.github/workflows/pages.yml`): `scripts/build.mjs` validates every record and rebuilds the bundle and archive, and GitHub Pages publishes `site/`. The code is on `main` and changes only through pull requests that pass CI. How the two branches work: `docs/branches.md`. The web research jobs run as scheduled Claude tasks; the jobs that need no web pages (triage, the brief, the improver, analysis, the security review, tabletop exercises) the Library, which turns ORKL's threat reports into checked summaries and reviewed actor stories, the two matching desks (switched off until reviewed), which propose product names and version ranges from public CVE records and vendor advisories, each answer checked by a second run, and the gold set (also switched off), where two independent labellers check a stratified sample of the matcher's verdicts against vendor advisories and the owner reviews their disagreements, to prove the matching 99% accurate, all never touching a visitor's list, run on GitHub Actions billed to CyberView's API account. Jobs and their prompts: `docs/jobs.md`.

## Run it on your own computer (for developers)

You only need this to work on the code; visitors use the live site above.

```bash
npm run build      # validate the data, build the bundle, archive and feeds
npm run preview    # build, then serve the site on your machine, port 8000
npm run ci         # build, security check, unit tests, browser regression suite
```

After cloning, run `node scripts/data-branch.mjs ensure` once: it mounts the data branch at `./data`. No packages to install: the scripts use only Node 22's standard library. The browser suite needs `pip install playwright`.

Rules for the page and the data: `CLAUDE.md`. Field reference: `docs/schema.md`.

## Limits

Coverage reflects what public sources report and leans toward English-language and government sources. Dates are mostly publication dates. This is an information aid, not security advice for your organization.

## Report an error

Every event has a "Report an error" button that opens a pre-filled GitHub issue. The jobs check each report against the sources and log any correction.

## Credits

Context data: [IODA](https://ioda.inetintel.cc.gatech.edu/) (Georgia Tech Internet Intelligence Lab) and [GDACS](https://www.gdacs.org/) (European Commission JRC and UN OCHA). Cameras: [TfL Open Data](https://tfl.gov.uk/info-for/open-data-users/) (Powered by TfL Open Data) , [Caltrans](https://cwwp2.dot.ca.gov/), [Fintraffic / Digitraffic](https://www.digitraffic.fi/en/road-traffic/) (CC 4.0 BY) and [Hong Kong Transport Department](https://data.gov.hk/en-data/dataset/hk-td-tis_2-traffic-snapshot-images) (DATA.GOV.HK). Map: Natural Earth via world-atlas; d3 and topojson-client.

## Licence

CyberView is **proprietary** — copyright (c) 2026 the CyberView maintainer (cyberview.tools), all rights reserved (`LICENSE`). The source is public to be read and audited, but may not be copied, redistributed, modified, hosted or run as a service without written permission. Two exceptions: the third-party libraries in `site/vendor/` keep their own licences (`THIRD_PARTY_NOTICES`), and the downloadable scanner in `scanner/` has its own end-user terms (`scanner/LICENSE`). Files obtained before this change remain under the MIT licence they were released under. Permissions: cyberviewthreats@gmail.com.

## Ask Hoot

Hoot, the owl in the logo, is CyberView's assistant: tap the bubble beside him and ask in plain words. He answers in the visitor's browser from `site/data/hoot.json`, rebuilt by `scripts/hoot-build.mjs` at every deploy, with no AI model and no server: nothing typed is sent or stored. His character, lines, understanding and test set live in `config/hoot/`; `npm run hoot` lints them and runs the test set against a pinned real-data fixture. `config/site.json` `hoot.enabled: false` switches him off site-wide at the next build.
