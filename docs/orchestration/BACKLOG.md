# Backlog

Every build item, its stage and the next action. Stages: **Discovery → Design → Implementation → Review → Done**
(or **Parked**). The orchestrator keeps this current. See [`README.md`](README.md).

## Active

| id | Item | Stage | Lead | Next action |
|---|---|---|---|---|
| clock-token | **15-minute clock token** (owner, 2026-12-06: the site must update every 30 minutes at most, goal 15). The Worker's cron trigger (workers/clock) starts collect.yml at :11/:26/:41/:56 because GitHub fires its own schedule only every 6-8 hours; it does nothing until the token exists | Implementation | Owner | To do: create a GitHub fine-grained token (repository CyberViewTools/CyberView only, permission Actions: Read and write), add it as the repository secret `GH_DISPATCH_TOKEN`, then Run workflow on "Deploy the World cams Worker" (cams-worker.yml copies it into the Worker) |
| english-wire | **English only: "Reported, being checked" list** (owner, 2026-12-02: everything CyberView shows is in English). The wire shows publishers' own headlines, often Japanese, Korean, Chinese or Russian (`developing()` in scripts/fuse.mjs, no AI) | Design | Build lane | To do: give each wire item an English headline (a cheap translate pass on the back end, labelled as a translation) or hold non-English items until a researcher writes the event. Owner's call on cost |
| english-notes | **English only: review and validation notes, report key findings, Library, actors, Hoot** | Discovery | Build lane | To do: 36 `review.note`, 25 `validation.note`, 3 `report.key_findings` still quote original script; check which the site shows, and extend `not-english` (scripts/lib/validate.mjs) to them and to Library/actor text |
| scan-release-tag | First scanner release: tag `scanner-v1.1.0` on main (`VERSION` is already 1.1.0); `scanner-release.yml` builds and publishes it | Implementation | Owner | the owner pushes the tag (steps in `docs/scanner.md`, Releases) |
| scan-hellos-2 | Fingerprints that need a protocol hello | Review | — | Kafka ApiVersions, Redis PING, MQTT CONNECT and MongoDB `hello` **built in #140** (decision 23), each from the protocol's own published specification. Decided and recorded: SQL Server PRELOGIN deferred with three named spec gaps (decision 24), JetDirect PJL **rejected** (raw 9100 makes non-PJL printers print the probe, decision 25), NetBackup vnetd and ACME ALPN deferred (decision 26), Oracle TNS deferred (no published wire format, decision 27). Only SQL Server is worth reopening, and only once the Window field, the `PL_OFFSET` base and the 512-byte Length rule are sourced |
| scan-dnp3 | DNP3 identification (`dnp3-identify`) | Parked | Design | deferred (decision 20) until the scope file can carry an operator-supplied outstation address; then its own Design |
| scan-rail-review | Path-rail review: the MTA-STS policy file (for `--dns-records`) and FHIR `/metadata` (`fhir-or-hl7-http-endpoint`, opt-in) | Discovery | Design | list both in a rail Design for the lead's review |
| scan-dnssec | DNSSEC presence for `--dns-records` | Parked | Design | `node:dns` cannot ask for DS or DNSKEY; needs a stdlib-only approach or stays out |
| scan-no-fp | 31 catalog rows with no public fingerprint | Parked | Discovery | kept as gaps; revisit if a public fingerprint appears |
| tk-matchers | Toolkit: offline matchers — SBOM (CycloneDX/SPDX) / nmap-XML / CVE-lookup, no network, reuse the site matching engine | Review | — | **Complete.** SBOM and package-list matching in #120 (`import`); the `match` command, nmap `-oX`, CPE/purl vendors and `--assume-exposed` in #140 (`scanner/lib/inputs.mjs`, decision 23); the offline `lookup <CVE>` reader in #140 (`scanner/lib/lookup.mjs`). Nothing of the [handoff](handoff/tk-matchers.md) remains open — close the row when #140 merges |
| tk-diff (watch) | Scheduled re-scan + alert, the "watch" half of tk-diff (the compare half shipped in #114) | Discovery | Discovery | brief: state model, alerts tie-in |
| match-every-cve | **My software against every CVE**, by product and version, 99% proven: back end builds the product dictionary and ranges (CVE record, CISA, NVD, CSAF, OSV; AI only on the back end on public data, with a second check), the browser looks the client's list up; AI never touches client data | Implementation | Build lane | Rounds 1-3 merged 2026-11-28/29 (#257, #259, #260, #262, #263, #265, #266; fixes #264, #270); free name rules #277; direct API + Batch API + monthly caps #279. The no-AI parts run hourly in cve.yml. **Paused by the owner (2026-11-29), on the to-do:** (1) branch `match/leaner` (pushed, no PR yet): leaner desk prompts (candidate lists 20 to 10 with a better ranker, right product first 50% to 88%; advisory pages cut to the passages that matter, max 12,000 characters, quotes still checked on the full page). Open its PR when resuming. (2) Then switch the AI desks `match-alias`, `match-range`, `match-gold` on (routines.json `active`, tests in match-billing/match-gold), inside the caps (alias $12, range $8, gold $5 a month). Estimated with (1): names in 2+ CVEs about $29 ($0.0023 a name), version desk about $30 for the 9,432-CVE queue, first 299 gold cases about $3. Measured before (1): $0.0029 a name (first read only), $0.026 a version-desk call. (3) Then the owner reads the test report and first review packet; only after that Round 4, the page switch. Findings: identity precision on held-out pairs A 89%, B 43%, C 28% (most answers stay "check" until names are proven); Ubuntu OSV on hold (owner). |
| map-pins | Globe pin fixes from the 2026-11-27 test of 1,000 events: 38 events pinned at 0,0 (drawn off West Africa; `clean()` accepts 0,0, nothing validates it, the job prompt never says null), country codes (`JP`, `KR`...) that break shading and click-to-filter, off-list `pin_type` values, country-level pins labelled agency/hq | Discovery | — | owner decisions: a more detailed world map for Hong Kong and Singapore, and country pins for events with a country but no pin |
| cve-snapshot | Dated, immutable copy of the CVE corpus as GitHub releases (draft, attach, publish); the single `cve-corpus` release from 2026-11-19 never got its file and the corpus has lived only in the Actions cache since | Discovery | Owner | owner: what the copy is for (backup, download, engine, record), which sets how often and how many are kept |
| desktop-engine-drift | Seven engine patches in cyberview-scanner-desktop (`engine-patches/0001`–`0007`) are not on main; all apply cleanly in order and 250 scanner tests pass | Discovery | — | with match-every-cve only the website parts come over (0003's `W.cmp` fix in workbench-lib.js, 0004's range cap in scripts/lib/cve.mjs); the rest stays with the desktop app |

## Parked (owner decision pending)

| id | Item | Why parked |
|---|---|---|
| ops-registry | `routines.json` does not list the owner-created fresh-session watchers (health watch every 2 h, Grok review hourly). The Guardian itself IS present and enabled - a 2026-11-23 audit lane reported it missing from a partial trigger listing and was wrong; a complete listing of 126 tasks confirmed it runs `47 */2 * * *` and last succeeded 20:47Z | not worth doing as a registry change: an active routine row would oblige a `config/about.json` entry (about.mjs check), which puts internal ops detail on the public About page, and neither watcher has a heartbeat for pipecheck to judge. Both are documented in `swarm/CONTINUITY.md` instead, which is the runbook for unattended operation |
| data-access-requests | **181 of 182 blocked sources sit at `status: not_asked`** in `config/data-access.json`, each with a verified reason and a ready-to-send permission request. Only 1 is `in_use`. This, not a missing source, is what caps coverage from blocked operators | owner: nobody can send these but you - they are emails to third parties as CyberView, which an agent must not send. Verified 2026-11-23 for Great Britain: every GB distribution operator is already catalogued and every one is genuinely closed (UKPN robots.txt `Disallow: /api/`; Northern Powergrid, Electricity North West and SP Energy Networks all answer 403 to our identifying user-agent; the GB national aggregator wants an email; NIE's terms forbid reproduction). There is no further GB source to find, and no permitted workaround - the UKPN portal grants Googlebot a narrower disallow than `*`, which we do not use, because claiming another crawler's identity is impersonation. Pick any operators worth asking and send their drafted requests |
| usage-blindspot | The ledger counts headless workers only, so it is blind to an estimated 25-50% of window use (dispatcher sessions 1.25B+221M cache reads, interactive sessions, and the subagent-run claims/outage/moderator jobs). `canBuild`'s 35% pipeline reserve is therefore computed on a partial number and the real reserve is smaller than intended - this is how the 22 Nov build swarm ate the window | owner: choose how to close it. (a) record each worker's `rate_limit_info` if the headless stream exposes it (most honest, ~20-40 lines, unverified), (b) add a `dispatcher_allowance_pct` to the denominator (~5 lines, crude, and it makes PARKING more likely - see the 5-day stall that one transient hit caused in #136), or (c) leave it measured-and-labelled, which is what #136 does |
| dispatcher-context | The ops and standby sessions carry 370K and 500K of context; every trigger fire re-reads it (ops: 1.25B cumulative cache reads, $218). `dispatch.mjs` states the intent to keep history small but nothing enforces it, and `persist_session` lives in the trigger config, outside the repo | owner infrastructure: recreate the two triggers as fresh-session-per-fire (as the health watch and Grok review already are), or add a recycle that retires the session after N turns. Nothing in the repo holds per-session state, and the loop's lock and heartbeat are file-based, so continuity survives |
| strict-accuracy-checks | Promoting `PROPOSED_STRICT_FROM`'s five checks to build errors | DECIDED AGAINST 2026-11-23, with measurement: they catch ~14% of corrections (33 of 234), not ~40%; `occurred-round-hour` is 50% precision and `source-published-partial` 66%, so promoting them would quarantine ~49 events reviewers PASSED. An error hides an event from defenders, which is the wrong trade for a style rule. Revisit only with better precision data; `long-summary` is the only one at 100% (on 12 cases) |
| loose-age-limits | Several `max_age_hours` are loose: `backlog` 7 h for an hourly desk, `link-check` 200 h against a 168 h cadence, `report-review`/`analysis`/`regional`/`improver` 30 h against 24 h | not fixed on purpose: pipecheck now judges all of them (#136), so correctness is covered, and tightening thresholds without evidence invites false alarms. Tighten only if a real lapse hides inside one |
| tk-package | Toolkit rename + downloadable app (bundled CLI + OS binaries via release workflow) | owner: features first, package later (the binaries part is now scan-release) |
| gdacs-history | GDACS Part 2: browsable disaster history (SEARCH backfill) | owner: deferred after the live layer |
| xleads-p2 | x-leads (#72) Phase 2: official X API + budget caps | needs the pay-per-use route decision |
| subs | Subscriptions / monetization (freemium, open-core) | long-term (see the roadmap doc) |
| intel-engine | One index joining events, actors, the Library, KEV, CVEs and products (Whiteboard "CyberView matching engine map", 2026-11-27: only CVEs join cleanly today; actor names, products and techniques do not) | owner, 2026-11-27: parked while match-every-cve comes first |
| match-haiku-backfill | Matching desks: let the proposers (`match-alias-proposer`, `match-range-reader`) run on Haiku for the backlog too, instead of Sonnet until `backfill_done_at`; the Sonnet checkers still approve every answer. Estimate 2026-12-01 from the 10 ledger calls of 29 Nov (rough): the whole queue (45,993 names, 9,418 CVEs) about $510 with Sonnet on the Batch API; proposers on Haiku remove most of the proposer half | owner, 2026-12-01: on the plans, not started. Decide with the `match/leaner` results (match-every-cve step 1, which already cuts the advisory pages to 12,000 characters); measure the checker's rejection rate of Haiku proposals on a small batch before switching the backfill |
| match-ergo-gold | Amazon Ergo (open-weight, Bedrock `global.amazon.ergo-1.0`, launched 2026-12-01; $1 / $3 per million tokens, cache read $0.03, Batch tier at the same rate; zero data retention on Bedrock) as `match-gold-labeller-2` in place of Opus: a model from another maker makes the two-labeller check more independent, at under Opus's price. NOT a cost saver for the proposers or checkers: at the same tokens it is about the price of Sonnet on the half-price Batch API (about $480-520 vs $510 for the queue) and it always reasons | owner, 2026-12-01: on the plans, not started. Needs: a Bedrock API key as a repository secret (`AWS_BEARER_TOKEN_BEDROCK`), a Bedrock client in scripts/lib/ (the OpenAI-compatible Chat Completions endpoint, `reasoning_effort`), its prices in `PRICES`, and a labeller-2 agreement test on held-out gold cases before it labels anything that counts |

## Done: scanner, wave 3 (2026-11-22)

Review of waves 1–2 and the research-driven slices. Docs consolidated in `docs/scanner.md` (lead decisions 14–22) and
`scanner/README.md`.

| id | Item | PR | Handoff |
|---|---|---|---|
| scan-release | Single-file scanner bundle and tagged GitHub Releases built by CI, with checksums (Grok brief #89) | #118 | [scanner-releases](handoff/scanner-releases.md) |
| scan-passive-3 | Passive pack 3: 20 more products from data already collected, and the login-page inventory | #119 | [scan-passive-3](handoff/scan-passive-3.md) |
| scan-report-pack-2 | Relationship map (`--depmap`), operator imports, local package matching, offline rematch | #120 | [scan-report-pack-2](handoff/scan-report-pack-2.md) |
| scan-ics-identify | `--ics`: read-only industrial and clinical identification, private ranges only | #121 | [scan-ics-identify](handoff/scan-ics-identify.md) |
| scan-identify-hellos | `--identify`, `--identify-bmc` (incl. RDP, SMB2, LDAP root DSE) and `--dns-records` | #122 | [scan-identify-hellos](handoff/scan-identify-hellos.md) |
| scan-research-pack | 55 public-reference fingerprints, DNS version.bind names, the Ivanti rail row | #123 | [scan-research-pack](handoff/scan-research-pack.md) |
| scan-viewer | Report viewer and scope-file builder on the Scanner page (browser only) | #124 | — |

## Done: scanner, waves 1–2 (2026-11-22)

Each slice's build record is its handoff file; the docs are consolidated in `docs/scanner.md` and `scanner/README.md`.

| id | Item | PR | Handoff |
|---|---|---|---|
| tk-hygiene (PR 1) | TLS and certificate hygiene from the one handshake | #97 | [tk-hygiene](handoff/tk-hygiene.md) |
| tk-hygiene (PR 2) | HTTP and mail hygiene from the one root-page response | #98 | [tk-hygiene](handoff/tk-hygiene.md) |
| scan-incidents-cite + scan-hunt-links | Reviewed incident citations (`--data-incidents`) and hunt links on findings | #108 | [scan-incidents-cite](handoff/scan-incidents-cite.md) |
| scan-ssh-kex | Read the server's SSH KEXINIT; weak set, PQC note | #109 | [scan-ssh-kex](handoff/scan-ssh-kex.md) |
| scan-html | Self-contained `report.html` (`--html`) with the backport caveat | #110 | [scan-html](handoff/scan-html.md) |
| scan-cms-html | CMS, plugin, theme and JS library versions from the root page | #111 | [scan-cms-html](handoff/scan-cms-html.md) |
| scan-edge-versions (PR A) | Edge appliance fingerprints from collected data | #112 | [scan-edge-versions](handoff/scan-edge-versions.md) |
| scan-app-versions (packs 1–2) + scan-identify-passive | Passive application and identify packs | #113 | [pack 1](handoff/scan-app-versions-1.md), [pack 2](handoff/scan-app-versions-2.md), [identify](handoff/scan-identify-passive.md) |
| scan-report-pack (incl. tk-diff compare) | `--certs`, `--mail`, `--compare`, `coverage` | #114 | [scan-report-pack](handoff/scan-report-pack.md) |
| scan-http-paths | Bounded HTTP path rail (`--paths`, off by default) | #115 | [scan-http-paths](handoff/scan-http-paths.md) |
| scan-site-tab | The Scanner page on the site, with live counts | #116 | — |

## Recently done (earlier)

| Item | PR |
|---|---|
| Scanner #82 item 5 (low-confidence out of headline counts; version-less OpenSSH + FTP/SMTP-by-banner) | #91 |
| Scanner #82 items 1–4 (coverage, host-down, throttle, plain-HTTP) | #87 (merged) |
| store.mjs month-move cleanup | #85 (merged) |
| grok-watch: Grok messages anywhere + handled-signal fix | #86 (merged) |
| GDACS layer: recent ARCHIVE, dated, 2/3/7-day bands, 30-day window | #81, #83 (merged) |
| GDACS source fix (RSS, then ARCHIVE) | #78 (merged) |
