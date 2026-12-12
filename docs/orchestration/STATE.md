# CyberView — orchestration state

Durable working memory for the CyberView lead/build lane. Read this plus `docs/orchestration/BACKLOG.md` to pick up where the last session left off without reading any prior chat. The chat is a disposable driver; the repo is the memory. Rewrite this file in place (not append-only) as things change.

## As of 2026-12-12 (03:00 UTC)

- **Research spans were starving themselves (#522, merged 02:42 UTC).** On 11 December 347 of 429 researchers were cut off with nothing written; a span of 16 researchers and 48 stories published 2 to 5 events and the backlog reached about 1,300. Cause: every worker ran `fuse.mjs show` and `done` per story (a full story build each, 32 s) and then the full `build.mjs` (82 s), about twenty at once. Fixed: word and name lookups in `scripts/triage.mjs` (story build 32 s -> 4 s, same stories), a stored build for `fuse.mjs show`/`done` (0.1 s), report leads prepared once in `scripts/claims-desk.mjs` (validation 30 s -> 5 s), and `build.mjs --check` for workers (full build 82 s -> 26 s). First spans after the merge: 72 of 72 workers finished, a cycle every 3.5 to 4 minutes, 7 to 10 new events and about 15 updates a cycle, backlog 1,305 -> 1,116 in 19 minutes.
- **The limit is now usage, not time.** A cycle costs about $5 and there are about 17 an hour; the stop level (`usage_budget.stop_pct` 120 of a $112 window) is reached well before the backlog is empty. Raising it is the owner's call (the real plan limit is unknown and the API fallback is off).
- **One bad record fails CI for every pull request.** A worker left `attribution` half-written in one event (by and url only); the strict build in build.yml failed for all PRs until it was repaired on the data branch. `finish.mjs` committed it all the same: worth finding out how.
- **Every deploy run is red, though the site is published.** `deploy-pages` succeeds; the step "Fail when the live site refuses GitHub's runners (Cloudflare HTTP 403)" fails (0 green of the last 28 runs). Owner: let GitHub Actions past Cloudflare's bot protection for cyberview.tools.

## As of 2026-12-11

- **Research no longer runs from Actions.** The `Job:` workflows (research sweep, sorting desk, triage desk, improver, daily brief, analysis) are disabled. Research runs from the Claude Code session "CyberView launcher (scheduled jobs) v3" and a 48-hour watch routine, as chained spans (#501, #504). The older launcher, ops and standby sessions are archived.
- **Post-quantum check rebuilt in Rust.** Shared crate `crates/pq-core` (#503); the handshake test `workers/pq-rs` runs as its own Cloudflare Worker `cyberview-pq-probe` on `/api/pq/probe*` (#505); the JavaScript test is retired (#506); the page's rules are WebAssembly from `crates/pq-web` (#507); the outside handshake test `services/pq-probe` runs on Google Cloud Run through `pq-probe.yml` (#502). Accuracy, layout and scoring: #497, #500.
- **#508** keeps sextortion, child exploitation, romance and investment scams off the map.
- **Hosting.** GitHub Pages behind Cloudflare. Cloudflare Workers: `cyberview` (router, cams, pq routes, the collect clock) and `cyberview-pq-probe`. Netlify is no longer used.
- **Owner to-dos.** Let GitHub's runners through Cloudflare bot protection (the post-deploy live check fails, so Pages deploys go red); add the `GH_DISPATCH_TOKEN` secret to the `cyberview` Worker so its clock can start collect every 15 minutes; remove the `sql-security-tests` required check so #396 (removes the account pages, Supabase and the email alerts workflow) can merge.
- **Cleanup on 2026-12-11.** Closed the stale or duplicate PRs #149, #153, #157, #163, #167, #176, #479 and #487 (#493 carries the same change). Removed `legacy/` (the v1.0 artifact page and a 2026-11-17 CISA snapshot). Still here on purpose: `scanner/` (the old Node scanner; its tests, `scanner-release.yml` and `security-check.mjs` depend on it) and `cve-db.yml` (runs only by hand).

## Earlier (as of 2026-11-26, evening)

Merged today (#207, #214, #215, #217, #219, #220, #221):
- **Library live, billed only to the API key.** Routine `library` is on and `library.backfill` is true (the backlog follows the pilot). It runs from `.github/workflows/library.yml` (cron `17,37,57 * * * *` AND after every "Deploy to GitHub Pages" run, skipped until 5 minutes after the last run ended, because GitHub skipped the cron for hours). It bills only `CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY`, never the subscription, within `library.api.monthly_usd_cap` ($75 a month, counted apart from the pipeline's fallback cap; `libraryServedNow` / `libraryDecision`). Waves: read 150, audit 150, write 16, review 16; `library.concurrency` 8/6/4/4; `library.run_minutes` 18 on a runner. First run: 150 reads, 109 cards passed the script checks (41 unread: quote or value not found word for word), 15 drafts, $0.66. By the evening the Library page showed reviewed stories.
- **The API key needs a workspace header.** The owner's key belongs to no workspace; the API refused every call (`400 ... must include the anthropic-workspace-id header`). Repository variable `ANTHROPIC_WORKSPACE_ID` = the "Cyberview" Console workspace; `library.yml`, `ai-job.yml` and `ai-launch.yml` send it as `ANTHROPIC_CUSTOM_HEADERS`.
- **Six web-independent jobs off the launcher session.** triage, brief, improver, analysis, security-review and tabletop each run from `.github/workflows/job-<job>.yml` (one cron each, equal to routines.json; shared steps `ai-job.yml`), billed to the API key. Their "CyberView L:" scheduled tasks are disabled (Triage desk, Daily brief, Improver, Analysis, Security review, Tabletop). `ai-launch.yml` is manual only; `vars.AI_LAUNCH` is no longer read by anything. GitHub did not reliably start the 16 schedules ai-launch.yml used to hold.
- **Triage fixed.** It timed out every run from 25 Nov (subscription and API): every `fuse.mjs` call rebuilds all stories (~12 s with ~19,000 leads) and it closed stories one call each. `fuse.mjs done` now takes many `<id> "<reason>"` pairs (one build); the desk closes in batches of up to 30. Verified: a run closed 22 stories in 5.7 min for $0.02.
- **Badly named event files.** A worker saved `gh0strat-oCam-...json`; the job committed with --force and build.yml went red for every PR. `finish.mjs` now renames NEW event files to a valid id before the build (`scripts/lib/event-names.mjs`).
- **Tests off live data.** Library desk run tests use empty folders; the Library zero-state browser check drops the copied built Library; the phone status-page length budget is 6,400 px (6,026 once the Library routine was on).

Still on the launcher session (subscription), by design: the web jobs (sweep, backlog, review, analyst, verify, advisory, regional, report-review, scout), because runner IPs get bot-challenged on core news sources. They still re-read the session's history on every wake.

Owner next: read the pilot stories and `node scripts/library-desk.mjs pilot-report` when the pilot latches; decide the audit share after the pilot (`library.audit_pct`, ships 100). 41 of the first 150 cards failed on quote or value matching; normalising whitespace and punctuation before comparing would save re-reads (not done).

Open PRs (not from today): #198, #176, #167, #163, #157, #155, #153, #149.

## Earlier (as of 2026-11-23)

Merged today:
- #126 — efficiency gates (fixes the follow-up 15-minute clock bug, turn caps, usage reserve)
- #127 — accuracy eval set (`scripts/evals.mjs`)
- #128 — phone-feed test fix
- #129 — API-key fallback
- #130 — `--ics` results in summary.txt / inventory.csv / report.html
- #132 — cost tiering

Merged since: #134 — public + internal description refresh (About/Status prose for the accuracy eval set, API fallback
and cost tiering; feed count corrected to 280; BUILD 1.70).

Open (this session):
- #136 — started as three fixes from the status page Routines section, then grew into the audit below (branch claudex/zen-hypatia-y3utma, DRAFT by choice, full CI green: 1043 unit, 668 browser). Opening it ready triggers a one-off ~67-run review drain, so the owner picks the moment. First three fixes:
  - `scripts/review.mjs`: the queue windowed on `first_seen` while `needsReview` fires on `updated_at`, so 66 of 67 events changed after their review could never be re-queued (queue said 1, pipecheck 60). Now an exported pure `inReviewWindow()` on `waitingSince`. Live effect: queue 1 -> 67. Draining it is a one-off ~67 reviewer runs, so expect a short spike and a truer accuracy number afterwards.
  - `config/pipeline.json`: `sweep.gap_pass` false. The pass sat at the gap_max_every_minutes ceiling and then ran 143 times in a row adding nothing: 278 runs, 118.4 M tokens, $76.56 of the week's $858.58. Every other gap_* dial untouched, so flipping it back restores prior behaviour exactly.
  - `scripts/collect.mjs` + `scripts/lib/net.mjs`: on a 415 only, ask once more without our `accept` list, same identifying UA. Fixes the four 415 collectors (Daily News/HabariLeo Tanzania, Lefaso.net, Ciberseguridad LATAM). Not a block workaround: 401/403 stop is untouched and a persistent 415 still fails as 415.
  - Done with two worktree subagents (lanes A and B, Sonnet, ~200 K tokens total) plus inline work; one CI run, one PR. Note for next time: the feed collector uses `fetchFeed` in `scripts/collect.mjs`, NOT `net.mjs` `get()`.

- #140 — scanner `match`: a full report from files the operator already holds (nmap `-oX` with `-sV`, an SBOM, a package
  list), for assets that cannot be scanned. New `scanner/lib/inputs.mjs` adapters return `fingerprint.mjs`'s own record
  shape, so the matching, rating, CISA priority and all five outputs are the scan's code unchanged; CPE/purl give the
  vendor the matcher needs; `--assume-exposed` (default internal) moves only CISA's deadline. Nothing is contacted and the
  report says so. Decision 23 in `docs/scanner.md`.
  Also in #140: the offline `lookup <CVE>` reader (`scanner/lib/lookup.mjs`) — one CVE from the same snapshot, with the
  rating, CISA's deadline for both exposure answers, the NVD ranges, the fix, whether a fingerprint can find the product
  at all, and `--version` to check a version you hold. A reader, not a matcher: no new data path, and a CVE the catalog
  does not hold is reported absent rather than guessed at. **tk-matchers is complete** with this.
  Also in #140: **scan-hellos-2** — four more `--identify` hellos (Kafka ApiVersions, Redis PING, MQTT CONNECT, MongoDB
  `hello`), decisions 23-27 in `docs/scanner.md`. Three of the four answer a posture question, not a version question:
  Redis `+PONG` = no password at all (high), MQTT CONNACK 0 = anonymous connections accepted (high), MongoDB says
  plainly that `hello` is pre-auth by design and so does NOT show whether access control is on. No version is invented
  anywhere: no Kafka release from an API set, no MongoDB release from `maxWireVersion`, because neither mapping is
  published. SQL Server PRELOGIN is deferred with three named spec gaps, JetDirect PJL rejected (raw 9100 would make
  non-PJL printers print the probe), Oracle TNS/NetBackup/ACME deferred.
  **Correction to this file's earlier claim:** it said the wave-3 research had sourced the byte layouts for these
  protocols. It had not — `handoff/scan-research-pack.md` lists them under "Needs a hello (not built here)" and records
  only the message names. Every byte shipped here was sourced from the protocol's own specification in this session.

Prior open item (merged):
- Public + internal description refresh. Surfaces the recent operational work (#127 accuracy eval set, #129 API fallback, #132 cost tiering) in the public prose and corrects drift:
  - `config/about.json` "ops": added measured-accuracy test set, model tiering (least-costly-capable, Opus only where needed) and non-stalling publishing (subscription-primary, API fallback within a monthly cap). Numbers still live-filled; `about.mjs check` green.
  - `legal/about.html` "How it is made": feed count 220→280 (live total is 280 = 228 collect + 52 feeds.json), X noted as a lead-only source (never evidence), new "Accuracy, cost and reliability" bullet linking the status page.
  - `site/status.html`: one-line note on the Accuracy section about the eval test set (fallback/tiering/accuracy are already surfaced live via health.json + the Accuracy/Improver sections, and `nav.js` injects the Actors/Scanner links, so no nav edit needed).
  - `site/app.js`: BUILD 1.69→1.70 (2026-11-23), since a tracked site/ file changed.

Open PRs: #140 (scanner `match`) and #136 (pipeline audit) (confirm with the GitHub tools when you run — there is no `gh pr list` here, only `gh api search/*`).

## Audit of 2026-11-23 (four read-only lanes; findings VERIFIED by the lead before acting)

Fixed in #136 (full CI green: 1043 unit, 668 browser):
- `usage.mjs resetFrom` could not parse the weekly reset format ("resets Nov 28, 8pm (UTC)") and fell back to 60 minutes against a real 125 hours. With the API fallback armed this made it FLAP hourly instead of staying on fallback. Cross-checked against the session's own `rate_limit_info.resetsAt`.
- `linkcheck` took a HEAD 404 as authoritative; dailysecu.com returns HEAD 404 / GET 200, so the 9 "dead links" were false positives and the verify desk could replace VALID citations. Now retries GET on 404/410 and rotates through all ~1250 URLs instead of re-checking the first 400.
- `pipecheck` judged 14 of 34 routines with a heartbeat, so verify (30 h) and advisory (28 h) were dead while the page said "24 of 24 on time". Now derived from routines.json, with a grace window for never-run routines and the MAX_OPEN_PER_RUN cap respected.
- Five metric artefacts: feed "waste" ranking counted first-run backfill; heartbeat-only routines read "0 runs"; `scams` read 100% idle while publishing 54 warnings; `closed` summed stories and leads; 130 pre-logging events read "unknown writer" (22% of the accuracy denominator).
- 170 of 361 hygiene warnings were invented tags: the preamble named 3 of 23 allowed tags. All 23 now listed, with a drift test.
- On-file gate (`gates.mjs`, wired into `updates.mjs`): no updater worker when the only new input is a publisher the event already cites. Reopens on a new publisher, gov/vendor/research source, new CVE, new figure, claim kind, or after 24 h.
- Research loop: span-bounded leader lease; no heartbeat or hand-over commits, one claims commit per cycle (~120-190 of 358 daily bookkeeping commits). CONTINUITY.md's lease row was updated to match.
- **A limit park now ends when a worker is served again.** Parsing the weekly reset correctly (above) turned ONE transient refusal into a 5-day park: `budget.mjs` flipped from BUILD OK to "no build work until 2026-11-28" even though 83 workers were served after the 13:57 refusal and the plan reports status `allowed`. A worker served past a 5-minute grace now ends the park, so a genuine limit still holds to its reset but a transient one cannot stop publishing. This was MY regression, caught by running the gate rather than trusting it.
- The usage percentages now say they are headless-only, since the ledger cannot see the dispatcher or interactive sessions.

Corrections to earlier conclusions in this session (all MY errors, recorded so they are not repeated):
0. **The Guardian was never missing.** An audit lane read a PARTIAL trigger listing, found no Guardian in it, and reported it absent; that went into the lead's report to the owner and into these files as a possible broken reliability invariant. A complete listing (126 tasks, 8 pages, `has_more: false`) shows "CyberView: Guardian" `trig_01AQNQvXJeLj2JLtnCuDDHUX` ENABLED, `47 */2 * * *`, fresh session, last run SUCCEEDED 2026-11-23 20:47Z. Lesson: never report a scheduled task as absent from a listing that was not paged to completion. The repo also resists de-registering it on purpose - `tests/unit/jobs.test.mjs` asserts guardian stays active, and `about.mjs check` requires every active routine to be described.
1. The "most wasteful feeds" list (msrc 129 leads/0 used, zdi 31/0) is first-run BACKFILL, not ongoing waste. Feed pruning saves almost nothing: a feed is a cheap HTTP GET and the spend is in agent workers.
2. The 1,711 "already on file" closures are `backlog.mjs auto` RULE closures and cost no worker — `isOpen = s.open > 0 && !s.event` (fuse.mjs:161) means an on-file story never reaches a researcher. It is log noise, not spend. The gate targets updater workers, a smaller real win.
3. Lease commits never drove deploys: `NO_DEPLOY` (repo.mjs:50) already exempts `leases.json` and git-sync returns early when every changed file matches.

Also measured, deliberately NOT changed:
- Do NOT promote the proposed accuracy checks to errors. Measured catch is ~14% of corrections (33 of 234), not 40%; `occurred-round-hour` is 50% precision and `source-published-partial` 66%, so promoting them would quarantine ~49 events reviewers PASSED. An error hides an event from defenders — wrong trade for a style rule.
- Rework costs ~$11-15/week at the margin, not hundreds. Fix accuracy for quality, not savings.
- `monitor.mjs:50-55` DOES check every routine, but only alerts above 2x `max_age_hours` (exit 1); between 1x and 2x it exits 2 and the workflow opens nothing. That is why a 30-hour-dead desk was silent. LEFT AS IS on purpose: pipecheck now catches at 1x and opens the `pipeline-alert`, verified live (`4 problem(s); 24 of 24 stages on time` became `10 problem(s); 34 of 41`, with verify 30 h and advisory 29 h both `late` and scout `idle` in its grace window). Lowering monitor's threshold too would only duplicate alerts; it stays the second-tier "it has stopped" signal.
- The usage ledger is blind to 25-50% of consumption (dispatchers, interactive sessions, subagent-run claims/outage/moderator). `canBuild`'s 35% pipeline reserve is computed on headless-only numbers, so the real reserve is smaller than intended.
- Leave the ~154 old hygiene warnings, and `action-unsourced` / `corroborated-note` (chance-level precision).

## Usage audit of 2026-11-23 evening (scheduled tasks, dispatcher sessions, workers)

Measured, not estimated (session transcripts via list_events, data/usage ledger):
- **Dispatcher sessions are the context problem.** 17 "CyberView 4: ..." scheduled tasks resume ONE session (session_013C7AZ5CZCr8dMQSMHM1eo5, ~5-6 wakes an hour: Research :05/:20/:35/:50, Backlog :55, Review, Triage, Analyst ...) and 2 "standby" tasks resume another (session_013C7AZ7WzHrDL7e9QagpvvF, :12/:42). Sonnet's 1 M window means they almost never compact: ops is at ~440 K tokens, standby ~530 K. Every API call of a wake re-reads all of it: ~$0.22-0.30 per wake (3-5 calls x 430-530 K cache reads) for one shell command. Lifetime: ops $222, standby $36 - none of it in the usage ledger. Most standby wakes only print "standby, loop running elsewhere".
- **Workers carried ~38 K tokens of context they never use.** `claude -p` loaded the full default tool set and the session's MCP servers (~30 K; `--allowedTools` only blocks use, it does not remove definitions) plus CLAUDE.md (~8 K). One-turn worker measured: 47.6 K -> 17.5 K (`--tools` + `--strict-mcp-config`) -> 9.4 K (`CLAUDE_CODE_DISABLE_CLAUDE_MDS=1`). Average worker turn re-read 32-59 K, so this is roughly half of all worker input tokens. FIXED in scripts/run-job.mjs `workerArgs`/`workerEnv` (permissions and the git deny unchanged; e2e-checked: node, WebFetch work, git denied). Workers get no SETUP section, so nothing tells them to read CLAUDE.md; their rules are the preamble.
- Worker spend: ~$230/day, 95% inside the research loop (researcher-deep $87/day; claims, outage, follow-up gated today).
- The fresh-session tasks "CyberView health watch" and "CyberView Grok review" start with NO checkout and no GitHub access (health watch 23 Nov 22:33 reported a 403 and an empty home dir) and run on the default model (Opus, ~$0.29 a run). They cannot do their job as configured; the Guardian clones the public repo itself and works.

- **Fresh session per wake does NOT work with tool-created scheduled tasks (probed 2026-11-23 22:55).** A task made with create_trigger(create_new_session_on_fire) starts a session with no checkout, no `add_repo` tool and no push access, even when created from the `cyberview` environment (which has the repo saved). Headless `claude -p` does work there. Options: tasks created in the claude.ai routines UI with the repository attached, or the loop in GitHub Actions with a CLAUDE_CODE_OAUTH_TOKEN secret. `node scripts/dispatch.mjs <job> --exec` (this PR) makes either one a single shell call.
- Disabled 2026-11-23 (owner): "CyberView health watch" and "CyberView Grok review" (no checkout, ran on Opus, could not do their job). The Guardian still runs every 2 h.

## Pen test of 2026-11-23 (PR "Pen test fixes")

Fixed: fallback key no longer in worker env; protectDeletes --no-renames; issue intake (verify desk reads only `scripts/issues.mjs list`: pipeline issues from automation/maintainers + fenced event-report tips, answers via `issues.mjs reply`; moderator answers reports via `chat.mjs resolve-report`; neither role has `gh api` any more); Grok trust (`scripts/lib/grok-trust.mjs`: write access + for-claude label); event-report issue form (the old `?labels=` link was ignored for visitors); frame-buster in nav/account/unsubscribe; sw.js cache v2 keyed by path, only deletes cyberview-* caches; ReDoS in workbench isVer and scanner VER; leak-host trailing-dot bypass.
Owner decided to KEEP (2026-11-23): `Bash(node:*)` for workers (the site auto-publishes by design) and auto-merge of job config/docs PRs.
Follow-up (2026-11-24, all pen-test leftovers): Supabase session now in the tab's sessionStorage (only the PKCE verifier in localStorage; privacy page + legal_updated); consent record set by the database (supabase/migrations/0002_consent_trigger.sql, tests/sql/consent_test.sql, run in CI); scanner releases carry signed build provenance (actions/attest-build-provenance, `gh attestation verify`); money figures stripped from the public ops.json/efficiency.json (`stripCosts`; the ledger on the public data branch still has costs); run-log times from the log itself, never made up (`scripts/lib/runlog.mjs`); worker env: AWS keys blank, GH tokens a placeholder (the session proxy authenticates GitHub itself). The site address is now one setting (`config/site.json` site_url / vars.SITE_URL, `scripts/lib/site-url.mjs`).
Owner chose a custom domain via Cloudflare: steps in docs/custom-domain.md; waiting on the owner to buy the domain.
Still open: CLOUDSDK_AUTH_ACCESS_TOKEN is re-injected into worker shells by the cloud platform even when blanked (platform-side).

## Pending owner actions

1. Done 2026-11-26: `CYBERVIEW_FALLBACK_ANTHROPIC_API_KEY` is a repository secret (GitHub Actions) and `ANTHROPIC_WORKSPACE_ID` a repository variable. For the cloud launcher's fallback, the same env var in the cyberview environment. Names only — never a value here.
2. Optionally disconnect unused MCP connectors: Alpha Vantage, Inkbox, Netlify (CyberView uses none of these). Keep the Cloudflare Radar, EIA and ENTSO-E API keys — the grid-analysis pipeline uses them.
3. Open 2026-12-05: in Settings → Rules → Rulesets → "main: pull requests and CI", remove `sql-security-tests` from the required status checks (keep `validate` and `browser-tests`). The check tested the Supabase account schema, which PR #396 removes along with its CI job, so the required check never reports and #396 cannot merge until it is removed. Claude Code sessions cannot change rulesets (the GitHub proxy refuses settings writes). #396 merges by itself once this is saved.

## Model map (from #132)

- Opus: exploit-analyst, analysis, security-review only.
- Sonnet: researcher-deep, updater-deep, followup-deep, editor, tabletop (detailed-harness prompts in `docs/jobs.md`).
- Haiku: classifier, moderator.

Changed directly by the owner citing the #127 evals (the Opus deep roles were not more accurate).

## Scanner remainder (after #140)

The protocol-hello family is closed except for SQL Server PRELOGIN, which is deferred on three specific, named spec
questions (decision 24), not on effort. DNP3 still waits on an operator-supplied outstation address (decision 20).
DNSSEC stays out while `node:dns` cannot ask for DS or DNSKEY. ~31 catalog rows have no public fingerprint. The
remaining Active rows are the path-rail review (MTA-STS, FHIR) and the tk-diff watch half, both Design-stage.

## Known flaky test

Two scanner cert/TLS tests in `tests/unit/scanner.test.mjs` are CPU-timing-flaky under full-suite parallel load (pass in isolation / on re-run). Pre-existing.

## How to continue cheaply

Start a FRESH session per workstream, seeded from a standing prompt plus this file; don't keep one long thread. Write decisions here the moment they're made.
