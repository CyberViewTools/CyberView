# Hoot, the CyberView assistant — design

Date: 2026-11-29. Status: approved by the owner (2026-11-29). Reviewed by a builder check; its questions are answered below (owner's answer on the chat button, the rest marked *builder's call*).

## Intent

Hoot (the owl in the logo) becomes a chat assistant on every page of cyberview.tools. A visitor asks a question in plain words and Hoot answers from everything the site publishes: events, CVEs and KEV entries, actors, live Library stories, OT/ICS advisories, grid and outage layers, reviewed Community posts, and the site's own pages (About, Tools, terms, privacy). His knowledge refreshes by itself whenever new data is published. He has a full personality. A scheduled desk keeps building him out and making him better.

Why: CyberView is "tools for defenders and everyday users", and most visitors will not know where things live on the site. Hoot is the friendly front door and the brand's face (launch on X: "CyberView and Hoot meeting the world").

## Decisions the owner made (2026-11-29)

1. **No AI on the site.** Hoot does not call any model when a visitor asks. Answers are built in the visitor's browser from published data plus hand-written personality content. No server, no per-question cost.
2. **Full personality.** Not a search box with a face.
3. **A routine builds him out and makes him better** over time.
4. **Blind.** Hoot sends and stores nothing about visitors: no logging of questions, not even anonymous misses. The improvement routine learns only from the site's data and its own test questions.

## Goals

- Answer common questions directly with real figures and links (what's new, is CVE-X exploited, who is actor Y, what's happening in country Z, what is CyberView, how do I use page P).
- Anything else: honest best matches as short cards linking to the page that holds them.
- Always current: knowledge is rebuilt by `scripts/build.mjs` on every deploy, which already runs after every data push.
- A consistent, likeable character whose mood follows the live data.
- Get better every week without the owner doing anything, with every change checked by CI before it is live.

## Non-goals

- No language model at question time, no server, no Cloudflare Worker, no hosted search service.
- No accounts, no saved chat history across visits, no analytics of what people ask.
- No voice of any kind (owner, 2026-11-29): no voice input, no read-aloud.
- Hoot never sends, stores or changes My software (`cwm.inv`). He reads it only for "Am I affected?" after the visitor taps to allow it, and only inside the browser (see §8).
- Hoot does not run the Scanner/app features or any network tooling.

## Anti-goals (would make this a failure even if it works)

- Hoot stating something the data does not say, or "answering" with confidence when nothing matched. When unsure he says so and offers the closest links.
- Hoot presenting unchecked reports ("Reported, being checked"), leak-site claims, unreviewed Community posts or unpublished Library drafts as facts.
- Jokes or cute tone about victims, outages that hurt people, or a severe incident.
- Slowing down page load: the chat code and knowledge must not load until Hoot is opened.
- Anything a visitor types leaving the browser.

## Constraints from the project (CLAUDE.md)

- Static site, strict CSP (`script-src 'self'`, `connect-src 'self'`): all code and data are self-hosted; no inline scripts or handlers; no innerHTML (build nodes, `textContent`); `scripts/security-check.mjs` must pass.
- Panels render inside `safe()` so a Hoot failure can never blank a page.
- Navigation rule 17: Hoot sits in the top row of the rail (desktop) and the top bar (phone); dialogs sit above the rail/dock; anything fixed to the bottom of a phone sits above the dock.
- AI-written text is labelled "CyberView Tools AI" (rule 15). Hoot's answers quote records that may carry that label; the records keep their label when shown. Hoot's own scripted lines are written by the Hoot desk (an AI job) and the panel footer says so: "Hoot answers from CyberView's published records. His lines are written by CyberView Tools AI."
- Every new page/view/routine gets an entry in `config/about.json` (`node scripts/about.mjs check`), docs in `docs/layout.md` and `docs/jobs.md`, README as applies.
- Jobs never push code: they may only change `config/` and `docs/` through `scripts/propose.mjs` (a PR that auto-merges on green CI). So everything the desk improves must live in `config/`.
- Usage: pipeline reserve applies (`budget.mjs can-build`); the desk runs on the subscription via the launcher like other weekly jobs, never the API key.
- Code commits authored by the owner, no AI attribution.

## Approaches considered

| Approach | Trade-off | Verdict |
|---|---|---|
| A. In-browser engine + build-time knowledge file + personality in config | Free, private, always current; answers limited to what rules and search can do | **Chosen** (owner: no AI) |
| B. Same index + a Worker calling a low-cost model with a daily cap | Natural answers; costs money per question, new server, abuse surface | Rejected by owner (no AI) |
| C. Full model per question, no cap | Best conversation; unbounded cost | Rejected |

For the improvement routine: learning from anonymous real misses was offered and rejected (owner: blind). The desk works from data coverage and a test set.

## Design

### 1. Knowledge file (built every deploy)

New `scripts/hoot-build.mjs`, called from `scripts/build.mjs` after the other outputs exist, writes `site/data/hoot.json`:

- `built_at`, counts, and a compact **document list**: one entry per answerable thing — `{ t: type, id, title, text (short, clipped), url, date, sev, tags, country, cves, actor }`. Types: `event`, `kev`, `cve` (workbench vulns/guides/analyses summaries), `actor`, `library` (live stories only), `ics`, `grid`/`outage` context layers (labelled as context, never as attacks), `community` (only `reviewed_at` posts, as text), `page` (sections of About, Tools, Vulnerabilities help, terms, privacy, FAQ text from config).
- A prebuilt **inverted index** (token → doc ids, with field weights for title/tags/cves/actor) so the browser does not have to index on open.
- **Facts for direct answers**: today's/7-day counts by category and severity, newest severity-3 items, newly exploited KEV, top countries, top actors, threat level (see Moods).
- Excluded by rule: `wire/latest` unchecked items, `claimed` events (attackers' claims; never in the file at all — *builder's call*, the safer reading), duplicates, drafts, quarantined records, anything the site itself hides.
- **Any CVE**, not just the 80 workbench vulns: for a typed CVE id, the engine fetches the same per-CVE bucket file the CVE page already loads (`data/cve/<year>/<thousand>.json` via `cvedb-lib.js`). It is a static file from CyberView's own origin, exactly what opening the CVE page does today; nothing is recorded by CyberView. *Builder's call*, consistent with the existing CVE page.
- **Page and FAQ text**: extracted at build time from the built About, Tools, Vulnerabilities help, terms and privacy pages (by section heading), plus `config/about.json`, plus a new `config/hoot/faq.json` the desk can extend (added to `docs/layout.md`). *Builder's call.*
- Size budget: target ≤ 400 KB gzipped (raised to 480 KB on 2026-11-30, when every known-exploited CVE joined his notes; they load only when the chat is opened); text fields clipped; older events beyond the bundle window come from `archive/search.json` lazily only when a query asks about older dates. The build fails the hoot step (warning, not the deploy) if over budget, and `verify-build.mjs` checks the file exists and parses.
- Reliability: a failure here is a warning and Hoot shows "my notes are being updated"; it never stops the deploy (reliability rules).

### 2. Engine (in the browser)

`site/hoot-chat.js` (lazy-loaded when Hoot is opened; `site/hoot.js` keeps the costumes and adds the open trigger). Steps per question:

1. Normalise (lowercase, strip punctuation, expand synonyms/aliases from config: "ransomware"→category, "canada"→country code, actor aliases, vendor names).
2. **Entity detection**: CVE ids, KEV, actor names/aliases, countries, vendors/products, categories, dates ("today", "this week", "yesterday"), page names.
3. **Intent match** against `config/hoot/intents.json` (patterns + required entities). Each intent has an answer template that fills from facts/documents. Starting intents: greeting, what's new, today's summary, is CVE exploited / CVE details, actor profile, country/region activity, category activity (ransomware, outages, OT, grid), what is CyberView / who made it / team, how to use page X, where is X on the site, privacy questions ("do you store what I type?"), help/what can you do, thanks/bye, small talk and easter eggs, "are you AI?".
4. If no intent fits: ranked search over the index (BM25-style scoring computed locally) → up to 5 cards. If the best score is below a threshold: honest miss line + suggestions.
5. Follow-ups: the panel keeps the last answered entity in memory for this page view only ("is it patched?", "show me more", "tell me about the actor") — never written to storage.

Every answer shows its sources as links to the CyberView page holding the record (event panel, CVE page, actor page, Library story, About section). No outbound links except those the record itself already shows.

### 3. Personality (all in `config/hoot/`, editable by the desk)

- `persona.json` — the character bible the desk and humans write to: a sharp, calm night-watch owl; warm, a little dry wit, never cutesy; calls the visitor "defender"; facts first, short; never jokes about victims, outages that hurt people or severity-3 incidents; honest when he does not know; says plainly he is a search owl, not an AI model, and that nothing typed leaves the browser.
- `lines.json` — pools of lines keyed by situation (greet-first, greet-return-today, greet-night, miss, thanks, idle nudges, mood intros, easter eggs, holiday lines), each pool several variants so he does not repeat; lines can carry placeholders filled from facts (`{new_today}`, `{top_country}`).
- `intents.json` — intents, patterns, templates, suggested follow-up chips. Templates are a small declarative language the engine interprets (pick a fact or a document query, filters such as type/date/severity/country, sort, limit, conditional lines, placeholders), so the desk can fix most wrong answers in config without code. Code supplies only the building blocks. *Builder's call.*
- `synonyms.json` — aliases and vocabulary.
- `tests.json` — the test set: question → expected intent/entities/must-include facts or must-link type, plus must-not rules (no unchecked items, no victim jokes).

**Moods** (set from the knowledge file's facts, shown by face/pose and line choice):
- calm (quiet day), alert (new severity-3 or newly exploited KEV in the last 24 h; tone goes serious, no puns), sleepy (local midnight–5 a.m., reusing the night cap), proud (an exploited flaw got a fix today).
- Moods draw on the existing logo in its own coordinates, like the costumes in `hoot.js` (eyelids, ear tufts up, head tilt). Respect `prefers-reduced-motion`.

**Remembering a visit**: "returned today" uses one `sessionStorage` flag (a greeting choice only, no question text). Under the blind rule this is the only thing stored, and it holds no content; privacy page lists it.

### 4. The panel (look and placement)

- Hoot in the rail/top bar stays the home link, and his five-tap head turn stays as it is (owner, 2026-11-29). Chat opens from a separate small round "Ask Hoot" bubble: on desktop just under Hoot in the rail's top row, on phones beside Hoot in the top bar. The bubble shows Hoot's current mood with a tiny face/dot, and is added to every page by `scripts/pages.mjs` (rail markup) and styled in `site/rail.css`.
- Desktop: a rounded glass panel beside the rail, about 380 px wide, not covering the rail. Phone: a sheet that slides up above the dock, full width, rounded top, page dimmed behind.
- Contents: Hoot's face with current mood, a greeting line, 3–4 suggestion chips, the conversation, a text box. Cards for results (type icon/shape, title, date, severity shown by shape as elsewhere, link).
- Matches the site's glass style and the colour-blind-safe category set; light/dark as the rest of the site. Keyboard: `/` or `?` focus is not stolen from pages; Esc closes; focus trapped while open; screen-reader labels.

```
 ┌─ Hoot ────────────── (alert) ─ ✕ ┐
 │ (owl, ears up)  Evening, defender. │
 │ Two new exploited flaws today.     │
 │ [What's new] [Is CVE-…exploited?]  │
 │ [Ransomware this week] [About]     │
 │ ───────────────────────────────── │
 │ you: who is volt typhoon           │
 │ Hoot: China-linked group seen in 4 │
 │ events this month, mostly US       │
 │ utilities. ▸ Actor profile  ▸ …    │
 │ [Ask Hoot…                    ↵]   │
 │ Answers from CyberView's records.  │
 └────────────────────────────────────┘
```

### 5. The Hoot desk (routine)

- Routine key `hoot`, name "Hoot desk", weekly, launcher (subscription), Sonnet, in `routines.json` with `status_key: last_hoot_at`, `max_age_hours` > 168, a stage row in `scripts/lib/stages.mjs`, a job in `docs/jobs.md` in the standard format, and `budget.mjs can-build` respected.
- Inputs: the latest `site/data/hoot.json` (and its coverage report, below), `config/hoot/*`, `config/about.json`, the NAV list, recent CHANGELOG/PR titles of site changes, the test report.
- Steps:
  1. **Coverage**: `node scripts/hoot-check.mjs coverage` lists page sections, data types, routines and map layers Hoot cannot answer about (compares about.json entries, NAV, doc types in hoot.json against intents/synonyms). The desk adds intents/synonyms/page text for each gap.
  2. **Tests**: `node scripts/hoot-check.mjs test` runs `tests.json` through the real engine in Node. In CI it runs against a frozen fixture knowledge file (`tests/fixtures/hoot.json`, built from a pinned data snapshot) so a pull request never fails because the live data moved; the pass-rate baseline is stored in `config/hoot/baseline.json` and a change below it is refused. The desk also runs a live pass against the current `hoot.json` and logs what moved. *Builder's call.* The desk fixes failing answers and adds new test questions (aim: +20 a week, including tricky phrasings, typos, other-language basics if useful).
  3. **Personality**: adds and refreshes line variants (holidays coming up, new site features), keeping to `persona.json`; retires lines that repeat too often.
  4. Writes a run log in `data/runs/` like other jobs and proposes the `config/hoot/` changes via `finish.mjs` → `propose.mjs` (auto-merge on green CI).
- Guards: CI runs `hoot-check.mjs test` and a lint (`hoot-check.mjs lint`): JSON schema, no links or HTML in lines, length limits, banned tone list (jokes near victim/outage words), all placeholders resolvable, persona rules. A change that lowers the test pass rate is refused. The desk never edits `site/` or `scripts/` (code changes it wants become a `for-claude` issue/REQUESTS entry, as with the improver).

### 6. Privacy and legal

- Privacy page: Hoot runs in your browser; what you type or paste (including into the scam checker) is not sent or stored; one session flag for greetings; "Am I affected?" reads your saved software list only after you allow it, on your device only. Bump `legal_updated` in `config/site.json`.
- About: a Hoot section (what he knows, how he updates, the desk) via `config/about.json`; the "team" line already lists Hoot.

### 7. Tests

- Unit tests for tokenizer, entity detection, intent matching, ranking, templates, mood selection, hoot-build exclusions (unchecked items, claimed events and unreviewed posts never present), size budget.
- Browser test (Playwright suite): open Hoot on desktop and phone, ask a fixed question, get an answer with a link; Esc closes; page still works if hoot.json is missing.
- `hoot-check.mjs test` in `npm run ci`.

## 8. The "AI feel" without AI (owner, 2026-11-29: "build out an AI feel for Hoot without being AI", "we need more")

All of this runs in the browser from the knowledge file, the page's own data and `config/hoot/`; nothing is sent or stored.

**Understanding**
- Typo tolerance (edit-distance against the vocabulary), stemming, synonyms and aliases.
- Compositional questions: several filters in one ask ("ransomware hitting Canadian hospitals this week" = category + country + sector + window), parsed into one document query.
- Conversation context for the page view: pronouns and ellipsis ("is it patched?", "what about Germany?", "older ones?") reuse and modify the last query.
- Clarifying questions when an entity is ambiguous (two actors share a name, a word is both an actor and a product), offered as chips.

**Talking**
- A sentence planner builds answers from several facts with varied openers, connectives and lengths (variants in `lines.json`), so the same question rarely reads the same twice; mood changes word choice.
- A short "thinking" beat (head tilt, 300–700 ms, scaled to the work done) and the answer typing itself out; reduced motion shows it at once.
- Glossary: "explain X" / "what is Y" in plain words, newcomer level, from `config/hoot/glossary.json` (desk-grown, English and French).
- Suggested next questions after every answer.

**Doing things on the site**
- Drives the page through each page's own public functions: turn the globe to a country, open an event, start a pattern/campaign replay, filter the archive or trends, open a CVE page, jump to a Library story, switch light/dark. Each page registers the actions it supports (a small action registry; pages that do not register simply offer a link instead).
- Knows what the visitor is looking at: the current page, the open event or CVE, the active filters; offers matching help ("You're on CVE-… — want the fix guide?").
- Counts and compares ("how many outages this month vs last?") with a small single-colour bar or sparkline inside the answer (chart rules apply: question first, caveats under it).

**Deeper answers**
- Explain an event: what happened, who is affected, severity and why, what to do, what is linked (stated links only, rule 10).
- Story of an actor or campaign: dated timeline plus a short narrative, built only from stated links and attributions, each with who said so.
- "What's heating up?": spikes against each country/sector/actor/CVE's own recent baseline, with the numbers shown.
- "What should I do?": defender checklists from fix guides and hunt guidance for that CVE, category or sector.
- "Am I affected?" (opt-in): after an explicit tap ("Let Hoot check your saved software list on this device"), runs the workbench's own matching against `cwm.inv` in the browser and summarises the result; the permission lasts for the page view only, the list is never sent, logged or copied into the chat history, and the privacy page says so.

**Interaction**
- Watch while here: "tell me if anything new hits Canada / this CVE / ransomware" sets an in-memory watch checked when the page's normal data refresh lands; Hoot pops up with the new item. Gone when the tab closes.
- Guided tour for first-time visitors (offered, never forced): Hoot walks through the pages, highlighting each part.
- Command bar: Ctrl/Cmd+K (and the Ask Hoot bubble) accepts commands as well as questions ("go to library", "replay this campaign", "dark mode").
- Tabletop: Hoot runs the current tabletop exercise as a conversation, using the exercise's own content.
- Quiz: "test me" asks questions built from the glossary and recent events.
- Notebook: pin answers during a visit; copy all as text. Not stored.
- Shareable answers: a link carrying the question in the URL fragment (`#hoot=`), which browsers never send to a server; opening it asks Hoot the same question against the latest data.
- French: Hoot answers in French when asked in French or when the browser language is French; `lines.json`, `intents.json`, `glossary.json` and `tests.json` carry `fr` alongside `en`.
- Timely nudges (rate-limited, dismissible, never on the first seconds of a visit): e.g. idle on the globe → "Want me to explain what's lit up red?"; a new severity-3 item lands → mood turns alert.
- Remembers a name the visitor gives, for the page view only.

**Everyday users (owner asked for more, 2026-11-29)**
- Scam checker: the visitor pastes a message, email or link; Hoot checks it in the browser against CyberView's scam warnings, known-bad domains already in the data and a red-flag rule set (`config/hoot/redflags.json`, desk-grown), and explains each flag. Nothing pasted is sent; links are never opened or fetched.
- "Was my service breached?": looks up a company in breach notices and events; says what happened, what was exposed as the source states, and what to do.
- "Is it down?": checks outage layers and status pages for a service or area; outages are never called attacks unless an official source says so.
- Home security checkup: an interactive checklist (router, updates, two-step login, backups, recovery options) with a score and tips; held in memory only; Hoot never asks for or accepts passwords and says so if one is pasted.

**Fits the person**
- Role picker ("who are you?": home user, small business, IT, OT engineer, student) sets depth, wording and which checklists appear, for the page view.
- Every answer has a simpler / more technical toggle.
- "How I know this": each answer lists the records used and a strength label from source count and review state (solid / fair / thin).

**Bigger picture**
- "How does this affect everything?": impact chains across sectors, vendors, OT and the grid, from stated links and attributions only, each step saying who stated it; context layers stay labelled as context.
- Side-by-side comparison of two actors, CVEs, countries or sectors.
- Owl's-eye: on the first visit of a day, the top three things; on Mondays a weekly recap.
- This day in cyber history, from CyberView's own archive.

**Character depth**
- Backstory and traits in `persona.json`: a barn owl on the night watch, likes and dislikes, catchphrases, running jokes, seasonal arcs; tone warms gradually over a conversation.
- Animation set drawn in the logo's coordinates: wing wave, nod, head tilt, feather ruffle when alert, blink, a flight across the screen during the tour; a small reaction when a new pin lands on the globe. Reduced motion: still poses only.
- "What I learned this week": when the desk merges new skills, Hoot mentions them once to returning visitors (from a `changelog` list in `config/hoot/`).
- Session-only badges for exploring and a handful of hidden easter eggs (desk-curated, tone rules apply).

**The desk grows all of this weekly**: new phrasings per intent (paraphrase sets in `intents.json`), glossary terms, French lines, actions for any new page or feature (as a `for-claude` request when code is needed), new quiz items, and tests for each.

## 9. Safety, reliability and launch gaps (added 2026-11-29)

- **"I've been hacked / scammed" help flow**: a calm, step-by-step intent (stop, secure accounts, keep evidence, call your bank if money moved, report) pointing to official reporting places by country — Canada: Canadian Centre for Cyber Security, Canadian Anti-Fraud Centre, local police; US: IC3, FTC; others from `config/hoot/report-to.json` (official government pages only, desk-maintained, links checked by linkcheck.yml). Serious tone, no puns, alert mood off.
- **Declines attack help in character**: "how do I hack / exploit / DDoS …" gets a short refusal that redirects to defence (fix guide, detection). Answers never contain exploit code, payloads or attack commands; the `NOCODE` check in `scripts/lib/validate.mjs` runs over all `config/hoot/` text in `hoot-check.mjs lint`.
- **Freshness and offline**: Hoot states the age of his notes when it matters ("as of 12 minutes ago") and uses `freshness()` thresholds; `site/sw.js` caches `hoot.json` and the chat code so Hoot keeps working from the last good copy offline and says so.
- **Terms**: a short Hoot section in the terms (information, not professional advice; no warranty; may be wrong — check the linked records); bump `legal_updated`.
- **Off switch**: `config/site.json` `hoot.enabled` (default true); false hides the bubble and panel on every page at the next build.
- **Meet Hoot for search**: a crawlable "Meet Hoot" section on the About page (what he is, what he can do, example questions) with structured data, supporting search for "hoot", "cyberview owl", "cyberview owl hoot"; the existing SEO meta keeps the owl naming.
- **Weekly owner report**: each desk run posts a short summary (skills added, test pass rate and its change, coverage gaps left, code requests filed) as one GitHub issue labelled `hoot-report`, updated in place rather than a new issue each week.
- **Performance**: search and scoring run in a Web Worker (`site/hoot-worker.js`, same-origin, allowed by the CSP); the size budget is enforced by the build; input is debounced; the panel and worker load only when opened.
- **Accepted trade-off (owner: blind)**: with no record of real questions, the test set is the only quality measure; the desk widens it every week with new phrasings, typos and everyday-user questions.

## Phasing (builder's call)

1. Knowledge file, engine (in a worker), panel, Ask Hoot bubble, core intents including the hacked/scammed help flow and attack-request refusals, personality and moods, freshness/offline, off switch, terms section, Meet Hoot section, tests in CI.
2. Conversation context, clarifying questions, sentence planner, glossary, explain-event, story, heating-up, counts/compare.
3. Site actions and page awareness, command bar, watch-while-here, tour, nudges.
4. Am I affected and scam checker (with privacy page update), breached/is-it-down, home checkup, role picker, impact chains, comparisons, owl's-eye, history.
5. Tabletop, quiz, notebook, share links, badges, full animation set, French.
6. Hoot desk routine live (it can start after phase 1 and grow with each phase).

## Left to the builder

- Exact scoring function and thresholds (tune against tests.json).
- Exact file split between `hoot.js` and `hoot-chat.js`, and the index encoding, within the size budget.
- Animation details for moods, inside the logo's coordinates and the reduced-motion rule.
- Initial content volume: at least 40 intents, 20 line pools with 6+ variants each, 100 glossary terms, 250 test questions (English) before phase 1 ships; French content by phase 4.
