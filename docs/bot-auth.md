# Signed requests from the collectors (Web Bot Auth)

The no-AI collectors can sign each request, so a site, or Cloudflare's verified bots programme, can check that a request
naming CyberView really comes from CyberView. It identifies the reader honestly and changes nothing else: same user-agents,
same addresses, same retry, back-off and
refusal handling. Nothing is signed until the steps below are done.

## How it works

- `scripts/lib/bot-auth.mjs` signs with `CYBERVIEW_BOT_KEY` (Ed25519, private key as PEM). Headers: `Signature-Agent:
  "https://cyberview.tools"`, `Signature-Input` (components `@authority` and `signature-agent`; `created`, `expires` 60 s
  later, `keyid` = JWK thumbprint, `alg`, a 64-byte `nonce`, `tag="web-bot-auth"`) and `Signature`. A followed redirect is
  signed again for its new host. Plain http is not signed.
- No key, a key that is not listed in `config/bot-auth.json`, or any signing fault: the request goes out unsigned, with one
  warning. A collection never stops for it.
- Public keys: `config/bot-auth.json`, served by the Worker (`workers/botdir`) at
  `https://cyberview.tools/.well-known/http-message-signatures-directory`, signed with the same key.
- Signed: the collectors run by `collect.yml`, `feeds.yml`, `cve.yml`, `cve-db.yml` and `linkcheck.yml`.
- Not signed: the AI workers (WebFetch), the matching and Library desks, the site's own checks, and collector runs outside
  GitHub Actions (the research loop's cloud sessions have no key; do not put it in an environment AI sessions can use).

## Exception to the post-quantum rule

The standard, as Cloudflare verifies it, fixes the algorithm as **Ed25519, which is not post-quantum**. This is an exception
to the "post-quantum everywhere" rule that the standard imposes. There is no post-quantum variant to use here, and CyberView
does not invent one. The key only proves who is asking; it encrypts nothing.

## Owner steps, in order

1. On your own computer, in a checkout of this branch: `node scripts/bot-key.mjs gen ~/cyberview-bot-key.pem`
2. Paste the printed public key into `"keys"` in `config/bot-auth.json` and commit it. Only `kty`, `crv`, `x`; never `d`.
3. Check the pair: `CYBERVIEW_BOT_KEY="$(cat ~/cyberview-bot-key.pem)" node scripts/bot-key.mjs check`
4. GitHub, repository Settings, Secrets and variables, Actions: add the secret `CYBERVIEW_BOT_KEY` with the whole file
   (BEGIN and END lines included). Then delete the file, or keep it somewhere offline.
5. The Worker secret needs no separate step: the deploy workflow ("Deploy the World cams Worker") copies the repository
   secret into the Worker.
6. Merge. If the secret was added after the merge, run that workflow by hand ("Run workflow").
7. Confirm the directory answers: `curl -i https://cyberview.tools/.well-known/http-message-signatures-directory` must show
   200, `content-type: application/http-message-signatures-directory+json`, a `signature` header, a `signature-input` header
   and your public key. Without the two signature headers, Cloudflare will not accept the key. If Cloudflare's bot rules
   challenge this path, let it through.
8. Read "Before you submit" below.
9. Cloudflare dashboard, the bot submission form (Manage Account, Configurations, Bot Submission Form; also called BotBase):
   - Verification method: **Request Signature** (Web Bot Auth).
   - Validation instructions / key directory URL: `https://cyberview.tools/.well-known/http-message-signatures-directory`
   - User-agent values: `cyberview-collector/1.0 (+https://cyberview.tools)`, `cyberview-feeds/1.0 (+https://cyberview.tools)`,
     `cyberview-cve-db/1.0 (+https://cyberview.tools)`, `cyberview-linkcheck/1.0 (+https://cyberview.tools)`,
     `cyberview-fx/1.0 (+https://cyberview.tools)`. Match pattern: `cyberview-`. (The breach-register and SEC requests name
     themselves `CyberView ...`.)
   - Public documentation page: `https://cyberview.tools/about.html`
   - Purpose: "Collects public security advisories, news feeds, vulnerability data and official registers for CyberView, a
     free public map of cyber threats for defenders. It only reads, names itself in every request and never
     disguises itself."

## Before you submit

Cloudflare's [verified bot policy](https://developers.cloudflare.com/bots/concepts/bot/verified-bots/policy/) (read
2026-12-25) asks for more than a signature:

- **The operator must be an organization or business**, not an individual running a bot for personal use. Decide who
  applies.
- **The bot must obey `robots.txt` and crawl-delay.** Today `robots.txt` is checked when a feed is admitted
  (`scripts/feed-check.mjs`, and at run time only for the industrial advisories), not by every collector on every run, and
  crawl-delay is not read. Close that gap before applying, or say so in the application.
- The public page about the bot must agree with the privacy policy and terms. Read them together once.

## References

[Cloudflare: Web Bot Auth](https://developers.cloudflare.com/bots/reference/bot-verification/web-bot-auth/), RFC 9421,
RFC 8037, and the IETF drafts `draft-meunier-web-bot-auth-architecture` and
`draft-meunier-http-message-signatures-directory`. Where they differ, this follows Cloudflare: `Signature-Agent` is a quoted
URL (later drafts use a dictionary, which Cloudflare rejects).
