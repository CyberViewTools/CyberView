# CyberView Subscription Scanner (browser extension)

Owner, 2026-12-16: the Subscription tracker must scan on its own; people should not have to type or export anything,
and it must be highly secure. The Scanner is a Manifest V3 extension for Chrome, Edge and Firefox (`extension/`). It
reads the accounts the person is already signed into, in their own browser, and hands what it finds to
https://cyberview.tools/tool-subs.html once. There is no server, no account and no Google or Microsoft app
registration.

## What it reads

| Place | Page | What is read |
|---|---|---|
| Apple subscriptions | apps.apple.com/account/subscriptions | the page's text: names, prices, renewal dates |
| Apple purchase history | reportaproblem.apple.com | the page's text after "Load more" (about a year): each receipt's date, items and total |
| Gmail | a search for receipts and renewals in the last two years (`CV_GMAIL_QUERY`, extension/sources.js) | the result rows only: sender, subject, date, Gmail's one-line preview. No email is opened. |

The Apple receipts answer the small Apple charges: each receipt's total is the APPLE.COM/BILL amount on the card, and
the tracker's charge decoder names what that charge was for (`appleReceiptFor`, site/tool-subs-lib.js).

## Security model

- **Off until yes.** Every place is an optional host permission. The popup's Yes asks the browser, which shows its own
  prompt for that one site; No gives the permission back. The extension starts with access to no site at all.
- **Least privilege.** Permissions are exactly `scripting` and `storage`. No `tabs`, no `<all_urls>`, no
  `host_permissions`, no `externally_connectable`, no `web_accessible_resources`. `scripts/extension.mjs check` fails
  the build if any of that changes.
- **No network of its own.** No fetch, XMLHttpRequest, WebSocket or beacon anywhere in the extension, and its pages'
  CSP is `connect-src 'none'`. The only traffic is the person's own browser loading the pages it was asked to read.
- **No remote code.** Every script ships in the package; the CSP is `script-src 'self'`; no eval or `new Function`.
- **Filtered at the source.** Readers run in the extension's isolated world on the page. Gmail rows from banks, card
  issuers or about cards and accounts (`SubsLib.guard`) are dropped before their preview is read. Card numbers,
  security codes and expiry dates are removed (`SubsLib.redact`) before anything leaves the page. The readers use the
  tracker's own lib (extension/lib is checked identical to site/tool-subs-lib.js).
- **Nothing kept by the extension.** The result is held in `storage.session` (memory only, never on disk) for at most
  ten minutes, handed to the tracker once (`take` deletes it), then gone. Tabs it opened are closed after reading.
- **One narrow hand-over.** The only content script runs on https://cyberview.tools/tool-subs.html. It accepts the
  page's "ready" only from that same window and origin and posts only to that origin; the background worker answers
  `take` only from that page and `scan` only from its own popup.
- **The page trusts nothing in it.** tool-subs.js cuts every field to a fixed length, parses the text with the same
  rules as pasted text, renders with textContent only, and stores the result inside the existing AES-GCM 256 encrypted
  entry `cv.subs` (AES-256 keeps a 128-bit margin against a quantum computer; nothing in the extension uses public-key
  cryptography that a quantum computer would break).
- **Sign-in stays with the person.** If a site wants a sign-in, the Scanner shows that tab and stops; it never sees a
  password.

## Checks

- `node scripts/extension.mjs check` (in `npm run ci` and build.yml): the rules above.
- `tests/unit/tool-subs-scanner.test.mjs`: the Apple receipt parser, renewals, the decoder and the check itself.
- `tests/test_all.py`: the tracker takes in a hand-over and shows its text as text.
- An end-to-end run (the unpacked extension against stand-in Apple and Gmail pages) was done by hand on 2026-12-16; it
  has not yet been run against real accounts.

## Publishing (the owner)

1. `node scripts/extension.mjs build` writes `dist/cyberview-scanner.zip`.
2. Chrome Web Store: a developer account (one-time US$5), upload the zip, privacy tab: single purpose "find the
   person's subscriptions for the CyberView Subscription tracker", host permissions justified per site, data use
   "not collected or transmitted". Edge Add-ons takes the same zip.
3. Firefox Add-ons: upload the same zip (the manifest carries the Firefox id `scanner@cyberview.tools`).
4. Then link the store pages from the tracker's "Scan automatically" panel (`scannerPanel` in site/tool-subs.js).

## Known limits

- Apple's and Gmail's pages change. A reader that stops finding anything returns "Read, nothing found"; it is fixed by
  updating that one reader.
- Chrome on Android has no extensions. Safari (Mac and iPhone) needs the extension wrapped in an Xcode project; not
  done yet.
- Gmail is read from the first signed-in account (`/mail/u/0/`).
