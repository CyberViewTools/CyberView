// The places the scanner can read, and nothing else. Each one is off until the person turns it on in the popup, which
// asks the browser for permission to that one site. Shared by the popup and the background worker.
"use strict";
var CV_GMAIL_QUERY = "newer_than:2y {receipt invoice subscription renewal renews \"free trial\" membership billing \"your plan\" \"payment received\"} -category:promotions -category:social";
var CV_SOURCES = [
  { id: "apple_subs", title: "Apple subscriptions", origin: "https://apps.apple.com/*", url: "https://apps.apple.com/account/subscriptions",
    reader: "readers/apple-subs.js", reads: "The list of App Store and Apple subscriptions on your Apple account: names, prices and renewal dates." },
  { id: "apple_history", title: "Apple purchase history", origin: "https://reportaproblem.apple.com/*", url: "https://reportaproblem.apple.com/",
    reader: "readers/apple-history.js", reads: "Your Apple receipts: what each Apple charge on your card was for, including the small ones." },
  { id: "gmail", title: "Gmail", origin: "https://mail.google.com/*", url: "https://mail.google.com/mail/u/0/#search/" + encodeURIComponent(CV_GMAIL_QUERY),
    reader: "readers/gmail.js", reads: "A search of your inbox for receipts and renewals. Only the sender, subject, date and Gmail's one-line preview are read. Bank and card mail is skipped. No email is opened." }
];
