// CyberView search-engine data. Tells search engines the site's name, its other names and its logo (schema.org
// Organization and WebSite) so a search for CyberView, CyberView Tools, CyberView AI or Hoot the owl finds this site
// and results show "CyberView" with the owl. It is a data block, not code: the CSP forbids inline script blocks, so
// this file adds the block instead. Loaded by every page. Nothing is fetched and nothing about the visitor is read.
"use strict";
(function () {
  var data = {
    "@context": "https://schema.org",
    "@graph": [
      { "@type": "Organization", "@id": "https://cyberview.tools/#org", "name": "CyberView",
        "alternateName": ["CyberView Tools", "CyberView Tools AI", "CyberView AI", "cyberview.tools"],
        "url": "https://cyberview.tools/", "sameAs": ["https://x.com/CyberViewTools", "https://twitter.com/CyberViewTools"],
        "description": "CyberView, from CyberView Tools, is a free live map of verified cyber threats worldwide, with tools for defenders and everyday users, researched by CyberView Tools AI. Its logo is Hoot, the CyberView owl.",
        "logo": { "@type": "ImageObject", "url": "https://cyberview.tools/icon-512.png", "width": 512, "height": 512, "caption": "Hoot, the CyberView owl" },
        "image": "https://cyberview.tools/og-image.png" },
      { "@type": "WebSite", "@id": "https://cyberview.tools/#site", "name": "CyberView",
        "alternateName": ["CyberView Tools", "CyberView AI", "cyberview.tools"], "url": "https://cyberview.tools/", "inLanguage": "en",
        "about": "Cyber threats, exploited vulnerabilities and infrastructure outages worldwide",
        "publisher": { "@id": "https://cyberview.tools/#org" } },
      { "@type": "SoftwareApplication", "@id": "https://cyberview.tools/#hoot", "name": "Hoot",
        "alternateName": ["Ask Hoot", "Hoot the owl", "CyberView owl", "CyberView Hoot", "Cyber owl"], "url": "https://cyberview.tools/about.html#meet-hoot",
        "applicationCategory": "SecurityApplication", "operatingSystem": "Web browser", "isAccessibleForFree": true,
        "description": "Hoot, the CyberView owl, answers questions about cyber threats, exploited flaws, threat actors and outages from CyberView's published records, in the browser, with no AI model and nothing stored.",
        "publisher": { "@id": "https://cyberview.tools/#org" } }
    ]
  };
  var s = document.createElement("script");
  s.type = "application/ld+json";
  s.textContent = JSON.stringify(data);
  document.head.appendChild(s);
})();
