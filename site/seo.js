// CyberView search-engine data. Tells search engines the site's name and logo (schema.org Organization and WebSite)
// so results show "CyberView" with the owl. It is a data block, not code: the CSP forbids inline script blocks, so
// this file adds the block instead. Nothing is fetched and nothing about the visitor is read.
"use strict";
(function () {
  var data = {
    "@context": "https://schema.org",
    "@graph": [
      { "@type": "Organization", "@id": "https://cyberview.tools/#org", "name": "CyberView", "url": "https://cyberview.tools/",
        "logo": "https://cyberview.tools/icon-512.png", "image": "https://cyberview.tools/og-image.png" },
      { "@type": "WebSite", "@id": "https://cyberview.tools/#site", "name": "CyberView", "url": "https://cyberview.tools/",
        "publisher": { "@id": "https://cyberview.tools/#org" } }
    ]
  };
  var s = document.createElement("script");
  s.type = "application/ld+json";
  s.textContent = JSON.stringify(data);
  document.head.appendChild(s);
})();
