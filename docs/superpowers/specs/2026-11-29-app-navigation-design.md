# App navigation: rail and dock (2026-11-29)

**Why.** The owner: the site showed a double bar (the site menu on top of each page's own bar); it should feel like one
fluid app in the browser. On phones the slide-out menu should go in favour of an all-in-one feel.

**Approaches considered.**
1. Left rail on wide screens, bottom dock on phones (chosen, from a mock over the real pages).
2. One merged top bar with a section switcher: smaller change, but the map's header stays tall and phones still need a menu.

**Owner's corrections to the mock.** The rail must be fixed to the left and not get in the way (the page moves over);
Hoot must stay in the top row on phones; more transparency.

**Design.**
- Markup: `<header class="rail" id="rail">` holding Hoot, `nav.sitenav` (the eight sections and the More button `#navBtn`) and the X link; `#navSheet` unchanged. Styles in `site/rail.css`, loaded last on every page.
- Wide screens: rail 96px, full height, flush left, translucent glass; `body` padding, `#stage` and `.ui` move over. The map page's buttons join the row with the view switcher, so it has one bar too.
- Phones: the rail element is a top row with Hoot; `nav.sitenav` is a floating dock (Map, Vulnerabilities shown as "Vulns", Library, Trends, More). More opens the sheet above the dock as a two-column grid of every section and the X row.
- Page changes cross-fade (`@view-transition`), off for reduced motion.
- Under dialogs (z-index 15). No blur on the map page's dock on phones (existing rule and test). `#toMap` and the replay bar sit above the dock.

**Not changed.** Section names, order, links, `nav.js` behaviour, the sheet's link list.
