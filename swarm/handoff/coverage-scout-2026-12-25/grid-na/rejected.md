# Rejected or unresolved (grid-na)

## Rejected
- Indiana EAGLE-I layer (gisdata.in.gov/server/rest/services/Hosted/ElectricServiceOutages/FeatureServer): item tagged "Training", no licence; IN.gov terms limit use to personal and exclude republication (https://www.in.gov/core/terms_of_use.html).
- DC Pepco layers (maps2.dcgis.dc.gov .../PepcoPowerOutages2020): item says DC uses the data with Pepco's permission for emergency management; Pepco already blocked on terms.
- Duke Energy public ArcGIS service (services3.arcgis.com/oX5r75R7mapdoI2F/.../Outages): for local operation centres, Duke copyright; Duke already blocked.
- Cal OES statewide layers (services.arcgis.com/BLN4oKB0N1YSgvY8/.../Power_Outages_(View)): already in data-access.json. See "Worth a recheck".
- Kentucky Electric Cooperatives outage map (kyelectric.coop/outage-map): poweroutage.us widget with a key in the URL; forbidden aggregator.
- Mississippi PSC outage tracker: links to poweroutage.us and blocked utilities only.
- Maryland open data outage datasets (uxq4-6wxf county, txzd-vzdp feed status): same data family as MDEM, already in CyberView.
- Fort Collins Utilities outage dashboard: terms forbid redistribution without written permission (fortcollins.gov Disclaimer-and-Copyright).
- Longmont Power outage map: terms require written permission to distribute or re-use.
- Summerside Electric outage page: hand-written notices, newest seen 2023.
- Qulliq Energy (Nunavut): no outage data on the page; points to Facebook.
- CUSEC regional dashboard: already listed as stale (state-layers-stale).
- ReadyNC / nc.gov outage pages: links to utility maps, no data of their own.
- ODIN: already in CyberView.

## Worth a recheck by the lead
- Cal OES: the same layer is published on data.ca.gov / gis.data.ca.gov with CSV and GeoJSON downloads, "public", 15-minute refresh, no licence stated on catalog.data.gov/dataset/power-outages-by-county. CyberView rejected it on the layer's "for use by Cal OES personnel" text. Only the portal's own terms or written permission could change that; not read.

## Unresolved (no data endpoint or terms read)
- LUMA (Puerto Rico, about 1.5M customers): page https://miluma.lumapr.com/outages/status failed to fetch; no endpoint read from any page. Third-party code to look at: github.com/448p8nvg7r-lgtm/Utilities_PR, github.com/jotaele44/aguayluz-pr/pull/267 (fetch limit). Terms not found.
- MEMA Massachusetts map (http://mema.mapsonline.net/public.html, listed on healthdatatool.mass.gov): robots.txt unreadable, not fetched. High value if alive.
- Vermont statewide map (vtoutages): no URL confirmed; publicservice.vermont.gov page failed to fetch.
- ATCO Electric Yukon current outages (atcoelectricyukon.com/en-ca/outages-emergencies/current-outages.html): JavaScript app, no data URL or terms seen.
