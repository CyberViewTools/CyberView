// Grid sources, lane "apac-2" (2026-12-25): Taiwan Power Company's disaster outage file. Loaded by scripts/grid.mjs (see
// the comment above PLUGIN_ERRORS there). The parser is pure and exported, tested on a real reply saved on 2026-12-25 in
// tests/fixtures/grid/apac-2/ (tests/unit/grid-apac-2.test.mjs). Nothing here sends a key, a cookie or a browser header.
//
//   taipower-outages  data.gov.tw dataset 44799, Open Government Data License, Taiwan v1.0 (any use with attribution).
//                     The publisher refreshes it every hour during a disaster and not at all in normal times, so the file
//                     usually still holds the last disaster's rows: a row updated more than MAX_AGE_HOURS ago is dropped.
//                     robots.txt of service.taipower.com.tw could not be read on 2026-12-25 (no reply).
import { createHash } from "node:crypto";

const str = (s, n) => String(s == null ? "" : s).replace(/[\u0000-\u001f\u007f<>]/g, " ").replace(/\s+/g, " ").trim().slice(0, n);
const badShape = (why = "") => Object.assign(new Error(`unexpected shape${why ? `: ${why}` : ""}`), { code: "bad_shape" });
const stamp = (arr, at) => Object.defineProperty(arr, "data_at", { value: at || "", enumerable: false, configurable: true });
export const MAX_AGE_HOURS = 24;

// Taiwan's counties and cities as the file writes them (臺 is read as 台): English name and an approximate centre
export const COUNTIES = {
  "台北市": ["Taipei City", 25.05, 121.55], "新北市": ["New Taipei City", 24.98, 121.54], "基隆市": ["Keelung City", 25.11, 121.73],
  "桃園市": ["Taoyuan City", 24.9, 121.22], "新竹市": ["Hsinchu City", 24.8, 120.97], "新竹縣": ["Hsinchu County", 24.7, 121.13],
  "苗栗縣": ["Miaoli County", 24.49, 120.9], "台中市": ["Taichung City", 24.23, 120.94], "彰化縣": ["Changhua County", 23.99, 120.47],
  "南投縣": ["Nantou County", 23.84, 120.98], "雲林縣": ["Yunlin County", 23.7, 120.39], "嘉義市": ["Chiayi City", 23.48, 120.45],
  "嘉義縣": ["Chiayi County", 23.46, 120.57], "台南市": ["Tainan City", 23.15, 120.34], "高雄市": ["Kaohsiung City", 23.01, 120.67],
  "屏東縣": ["Pingtung County", 22.55, 120.62], "宜蘭縣": ["Yilan County", 24.6, 121.64], "花蓮縣": ["Hualien County", 23.76, 121.35],
  "台東縣": ["Taitung County", 22.98, 120.98], "澎湖縣": ["Penghu County", 23.57, 119.6], "金門縣": ["Kinmen County", 24.44, 118.33],
  "連江縣": ["Lienchiang County", 26.16, 119.95],
};

export const SOURCES = {
  "taipower-outages": { name: "Taipower (disaster outages)", country: "TW", kind: "outages",
    url: "https://service.taipower.com.tw/data/opendata/apply/file/d006012/001.xml",
    page: "https://data.gov.tw/en/datasets/44799", hosts: ["service.taipower.com.tw", "data.gov.tw"],
    terms_url: "https://data.gov.tw/license", terms_ok: "allowed", customers_served: null,
    data_stale_min: 180,   // hourly during a disaster: older figures are kept, labelled stale
    attribution: "Taiwan Power Company 2026, 台灣電力公司災害停電資訊 (Taipower disaster outage information). The Open Data is made available to the public under the Open Government Data License, User can make use of it when complying to the condition and obligation of its terms. Open Government Data License: https://data.gov.tw/license" },
};
export const REGIONS = Object.fromEntries(Object.values(COUNTIES).map(([name, lat, lng]) => [`taipower-outages|${name}`, { name, lat, lng }]));

/** "2023/07/29 20:00:00" or "2023/7/29 下午 11:00:00" (Taiwan time) -> ISO, or "". */
export function taipowerTime(s, zonedToIso) {
  const m = String(s || "").trim().match(/^(\d{4})\/(\d{1,2})\/(\d{1,2})\s+(?:(上午|下午)\s*)?(\d{1,2}):(\d{2})(?::(\d{2}))?$/);
  if (!m) return "";
  const hour = m[4] ? (Number(m[5]) % 12) + (m[4] === "下午" ? 12 : 0) : Number(m[5]);
  const p = (x) => String(x).padStart(2, "0");
  return zonedToIso(`${m[1]}-${p(m[2])}-${p(m[3])} ${p(hour)}:${m[6]}:${m[7] || "00"}`, "Asia/Taipei") || "";
}

/** The mean of the points of every outer ring in one placemark ("lng,lat,alt ..."; a ring's closing point left out). */
function centre(xml) {
  const pts = [];
  for (const [, ring] of xml.matchAll(/<outerBoundaryIs>[\s\S]*?<coordinates>([^<]*)<\/coordinates>/g)) {
    const r = ring.trim().split(/\s+/).map((t) => t.split(",").map(Number)).filter((p) => Math.abs(p[0]) <= 180 && Math.abs(p[1]) <= 90);
    if (r.length > 1 && r[0][0] === r[r.length - 1][0] && r[0][1] === r[r.length - 1][1]) r.pop();
    pts.push(...r);
  }
  if (!pts.length) return { lat: null, lng: null };
  const mean = (i) => Math.round((pts.reduce((a, p) => a + p[i], 0) / pts.length) * 1000) / 1000;
  return { lat: mean(1), lng: mean(0) };
}

// Reply: KML, one <Placemark> per village or area without power, its <SimpleData> fields 行政區 (county and township),
// 停電區域 (area), 影響戶數 (households affected: accounts), 預計修復時間 (expected repair), 資料更新時間 (row updated), and a
// polygon. No cause and no start time are given, so none is shown.
export function parseTaipowerOutages(xml, zonedToIso, now = Date.now()) {
  const s = String(xml || "");
  if (!/<kml[\s>]/.test(s) || !/<\/kml>\s*$/.test(s)) throw badShape("taipower kml");
  const marks = [...s.matchAll(/<Placemark(?:\s[^>]*)?>([\s\S]*?)<\/Placemark>/g)].map((m) => m[1]);
  const out = [];
  let read = 0, newest = "";
  for (const mark of marks) {
    const f = Object.fromEntries([...mark.matchAll(/<SimpleData name="([^"]+)">([^<]*)<\/SimpleData>/g)].map((m) => [m[1], str(m[2], 120)]));
    const district = f["行政區"] || "", at = taipowerTime(f["資料更新時間"], zonedToIso), n = f["影響戶數"] || "";
    if (!district || !at || !/^\d+$/.test(n)) continue;
    read++;
    if (now - Date.parse(at) > MAX_AGE_HOURS * 36e5 || !Number(n)) continue;
    if (at > newest) newest = at;
    const county = COUNTIES[district.slice(0, 3).replace("臺", "台")];
    const area = f["停電區域"] || "", c = centre(mark);
    out.push({ source: "taipower-outages", id: `taipower-outages:${createHash("sha1").update(`${district}|${area}`).digest("hex").slice(0, 16)}`,
      country: "TW", region: county ? county[0] : "Taiwan", area: str([county && county[0], `${district} ${area}`.trim()].filter(Boolean).join(": "), 120),
      lat: c.lat, lng: c.lng, customers: Number(n), kind: "outage", planned: false, cause: "", level: null, started_at: "",
      restore_est: taipowerTime(f["預計修復時間"], zonedToIso), url: SOURCES["taipower-outages"].page });
  }
  if (marks.length && !read) throw badShape("taipower placemarks");
  return stamp(out, newest);
}

export const ADAPTERS = {
  "taipower-outages": async (h) => {
    const got = parseTaipowerOutages(await h.get(h.SOURCES["taipower-outages"].url, { as: "text" }), h.zonedToIso);
    return stamp(got.map((x) => h.item(x)), got.data_at);
  },
};

export default { sources: SOURCES, regions: REGIONS, adapters: ADAPTERS };
