// Unit tests for the World cams collector and its site output (node --test; fixtures are records copied from the live feeds).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { parseTfl, parseCaltrans, mergeSource, cleanCamsForSite, SOURCES } from "../../scripts/cams.mjs";

const fx = (n) => JSON.parse(readFileSync(new URL(`../fixtures/cams/${n}`, import.meta.url), "utf8"));

test("TfL: keeps available cameras with their S3 image, drops unavailable ones", () => {
  const out = parseTfl(fx("tfl.json"));
  assert.deepEqual(out.map((c) => c.id), ["00002.00865", "00001.02151"]);
  assert.equal(out[0].src, "tfl");
  assert.equal(out[0].img, "https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00002.00865.jpg");
  assert.equal(out[0].name, "A406 Billet Upass E · West");
  assert.equal(out[0].lat, 51.60067); assert.equal(out[0].lng, -0.01594);
  assert.equal(out[0].refresh_s, 300);
});

test("Caltrans: district records become cams, out-of-service and off-host images dropped", () => {
  const d = fx("caltrans-d4.json");
  const out = parseCaltrans(d);
  assert.equal(out.length, 2);
  assert.equal(out[0].id, "d4-tv102i580westofsr24");
  assert.equal(out[0].name, "TV102 -- I-580 : West of SR-24 · Oakland");
  assert.equal(out[0].lat, 37.82539); assert.equal(out[0].lng, -122.27291);
  assert.equal(out[0].refresh_s, 300);
  const mod = structuredClone(d);
  mod.data[0].cctv.inService = "false";
  mod.data[1].cctv.imageData.static.currentImageURL = "https://evil.example/x.jpg";
  assert.equal(parseCaltrans(mod).length, 0);
});

test("parsers throw a coded error on the wrong shape", () => {
  assert.throws(() => parseTfl({ nope: 1 }), (e) => e.code === "bad_shape");
  assert.throws(() => parseCaltrans([]), (e) => e.code === "bad_shape");
});

test("mergeSource keeps the old cameras when a source fails", () => {
  const old = parseTfl(fx("tfl.json"));
  const e = Object.assign(new Error("x"), { code: "http_503" });
  const m = mergeSource(old, e);
  assert.equal(m.ok, false); assert.equal(m.error, "http_503"); assert.equal(m.items.length, 2);
  const n = mergeSource(old, []);
  assert.equal(n.ok, true); assert.equal(n.items.length, 0);
});

test("site output refuses non-https, off-list hosts, bad coordinates and unsafe ids", () => {
  const good = parseTfl(fx("tfl.json"))[0];
  const items = [good,
    { ...good, id: "a", img: "http://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/1.jpg" },
    { ...good, id: "b", img: "https://example.com/jamcams.tfl.gov.uk/1.jpg" },
    { ...good, id: "c", lat: 91 },
    { ...good, id: "d/../e" },
    { ...good, id: "f", src: "nosuch" },
    { ...good, id: "g", img: "https://s3-eu-west-1.amazonaws.com/other-bucket/1.jpg" }];
  const out = cleanCamsForSite({ fetched_at: "2026-12-02T00:00:00Z", sources: {}, items }, SOURCES);
  assert.deepEqual(out.items.map((c) => c.id), [good.id]);
  assert.ok(!("img" in out.items[0]), "the page's list carries no image URL; it only knows src and id");
  assert.equal(out.img.tfl[good.id], good.img);              // the Worker's lookup table (site/data/cams-img.json)
  assert.equal(Object.keys(out.img.tfl).length, 1);
  assert.equal(out.attributions.tfl, SOURCES.tfl.attribution);
});

test("camsDue: once a day (20 hours), or when never fetched", async () => {
  const { camsDue } = await import("../../scripts/cams.mjs");
  const now = Date.parse("2026-12-02T12:00:00Z");
  assert.equal(camsDue({}, now), true);
  assert.equal(camsDue({ fetched_at: "2026-12-02T00:00:00Z" }, now, {}), false);
  assert.equal(camsDue({ fetched_at: "2026-12-01T15:59:00Z" }, now), true);
  assert.equal(camsDue({ fetched_at: "garbage" }, now), true);
});

test("Digitraffic (Finland): one cam per gathering station, first preset in collection", async () => {
  const { parseDigitraffic } = await import("../../scripts/cams.mjs");
  const d = JSON.parse(readFileSync(new URL("../fixtures/cams/digitraffic.json", import.meta.url), "utf8"));
  const out = parseDigitraffic(d);
  assert.deepEqual(out.map((c) => c.id), ["C0150301", "C0163100", "C0163202"]);
  assert.equal(out[0].img, "https://weathercam.digitraffic.fi/C0150301.jpg");
  assert.equal(out[0].name, "kt51 Inkoo");
  assert.equal(out[0].lat, 60.05374); assert.equal(out[0].lng, 23.99616);
  assert.equal(out[0].src, "digitraffic"); assert.equal(out[0].refresh_s, 600);
  const mod = structuredClone(d);
  mod.features[0].properties.collectionStatus = "REMOVED_TEMPORARILY";
  mod.features[2].properties.presets.forEach((p) => { p.inCollection = false; });
  assert.deepEqual(parseDigitraffic(mod).map((c) => c.id), ["C0163100"]);
  assert.throws(() => parseDigitraffic([]), (e) => e.code === "bad_shape");
});

test("Hong Kong Transport Department: XML list to cams, entities decoded, off-host URLs dropped", async () => {
  const { parseHkTd } = await import("../../scripts/cams.mjs");
  const x = readFileSync(new URL("../fixtures/cams/hk-td.xml", import.meta.url), "utf8");
  const out = parseHkTd(x);
  assert.deepEqual(out.map((c) => c.id), ["H429F", "H422F2", "H107F"]);
  assert.equal(out[0].img, "https://tdcctv.data.one.gov.hk/H429F.JPG");
  assert.equal(out[0].name, "Aberdeen Praya Road near Fish Market · Southern");
  assert.equal(out[2].name, "Pedder Street · Central & Western");
  assert.equal(out[1].lat, 22.248255958); assert.equal(out[1].refresh_s, 120);
  assert.equal(parseHkTd(x.replace("https://tdcctv.data.one.gov.hk/H107F.JPG", "https://evil.example/H107F.JPG")).length, 2);
  assert.throws(() => parseHkTd("<html>nope</html>"), (e) => e.code === "bad_shape");
});

test("camsDue: a newly enabled source that was never fetched makes the list due at once", async () => {
  const { camsDue } = await import("../../scripts/cams.mjs");
  const now = Date.parse("2026-12-02T16:00:00Z");
  const fresh = { fetched_at: "2026-12-02T15:00:00Z", sources: { tfl: {}, caltrans: {} } };
  assert.equal(camsDue(fresh, now, { tfl: { enabled: true }, caltrans: { enabled: true } }), false);
  assert.equal(camsDue(fresh, now, { tfl: { enabled: true }, caltrans: { enabled: true }, hktd: { enabled: true } }), true);
  assert.equal(camsDue(fresh, now, { tfl: { enabled: true }, caltrans: { enabled: true }, norway: { enabled: false } }), false);
});

test("names: stray backslash escapes from the source (TfL's \"N\\/West\") are cleaned, in the parser and the site output", async () => {
  const { parseTfl, cleanCamsForSite, SOURCES } = await import("../../scripts/cams.mjs");
  const d = JSON.parse(readFileSync(new URL("../fixtures/cams/tfl.json", import.meta.url), "utf8"));
  d[0].additionalProperties.find((p) => p.key === "view").value = "Kennington Oval - N\\/West";
  const c = parseTfl(d)[0];
  assert.equal(c.name, "A406 Billet Upass E · Kennington Oval - N/West");
  const out = cleanCamsForSite({ items: [{ ...c, name: "E\\/B VMS 11\\/716" }] }, SOURCES);
  assert.equal(out.items[0].name, "E/B VMS 11/716");
});

/* ---------- format readers and per-source field maps (fixtures: trimmed copies of the replies saved on 2026-12-25) ---------- */
const raw = (n) => readFileSync(new URL(`../fixtures/cams/${n}`, import.meta.url), "utf8");
const NOW = Date.parse("2026-12-25T18:00:00Z");
const M = await import("../../scripts/cams.mjs");
const viaFormat = (key, format, file, src = SOURCES) => {
  const t = raw(file), text = ["csv", "kml", "datex"].includes(format) || src[key].jsonp;
  return M.mapRecords(key, M.FORMATS[format](text ? t : JSON.parse(t), src[key]), src[key], NOW);
};

test("every source: key fits the relay's address, allowlist pinned and anchored, enabled sources complete", () => {
  for (const [k, d] of Object.entries(SOURCES)) {
    assert.match(k, /^[a-z0-9]{1,20}$/, k);
    assert.equal(typeof d.enabled, "boolean", k);
    for (const f of ["name", "operator", "country"]) assert.ok(typeof d[f] === "string" && d[f], `${k}: ${f}`);
    if (!d.enabled) assert.ok(typeof d.why_not === "string" && d.why_not.length > 20, `${k}: a source that is off says why`);
    if (!d.parser) { assert.equal(d.enabled, false, `${k}: no parser, so not enabled`); continue; }
    assert.ok(Array.isArray(d.urls) && d.urls.length && d.urls.every((u) => /^https:\/\//.test(u)), `${k}: https list URLs`);
    assert.ok(Array.isArray(d.img_hosts) && d.img_hosts.length && d.img_hosts.every((h) => /^[a-z0-9.-]+\.[a-z]{2,}$/.test(h)), `${k}: image hosts`);
    assert.match(d.img_path, /^\^.+[^\\]\$$/, `${k}: img_path anchored at both ends`);
    if (d.img_query !== undefined) assert.match(d.img_query, /^\^.+[^\\]\$$/, `${k}: img_query anchored at both ends`);
    assert.ok(/^https:\/\//.test(d.page) && d.attribution && d.refresh_s >= 60, `${k}: page, attribution, refresh`);
    assert.ok(["tfl", "caltrans", "digitraffic", "hktd"].includes(d.parser) || (M.FORMATS[d.parser] && d.map && d.map.id && d.map.img), `${k}: a parser or a format reader with a field map`);
  }
  assert.deepEqual(Object.keys(SOURCES).filter((k) => SOURCES[k].img_query).sort(), ["madrid", "vitoria"], "only these two sources may carry a query string");
});

test("imgAllowed: a query string only for a source that pins it, and only in that exact shape", () => {
  const v = SOURCES.vitoria, m = SOURCES.madrid, t = SOURCES.tfl;
  assert.equal(imgAllowedT("https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06_ROI_4", v), true);
  for (const u of ["https://www.vitoria-gasteiz.org/c11-01w/cameras?action=list&format=GEOJSON", "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06&url=https://evil.example/",
    "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=../x", "https://www.vitoria-gasteiz.org/c11-01w/cameras", "https://www.vitoria-gasteiz.org/c11-01w/other?action=get&id=CM06",
    "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06#x", "http://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06", "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06%0Aid=2"]) {
    assert.equal(imgAllowedT(u, v), false, u);
  }
  assert.equal(imgAllowedT("https://informo.madrid.es/cameras/Camara06303.jpg?v=73562", m), true);
  assert.equal(imgAllowedT("https://informo.madrid.es/cameras/Camara06303.jpg", m), true, "the same image without its version number");
  assert.equal(imgAllowedT("https://informo.madrid.es/cameras/Camara06303.jpg?v=1&x=2", m), false);
  assert.equal(imgAllowedT("https://s3-eu-west-1.amazonaws.com/jamcams.tfl.gov.uk/00001.07450.jpg?x=1", t), false, "sources without img_query still refuse every query string");
  assert.equal(imgAllowedT("https://informo.madrid.es/cameras/Camara06303.jpg?v=1", { ...m, img_query: "v=[0-9]+" }), false, "an unanchored img_query allows nothing");
  assert.equal(imgAllowedT("https://informo.madrid.es/cameras/Camara06303.jpg?v=1", { ...m, img_path: undefined }), false, "a query needs a pinned path too");
});
const imgAllowedT = (u, d) => M.imgAllowed(u, d);

test("CSV (DriveBC): header row to records, quoted cells, image on the listed host", () => {
  const out = viaFormat("drivebc", "csv", "drivebc.csv");
  assert.equal(out.length, 12);
  assert.deepEqual(out[0], { id: "999", src: "drivebc", name: "Haney Bypass - SE · Highway 7", lat: 49.211874, lng: -122.602518, img: "https://www.drivebc.ca/images/999.jpg", refresh_s: 900 });
  assert.deepEqual(M.csvRows('\uFEFF"a","b"\r\n"x ""y"", z","line\nbreak"\r\n'), [["a", "b"], ['x "y", z', "line\nbreak"]]);
  assert.equal(M.mapRecords("drivebc", M.FORMATS.csv(raw("drivebc.csv").replace(/www\.drivebc\.ca\/images\/999/, "evil.example/images/999")), SOURCES.drivebc).length, 11);
  assert.throws(() => M.FORMATS.csv(""), (e) => e.code === "bad_shape");
});

test("ArcGIS layer query (WSDOT, Austin, Toronto, Saskatchewan): attributes and point, status rules, other operators' images dropped", () => {
  const w = viaFormat("wsdot", "arcgis", "wsdot-query.json");
  assert.equal(JSON.parse(raw("wsdot-query.json")).features.length, 10);
  assert.equal(w.length, 8, "the two Oregon TripCheck images in the reply are not WSDOT's and are dropped");
  assert.deepEqual(w[0], { id: "sw-005vc00320", src: "wsdot", name: "I-5 at MP 3.2: Main St", lat: 45.65942800000005, lng: -122.66589799999997, img: "https://images.wsdot.wa.gov/sw/005vc00320.jpg", refresh_s: 300 });
  const a = viaFormat("austin", "arcgis", "austin-query.json");
  assert.deepEqual(a.map((c) => c.id), ["229", "232", "233", "234", "236", "237"], "only cameras that are turned on");
  assert.equal(a[0].name, "BEN WHITE BLVD SVRD / LAMAR BLVD SVRD"); assert.equal(a[0].lat, 30.233683);
  const t = viaFormat("toronto", "arcgis", "toronto-query.json");
  assert.equal(t.length, 6); assert.equal(t[0].id, "loc8001"); assert.equal(t[0].name, "YORK ST · BREMNER BLVD / RAPTORS WAY"); assert.equal(t[0].refresh_s, 180);
  assert.ok(t.every((c) => /^https:\/\/opendata\.toronto\.ca\/transportation\/tmc\/rescucameraimages\/CameraImages\/loc\d+\.jpg$/.test(c.img)), "the still image, never the http comparison images");
  const s = viaFormat("saskatchewan", "arcgis", "saskatchewan-query.json");
  assert.deepEqual(s.map((c) => c.id), ["13", "27", "46", "30", "53"], "disabled cameras dropped");
  assert.throws(() => M.FORMATS.arcgis({ error: { code: 400 } }), (e) => e.code === "bad_shape");
  const noPoint = JSON.parse(raw("austin-query.json")); delete noPoint.features[0].geometry;
  assert.equal(M.mapRecords("austin", M.FORMATS.arcgis(noPoint), SOURCES.austin).length, 5, "no coordinates, no camera");
});

test("ArcGIS paging: the page size comes from the layer itself and every page is followed", async () => {
  const layer = SOURCES.wsdot.urls[0], meta = JSON.parse(raw("wsdot-layer.json")), all = JSON.parse(raw("wsdot-query.json")).features;
  assert.deepEqual(M.arcgisPlan(meta), { size: 2000, order: "OBJECTID" });
  assert.deepEqual(M.arcgisPlan({ ...meta, maxRecordCount: 4 }), { size: 4, order: "OBJECTID" });
  assert.deepEqual(M.arcgisPlan({ ...meta, advancedQueryCapabilities: { supportsPagination: false } }), { size: 0, order: "" });
  assert.throws(() => M.arcgisPlan({ error: { code: 499 } }), (e) => e.code === "bad_shape");
  assert.equal(M.arcgisQuery(layer, { offset: 4, count: 4, order: "OBJECTID" }),
    layer + "/query?where=1%3D1&outFields=*&returnGeometry=true&outSR=4326&orderByFields=OBJECTID&resultOffset=4&resultRecordCount=4&f=json");
  const asked = [];
  const serve = (size) => async (u) => {
    asked.push(u);
    if (u === layer + "?f=json") return { ...meta, maxRecordCount: size };
    const off = Number((/resultOffset=(\d+)/.exec(u) || [])[1] || 0), n = Number((/resultRecordCount=(\d+)/.exec(u) || [])[1] || all.length);
    return { features: all.slice(off, off + n), exceededTransferLimit: off + n < all.length };
  };
  const recs = await M.arcgisAll(serve(4), layer);
  assert.equal(recs.length, 10); assert.equal(asked.length, 4, "the layer description, then three pages of four");
  assert.ok(asked.slice(1).every((u) => u.startsWith(layer + "/query?") && u.includes("resultRecordCount=4")));
  asked.length = 0;
  assert.equal((await M.arcgisAll(serve(4), layer, 6)).length, 8, "stops asking once the source's cap is reached");
  assert.equal(asked.length, 3);
  const cams = await M.readSource("wsdot", SOURCES.wsdot, (u) => serve(3)(u), NOW);
  assert.equal(cams.length, 8);
  await assert.rejects(M.readSource("wsdot", SOURCES.wsdot, async (u) => (u.endsWith("?f=json") ? meta : { error: { code: 500 } })), (e) => e.code === "bad_shape");
});

test("JSON arrays (USGS, Iceland, A22): templates, nested fields, stated refresh, hidden and stale cameras dropped, next pages", async () => {
  const u = viaFormat("usgs", "json", "usgs.json");
  assert.equal(JSON.parse(raw("usgs.json")).length, 8);
  assert.deepEqual(u.map((c) => c.id), ["IL_Lick_Creek_near_Woodside", "NM_Sapello_River_above_Sapello", "MD_Lake_Serene_at_Edgewood", "ND_Bois_de_Sioux_at_470th_St_nr_Fairmount_ND"],
    "left out: a repeat, a hidden camera, an id too long for the relay, a camera whose newest image is over 30 days old");
  assert.equal(u[0].img, "https://usgs-nims-images.s3.amazonaws.com/720/IL_Lick_Creek_near_Woodside/IL_Lick_Creek_near_Woodside_newest.jpg");
  assert.equal(u[0].refresh_s, 900, "the camera's own interval (15 minutes)"); assert.equal(u[3].refresh_s, 3600);
  assert.equal(u[0].lat, 39.71553889); assert.equal(u[0].name, "Lick Creek near Woodside · IL");
  const i = viaFormat("iceland", "json", "iceland.json");
  assert.deepEqual(i.map((c) => c.id), ["hellisheidi_1", "hellisheidi_2", "hellisheidi_3", "holtavorduheidi_1", "holtavorduheidi_2", "holtavorduheidi_3"], "one id per view, from the image name (the station number repeats)");
  assert.deepEqual(i[0], { id: "hellisheidi_1", src: "iceland", name: "Hellisheiði · Hellisheiði séð til vesturs", lat: 64.018296, lng: -21.342636, img: "https://www.vegagerdin.is/vgdata/vefmyndavelar/hellisheidi_1.jpg", refresh_s: 600 });
  const page1 = JSON.parse(raw("a22.json")), asked = [];
  assert.equal(page1.NextPage, "https://tourism.api.opendatahub.com/v1/WebcamInfo?source=a22&pagenumber=2");
  const a = await M.readSource("a22", SOURCES.a22, async (url) => { asked.push(url); return url === SOURCES.a22.urls[0] ? page1 : { Items: [{ ...page1.Items[0], Id: "A22_999" }], NextPage: "https://evil.example/v1/WebcamInfo?source=a22" }; });
  assert.deepEqual(asked, [SOURCES.a22.urls[0], page1.NextPage], "the next page is followed on the feed's own address only");
  assert.deepEqual(a.map((c) => c.id), ["A22_68", "A22_205", "A22_77", "A22_999"]);
  assert.equal(a[0].name, "ADS Sciliar · a destra carr. NORD (dir.Brennero)"); assert.equal(a[0].lat, 46.53591); assert.equal(a[0].img, "https://www.autobrennero.it/WebCamImg/km68.jpg");
  assert.equal(M.sameFeed(SOURCES.a22.urls[0], "http://tourism.api.opendatahub.com/v1/WebcamInfo?source=a22&pagenumber=2"), false);
  assert.throws(() => M.FORMATS.json({ nope: 1 }, SOURCES.a22), (e) => e.code === "bad_shape");
});

test("GeoJSON (Euskadi, Vitoria-Gasteiz, Norway): properties and point, a JSONP wrapper read as text, availability rule", () => {
  const e = viaFormat("euskadi", "geojson", "euskadi.geojson");
  assert.ok(raw("euskadi.geojson").startsWith("jsonCallback("));
  assert.deepEqual(e.map((c) => c.id), ["819", "820", "821", "806", "807", "809"]);
  assert.deepEqual(e[0], { id: "819", src: "euskadi", name: "Iurreta · A-8", lat: 43.18725, lng: -2.673754, img: "https://www.trafikoa.eus/static/files/tr/camaras/819.jpg", refresh_s: 300 });
  assert.throws(() => M.unwrapJsonp("alert(document.cookie)"), (x) => x.code === "bad_json", "the wrapper's inside is parsed as JSON, never run");
  assert.deepEqual(M.unwrapJsonp(' cb({"a":[1]}); '), { a: [1] });
  const v = viaFormat("vitoria", "geojson", "vitoria.geojson");
  assert.equal(v.length, 5);
  assert.deepEqual(v[0], { id: "CM06_ROI_4", src: "vitoria", name: "Aguirrelanda-Portal de Arriaga", lat: 42.8616, lng: -2.67493, img: "https://www.vitoria-gasteiz.org/c11-01w/cameras?action=get&id=CM06_ROI_4", refresh_s: 300 });
  const n = viaFormat("norway", "geojson", "norway.geojson");
  assert.equal(JSON.parse(raw("norway.geojson")).features.length, 5);
  assert.deepEqual(n.map((c) => c.id), ["3000063_1", "1229059_1", "1629006_1", "1429020_1"], "a camera reported faulty is left out");
  assert.equal(n[0].img, "https://kamera.atlas.vegvesen.no/api/images/3000063_1"); assert.equal(n[0].name, "Langesi · Svelgen · F614");
  assert.equal(SOURCES.norway.enabled, false, "Norway stays off until the owner decides");
  assert.throws(() => M.FORMATS.geojson({ type: "Nope" }), (x) => x.code === "bad_shape");
});

test("KML (Madrid): placemarks, ExtendedData, the image taken from the description", () => {
  const m = viaFormat("madrid", "kml", "madrid.kml");
  assert.deepEqual(m.map((c) => c.id), ["06303", "06304", "05325", "06306", "06308"]);
  assert.deepEqual(m[0], { id: "06303", src: "madrid", name: "PLAZA DE CASTILLA (NORTE)", lat: 40.466063829633, lng: -3.68894207537291, img: "https://informo.madrid.es/cameras/Camara06303.jpg?v=73562", refresh_s: 300 });
  assert.equal(M.mapRecords("madrid", M.FORMATS.kml(raw("madrid.kml").replace("img src=https://informo.madrid.es/cameras/Camara06303", "img src=https://evil.example/cameras/Camara06303")), SOURCES.madrid).length, 4);
  assert.throws(() => M.FORMATS.kml("<html></html>"), (e) => e.code === "bad_shape");
});

test("DATEX II device publication (DGT): each camera device with its point and image", () => {
  const d = viaFormat("dgt", "datex", "dgt.xml");
  assert.deepEqual(d.map((c) => c.id), ["176130", "176131", "2", "3", "4"]);
  assert.deepEqual(d[0], { id: "176130", src: "dgt", name: "A-62 · km 25.3 · BURGOS", lat: 42.2624, lng: -3.9403, img: "https://etraffic.dgt.es/camarasEtraffic/176130.jpg", refresh_s: 300 });
  assert.equal(M.mapRecords("dgt", M.FORMATS.datex(raw("dgt.xml").replace("<ns2:typeOfDevice>camera</ns2:typeOfDevice>", "<ns2:typeOfDevice>variableMessageSign</ns2:typeOfDevice>")), SOURCES.dgt).length, 4, "only devices that are cameras");
  assert.throws(() => M.FORMATS.datex("<html></html>"), (e) => e.code === "bad_shape");
});

test("field maps: own properties only, ids made safe for the relay, video pages are not images", () => {
  assert.equal(M.pick({ "a.b": 1, a: { b: 2 } }, "a.b"), 1); assert.equal(M.pick({ a: { b: [5, 6] } }, "a.b.1"), 6);
  assert.equal(M.pick({ a: 1 }, "constructor"), undefined); assert.equal(M.pick({ a: 1 }, "__proto__.x"), undefined);
  assert.equal(M.val({ a: "x", b: "" }, "{a}/{b}.jpg"), "", "a template with a missing part gives nothing");
  assert.equal(M.val({ u: "id=IL-1&direction=N" }, { f: "u", re: "id=([^&]+)&direction=([^&]+)" }), "IL-1-N");
  const def = { ...SOURCES.drivebc, map: { id: "id", name: ["n"], lat: "lat", lng: "lng", img: "img" } }, ok = "https://www.drivebc.ca/images/1.jpg";
  const out = M.mapRecords("drivebc", [
    { id: "a/b c", n: "kept", lat: 49, lng: -123, img: ok }, { id: "..", n: "dots only", lat: 49, lng: -123, img: ok }, { id: "a/b c", n: "repeat", lat: 49, lng: -123, img: ok },
    { id: "v", n: "video page", lat: 49, lng: -123, img: "https://www.quebec511.info/Carte/Fenetres/FenetreVideo.html?id=3887" }, { id: "z", n: "null island", lat: 0, lng: 0, img: ok },
    { id: "h", n: "plain http", lat: 49, lng: -123, img: "http://www.drivebc.ca/images/1.jpg" }, null], def);
  assert.deepEqual(out.map((c) => [c.id, c.name]), [["a-b-c", "kept"]]);
});

test("caps: one source never past its own cap, and past the whole-list cap every source is cut to the same ceiling", () => {
  assert.deepEqual(M.capShares({ a: 10, b: 3, c: 6 }, 100), { a: 10, b: 3, c: 6 });
  assert.deepEqual(M.capShares({ a: 10, b: 3, c: 6 }, 12), { a: 4, b: 3, c: 4 }, "the small source stays whole, the largest give way first");
  assert.deepEqual(M.capShares({ a: 5 }, 0), { a: 0 });
  const mk = (src, n) => Array.from({ length: n }, (_, i) => ({ id: String(i), src }));
  const r = M.capCams({ a: mk("a", 10), b: mk("b", 3), c: mk("c", 6) }, { a: { max: 8 }, b: {}, c: {} }, 12);
  assert.equal(r.items.length, 11); assert.deepEqual(r.cut, { a: 6, c: 2 });
  assert.ok(M.MAX_PER_SOURCE < M.MAX_CAMS);
  const tfl = parseTfl(fx("tfl.json")), many = Array.from({ length: M.MAX_PER_SOURCE + 7 }, (_, i) => ({ ...tfl[0], id: "c" + i }));
  const site = cleanCamsForSite({ fetched_at: "2026-12-25T00:00:00Z", sources: { tfl: { ok: true } }, items: many }, SOURCES);
  assert.equal(site.items.length, M.MAX_PER_SOURCE); assert.equal(site.sources.tfl.cut, 7, "what the cap leaves out is counted, never dropped silently");
  assert.equal(Object.keys(site.img.tfl).length, M.MAX_PER_SOURCE, "the relay's table holds exactly the cameras on the page");
});

test("site output: small records (five decimals, refresh only where it differs), region and each source's own refresh", () => {
  const u = viaFormat("usgs", "json", "usgs.json"), src = { ...SOURCES, usgs: { ...SOURCES.usgs, enabled: true } };
  const out = cleanCamsForSite({ fetched_at: "2026-12-25T00:00:00Z", sources: { usgs: { ok: true, fetched_at: "2026-12-25T00:00:00Z" } }, items: u }, src);
  assert.deepEqual(out.items[0], { id: "IL_Lick_Creek_near_Woodside", src: "usgs", name: "Lick Creek near Woodside · IL", lat: 39.71554, lng: -89.70244, refresh_s: 900 });
  assert.deepEqual(Object.keys(out.items[3]), ["id", "src", "name", "lat", "lng"], "a camera on the source's own interval carries none");
  assert.equal(out.sources.usgs.refresh_s, 3600); assert.equal(out.sources.usgs.country, "United States"); assert.equal(out.sources.usgs.count, 4); assert.equal(out.sources.usgs.cut, 0);
  const off = viaFormat("norway", "geojson", "norway.geojson");
  assert.equal(off.length, 4); assert.equal(cleanCamsForSite({ items: off }, SOURCES).items.length, 0, "a source that is not enabled never reaches the page or the relay's table");
  assert.equal(cleanCamsForSite({ items: [] }, SOURCES).sources.iceland.country, "Iceland");
});

test("enabled sources (2026-12-25, after each one's image and robots.txt were checked) and the ones held back", () => {
  const on = Object.keys(SOURCES).filter((k) => SOURCES[k].enabled);
  assert.deepEqual(on, ["tfl", "caltrans", "digitraffic", "hktd", "iceland", "drivebc", "wsdot", "usgs", "vitoria", "a22"]);
  for (const k of ["austin", "toronto", "dgt", "euskadi", "madrid", "saskatchewan", "norway"]) assert.equal(SOURCES[k].enabled, false, `${k} has an open check or a refusal and stays off`);
  for (const k of on) assert.equal(SOURCES[k].why_not, undefined, `${k}: an enabled source carries no reason for being off`);
  // images.wsdot.wa.gov disallows /Ferries/ in robots.txt: the allowlist refuses that folder, whatever the list says
  assert.equal(M.imgAllowed("https://images.wsdot.wa.gov/sw/005vc00320.jpg", SOURCES.wsdot), true);
  assert.equal(M.imgAllowed("https://images.wsdot.wa.gov/Ferries/seattle.jpg", SOURCES.wsdot), false);
  assert.equal(M.imgAllowed("https://images.wsdot.wa.gov/ferries/seattle.jpg", SOURCES.wsdot), false);
});

test("time budget: past the deadline no request starts, and the last ones get only the time left", async () => {
  const calls = [], get = async (u, o) => { calls.push(o); return []; };
  let now = 0; const f = M.withDeadline(get, 360000, () => now);
  await f("https://a.example/1", "json"); assert.deepEqual(calls[0], { as: "json", timeoutMs: 60000, retries: 2 });
  now = 330000; await f("https://a.example/2", "text"); assert.deepEqual(calls[1], { as: "text", timeoutMs: 30000, retries: 0 }, "near the end: one try, within what is left");
  now = 358500; assert.throws(() => f("https://a.example/3", "json"), (e) => e.code === "out_of_time");
  assert.equal(calls.length, 2);
  const e = await M.readSource("iceland", SOURCES.iceland, f).catch((x) => x);
  const m = mergeSource([{ id: "old", src: "iceland" }], e);
  assert.equal(m.ok, false); assert.equal(m.error, "out_of_time"); assert.equal(m.items.length, 1, "a source cut off by the clock keeps its earlier cameras");
  assert.ok(M.BUDGET_MS <= 6 * 60e3, "inside the 8 minutes feeds.yml gives the step");
  const yml = readFileSync(new URL("../../.github/workflows/feeds.yml", import.meta.url), "utf8"), step = yml.slice(yml.indexOf("World cams camera list"), yml.indexOf("node scripts/cams.mjs --if-due"));
  assert.match(step, /continue-on-error: true/); assert.equal(Number((/timeout-minutes: (\d+)/.exec(step) || [])[1]) * 60e3 >= M.BUDGET_MS + 90e3, true, "the step's limit leaves room after the script's own budget");
});
