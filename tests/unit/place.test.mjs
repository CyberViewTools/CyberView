// Where an event is drawn and what the point means (scripts/lib/place.mjs).
import test from "node:test";
import assert from "node:assert/strict";
import { countryName, countryCode, placeEvent, cityIndex } from "../../scripts/lib/place.mjs";

const ix = cityIndex(), ev = (x) => ({ id: "a-b-c", category: "incident", title: "T", org: "O", ...x });

test("one name per country, however the record writes it", () => {
  for (const [a, b] of [["US", "United States"], ["USA", "United States"], ["United States of America", "United States"], ["KR", "South Korea"], ["GB", "United Kingdom"], ["UK", "United Kingdom"], ["DE", "Germany"], ["VN", "Vietnam"], ["HK", "Hong Kong"], ["Czech Republic", "Czechia"], ["Türkiye", "Turkey"], ["TR", "Turkey"], ["Côte d'Ivoire", "Côte d'Ivoire"], ["CA", "Canada"], ["SU", ""]]) assert.equal(countryName(a), b, a);
});
test("words that name no country are no country", () => { for (const v of ["", null, undefined, "Unknown", "unknown", "Global", "Multiple", "EU"]) assert.equal(countryCode(v), "", String(v)); });
test("0,0 is a placeholder, not a place", () => {
  const p = placeEvent(ev({ country: "Unknown", place: "Not stated", lat: 0, lng: 0, pin_type: "unknown" }), ix);
  assert.equal(p.lat, null); assert.equal(p.loc, ""); assert.equal(p.country, ""); assert.equal(p.place, "");
});
test("a publisher's or a lawmaker's address is a source, never a victim", () => {
  for (const category of ["report", "policy", "vuln", "investment"]) for (const pin_type of ["hq", "headquarters", "agency", "country"]) assert.equal(placeEvent(ev({ category, pin_type, country: "US", lat: 38, lng: -77 }), ix).loc, "source");
  assert.equal(placeEvent(ev({ pin_type: "headquarters", country: "US", lat: 38, lng: -77 }), ix).loc, "org");
  assert.equal(placeEvent(ev({ pin_type: "victim", country: "US", lat: 38, lng: -77 }), ix).loc, "victim");
});
test("a head office the record says it does not know is only the country", () => {
  assert.equal(placeEvent(ev({ pin_type: "agency", country: "US", place: "United States", lat: 38.9, lng: -77, geo_basis: "country as stated; Washington used as the national point" }), ix).loc, "country");
});
test("a country-level incident moves to the city its own record names", () => {
  const p = placeEvent(ev({ pin_type: "country", country: "KR", place: "Seoul, South Korea", lat: 36, lng: 128 }), ix);
  assert.equal(p.loc, "victim"); assert.ok(Math.abs(p.lat - 37.57) < 0.1); assert.match(p.loc_by, /^Seoul/);
  const c = placeEvent(ev({ pin_type: "country", country: "United States", org: "Chicago Public Schools", lat: 39, lng: -98 }), ix);
  assert.ok(Math.abs(c.lat - 41.85) < 0.2); assert.match(c.loc_by, /organization's name/);
});
test("a company's name is not evidence of where it is, and an ambiguous city is not guessed", () => {
  assert.equal(placeEvent(ev({ pin_type: "country", country: "US", org: "Boston Consulting", lat: 39, lng: -98 }), ix).loc, "country");
  assert.equal(placeEvent(ev({ pin_type: "country", country: "US", org: "City of Springfield", lat: 39, lng: -98 }), ix).loc, "country");
  assert.equal(placeEvent(ev({ pin_type: "country", country: "US", org: "City of Springfield", place: "Springfield, Illinois", lat: 39, lng: -98 }), ix).loc, "victim");
});
test("the stored record is not changed", () => { const e = ev({ country: "US", lat: 0, lng: 0 }), was = JSON.stringify(e); placeEvent(e, ix); assert.equal(JSON.stringify(e), was); });
test("a missing country comes from the place or a public body's name, never a company's", () => {
  const cc = (x) => placeEvent(ev({ category: "policy", ...x }), ix).country;
  assert.equal(cc({ place: "Ottawa, Canada" }), "Canada"); assert.equal(cc({ org: "Government of Canada" }), "Canada"); assert.equal(cc({ org: "Canada's Centre for Cyber Security" }), "Canada");
  for (const org of ["Bank of America", "Air India", "Sleep Country Canada", "China Airlines"]) assert.equal(cc({ org }), "", org);
});
