// Version schemes, normalisation, equality and text patterns (match schema section 5; design section 1).
// Three layers of proof for every orderable scheme (schema 12.3b):
//   1. vectors answered by the scheme's own tool (tests/fixtures/versions/*.json, written by make.mjs there), and the
//      published test vectors of each scheme's own test suite, cited where they are used;
//   2. a second, independent reference implementation (tests/unit/match-versions-ref.mjs) that must agree with the site's
//      code on a large generated set plus the hand-picked cases, 100%, including which strings are not valid versions;
//   3. order properties (antisymmetric, transitive) over random versions.
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import { REF, rpmvercmp } from "./match-versions-ref.mjs";

const sandbox = { window: {} };
vm.runInNewContext(readFileSync(new URL("../../site/workbench-lib.js", import.meta.url), "utf8"), sandbox);
const W = sandbox.window.CVWorkbench;
const plain = (x) => JSON.parse(JSON.stringify(x));
const fixture = (s) => JSON.parse(readFileSync(new URL(`../fixtures/versions/${s}.json`, import.meta.url), "utf8"));

/* ---------------- 1. the scheme's own tool ---------------- */
for (const s of ["deb", "python", "maven", "semver", "gem"]) {
  test(`${s}: agrees with ${fixture(s).tool} on every committed vector`, () => {
    const f = fixture(s); let bad = [];
    for (const [a, b, want] of f.pairs) { const got = W.vcmp(a, b, s); if (got !== want) bad.push(`${a} vs ${b}: tool ${want}, site ${got}`); }
    assert.ok(f.pairs.length > 1000, "enough vectors");
    assert.deepEqual(bad.slice(0, 10), []);
  });
}

// rpm's own suite, every RPMVERCMP line not commented out with dnl:
// https://github.com/rpm-software-management/rpm/blob/master/tests/rpmvercmp.at
const RPM_AT = `1.0 1.0 0|1.0 2.0 -1|2.0 1.0 1|2.0.1 2.0.1 0|2.0 2.0.1 -1|2.0.1 2.0 1|2.0.1a 2.0.1a 0|2.0.1a 2.0.1 1|2.0.1 2.0.1a -1|5.5p1 5.5p1 0|
5.5p1 5.5p2 -1|5.5p2 5.5p1 1|5.5p10 5.5p10 0|5.5p1 5.5p10 -1|5.5p10 5.5p1 1|10xyz 10.1xyz -1|10.1xyz 10xyz 1|xyz10 xyz10 0|xyz10 xyz10.1 -1|
xyz10.1 xyz10 1|xyz.4 xyz.4 0|xyz.4 8 -1|8 xyz.4 1|xyz.4 2 -1|2 xyz.4 1|5.5p2 5.6p1 -1|5.6p1 5.5p2 1|5.6p1 6.5p1 -1|6.5p1 5.6p1 1|6.0.rc1 6.0 1|
6.0 6.0.rc1 -1|10b2 10a1 1|10a2 10b2 -1|1.0aa 1.0aa 0|1.0a 1.0aa -1|1.0aa 1.0a 1|10.0001 10.0001 0|10.0001 10.1 0|10.1 10.0001 0|10.0001 10.0039 -1|
10.0039 10.0001 1|4.999.9 5.0 -1|5.0 4.999.9 1|20101121 20101121 0|20101121 20101122 -1|20101122 20101121 1|2_0 2_0 0|2.0 2_0 0|2_0 2.0 0|a a 0|
a+ a+ 0|a+ a_ 0|a_ a+ 0|+a +a 0|+a _a 0|_a +a 0|+_ +_ 0|_+ +_ 0|_+ _+ 0|+ _ 0|_ + 0|1.0~rc1 1.0~rc1 0|1.0~rc1 1.0 -1|1.0 1.0~rc1 1|1.0~rc1 1.0~rc2 -1|
1.0~rc2 1.0~rc1 1|1.0~rc1~git123 1.0~rc1~git123 0|1.0~rc1~git123 1.0~rc1 -1|1.0~rc1 1.0~rc1~git123 1|1.0^ 1.0^ 0|1.0^ 1.0 1|1.0 1.0^ -1|
1.0^git1 1.0^git1 0|1.0^git1 1.0 1|1.0 1.0^git1 -1|1.0^git1 1.0^git2 -1|1.0^git2 1.0^git1 1|1.0^git1 1.01 -1|1.01 1.0^git1 1|
1.0^20160101 1.0^20160101 0|1.0^20160101 1.0.1 -1|1.0.1 1.0^20160101 1|1.0^20160101^git1 1.0^20160101^git1 0|1.0^20160102 1.0^20160101^git1 1|
1.0^20160101^git1 1.0^20160102 -1|1.0~rc1^git1 1.0~rc1^git1 0|1.0~rc1^git1 1.0~rc1 1|1.0~rc1 1.0~rc1^git1 -1|1.0^git1~pre 1.0^git1~pre 0|
1.0^git1 1.0^git1~pre 1|1.0^git1~pre 1.0^git1 -1`.split("|").map((x) => x.trim().split(" "));
test("rpm: rpm's own rpmvercmp.at vectors (site code and the reference port)", () => {
  assert.equal(RPM_AT.length, 91);
  for (const [a, b, c] of RPM_AT) {
    assert.equal(rpmvercmp(a, b), +c, `ref ${a} ${b}`);
    assert.equal(W.vcmp(a, b, "rpm"), +c, `site ${a} ${b}`);
  }
});
test("rpm: epoch and release (rpm EVR order; a side without a release matches any release)", () => {
  const lt = [["1.2-3.el9", "1.2-10.el9"], ["2.0-1", "1:1.0-1"], ["1.2.3-4.el9", "1.2.3-4.el9_2"], ["0:1.0-1", "1.1-1"], ["1.0~rc1-1", "1.0-1"], ["7.76.1-26.el9", "7.76.1-26.el9_3.2"]];
  for (const [a, b] of lt) { assert.equal(W.vcmp(a, b, "rpm"), -1, `${a} < ${b}`); assert.equal(W.vcmp(b, a, "rpm"), 1); }
  assert.equal(W.vcmp("1.2", "1.2-3.el9", "rpm"), 0);
  assert.equal(W.vcmp("0:1.2-3", "1.2-3", "rpm"), 0);
});

// SemVer 2.0.0 section 11 example chain: https://semver.org/spec/v2.0.0.html#spec-item-11
// node-semver's fixtures: https://github.com/npm/node-semver/blob/main/test/fixtures/comparisons.js and .../equality.js
test("semver: the SemVer 2.0.0 spec's precedence example and node-semver's comparison fixtures", () => {
  const chain = ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "2.0.0", "2.1.0", "2.1.1"];
  for (let i = 0; i + 1 < chain.length; i++) assert.equal(W.vcmp(chain[i], chain[i + 1], "semver"), -1, `${chain[i]} < ${chain[i + 1]}`);
  const gt = [["0.0.0", "0.0.0-foo"], ["0.0.1", "0.0.0"], ["1.0.0", "0.9.9"], ["0.10.0", "0.9.0"], ["0.99.0", "0.10.0"], ["2.0.0", "1.2.3"], ["v0.0.0", "0.0.0-foo"],
    ["v0.0.1", "0.0.0"], ["v1.0.0", "0.9.9"], ["v0.10.0", "0.9.0"], ["v0.99.0", "0.10.0"], ["v2.0.0", "1.2.3"], ["0.0.0", "v0.0.0-foo"], ["0.0.1", "v0.0.0"],
    ["1.0.0", "v0.9.9"], ["0.10.0", "v0.9.0"], ["0.99.0", "v0.10.0"], ["2.0.0", "v1.2.3"], ["1.2.3", "1.2.3-asdf"], ["1.2.3", "1.2.3-4"], ["1.2.3", "1.2.3-4-foo"],
    ["1.2.3-5-foo", "1.2.3-5"], ["1.2.3-5", "1.2.3-4"], ["1.2.3-5-foo", "1.2.3-5-Foo"], ["3.0.0", "2.7.2+asdf"], ["1.2.3-a.10", "1.2.3-a.5"], ["1.2.3-a.b", "1.2.3-a.5"],
    ["1.2.3-a.b", "1.2.3-a"], ["1.2.3-a.b.c.10.d.5", "1.2.3-a.b.c.5.d.100"], ["1.2.3-r2", "1.2.3-r100"], ["1.2.3-r100", "1.2.3-R2"]];
  for (const [a, b] of gt) { assert.equal(W.vcmp(a, b, "semver"), 1, `${a} > ${b}`); assert.equal(W.vcmp(b, a, "semver"), -1); }
  for (const [a, b] of [["1.2.3", "v1.2.3"], ["1.2.3", "=1.2.3"], ["1.2.3-beta+build", "1.2.3-beta+otherbuild"], ["1.2.3+build", "1.2.3+otherbuild"], ["  v1.2.3+build", "1.2.3+otherbuild"]])
    assert.equal(W.vcmp(a, b, "semver"), 0, `${a} == ${b}`);
});
test("semver: Go pseudo-versions order by their timestamp, +incompatible is build metadata, NuGet's fourth number counts", () => {
  assert.equal(W.vcmp("v0.0.0-20191109021931-daa7c04131f5", "v0.0.0-20200101000000-aaaaaaaaaaaa", "semver"), -1);
  assert.equal(W.vcmp("v0.0.0-20191109021931-daa7c04131f5", "v0.1.0", "semver"), -1);
  assert.equal(W.vcmp("v1.2.4-0.20191109021931-daa7c04131f5", "v1.2.4", "semver"), -1);
  assert.equal(W.vcmp("v1.2.4-0.20191109021931-daa7c04131f5", "v1.2.3", "semver"), 1);
  assert.equal(W.vcmp("v2.0.0+incompatible", "v2.0.0", "semver"), 0);
  assert.equal(W.vcmp("4.7.0.1", "4.7.0", "semver"), 1);
  assert.equal(W.vcmp("4.7.0.0", "4.7.0", "semver"), 0);
  // builder's call: a plain one- or two-number version is read with the missing numbers as 0; anything else short is not semver
  assert.equal(W.vcmp("1.2", "1.2.0", "semver"), 0);
  assert.equal(W.vcmp("2", "1.9.9", "semver"), 1);
  assert.equal(W.vcmp("1.2-beta", "1.2.0", "semver"), null);
  assert.equal(W.vcmp("1.2.3.4.5", "1.2.3", "semver"), null);
});

// PEP 440 (https://peps.python.org/pep-0440/) normalisation examples, and the ordered VERSIONS list of
// https://github.com/pypa/packaging/blob/main/tests/test_version.py (entries with a local label left out: ignored for ranges, 5.1)
test("python: PEP 440 order, packaging's ordered test list, spellings that normalise to the same version", () => {
  const ordered = ["1.0.dev0", "1.0.dev456", "1.0a0", "1.0a0.post0.dev0", "1.0a0.post0", "1.0a1.dev1", "1.0a1", "1.0b0", "1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456",
    "1.0b2.post345", "1.0b2-346", "1.0rc0", "1.0rc1.dev1", "1.0c1", "1.0rc2", "1.0", "1.0.post0.dev0", "1.0.post0", "1.0.post456.dev34", "1.0.post456", "1.0.1.dev1",
    "1.0.1a1", "1.0.1", "1.0.1.post1", "1.1.dev1", "1.2", "1.2.r32", "1.2.rev33", "1!1.0.dev0", "1!1.0", "1!1.2.rev33"];
  for (let i = 0; i + 1 < ordered.length; i++) assert.equal(W.vcmp(ordered[i], ordered[i + 1], "python"), -1, `${ordered[i]} < ${ordered[i + 1]}`);
  for (const [a, b] of [["1.0", "1.0.0"], ["1.0a1", "1.0.alpha.1"], ["1.0rc1", "1.0c1"], ["1.0rc1", "1.0-pre1"], ["1.0.post1", "1.0-1"], ["1.0.post1", "1.0.rev1"], ["1.0.dev0", "1.0-dev"],
    ["v1.0", "1.0"], ["1.0+ubuntu1", "1.0"], ["0!1.0", "1.0"], ["1.0RC1", "1.0rc1"]]) assert.equal(W.vcmp(a, b, "python"), 0, `${a} == ${b}`);
  assert.equal(W.vcmp("1.0-foo", "1.0", "python"), null, "not PEP 440");
});

// Maven: VERSIONS_QUALIFIER, VERSIONS_NUMBER and the equality cases of ComparableVersionTest:
// https://github.com/apache/maven/blob/maven-3.9.x/maven-artifact/src/test/java/org/apache/maven/artifact/versioning/ComparableVersionTest.java
test("maven: ComparableVersionTest's ordered lists and equal pairs", () => {
  for (const list of [["1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11", "1-rc", "1-cr2", "1-rc123", "1-SNAPSHOT", "1", "1-sp", "1-sp2",
    "1-sp123", "1-abc", "1-def", "1-pom-1", "1-1-snapshot", "1-1", "1-2", "1-123"], ["2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a", "2.1b", "2.1-c", "2.1-1",
    "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a", "11b", "11c", "11m"]])
    for (let i = 0; i < list.length; i++) for (let j = i + 1; j < list.length; j++) assert.equal(W.vcmp(list[i], list[j], "maven"), -1, `${list[i]} < ${list[j]}`);
  for (const [a, b] of [["1", "1.0"], ["1", "1.0.0"], ["1", "1-0"], ["1", "1.0-0"], ["1a", "1-a"], ["1a", "1.0.0-a"], ["1x", "1.0-x"], ["1ga", "1"], ["1release", "1"],
    ["1final", "1"], ["1cr", "1rc"], ["1a1", "1-alpha-1"], ["1b2", "1-beta-2"], ["1m3", "1-milestone-3"], ["1X", "1x"], ["1GA", "1"], ["1m3", "1MILESTONE3"]])
    assert.equal(W.vcmp(a, b, "maven"), 0, `${a} == ${b}`);
});

// Gem::Version: test_spaceship and test_semver of https://github.com/rubygems/rubygems/blob/master/test/rubygems/test_gem_version.rb
// (all but v("") <=> v("0"): an empty version is never compared here), then hand-written cases
test("gem: Gem::Version order, prerelease letters, canonical segments", () => {
  for (const [a, b, c] of [["1.0", "1.0.0", 0], ["1.0", "1.0.a", 1], ["1.8.2", "0.0.0", 1], ["1.8.2", "1.8.2.a", 1], ["1.8.2.b", "1.8.2.a", 1], ["1.8.2.a", "1.8.2", -1],
    ["1.8.2.a10", "1.8.2.a9", 1], ["0.beta.1", "0.0.beta.1", 0], ["0.0.beta", "0.0.beta.1", -1], ["0.0.beta", "0.beta.1", -1], ["5.a", "5.0.0.rc2", -1], ["5.x", "5.0.0.rc2", 1],
    ["1.9.3", "1.9.3", 0], ["1.9.3", "1.9.2.99", 1], ["1.9.3", "1.9.3.1", -1], ["1.9.3", "whatever", null], ["1.0.0-alpha", "1.0.0-alpha.1", -1], ["1.0.0-alpha.1", "1.0.0-beta.2", -1],
    ["1.0.0-beta.2", "1.0.0-beta.11", -1], ["1.0.0-beta.11", "1.0.0-rc.1", -1], ["1.0.0-rc1", "1.0.0", -1], ["1.0.0-1", "1", -1]])
    assert.equal(W.vcmp(a, b, "gem"), c, `${a} <=> ${b}`);
  for (const [a, b] of [["1.0.a", "1.0"], ["1.0.a", "1.0.b1"], ["1.0.b1", "1.0.0"], ["1.9.3", "1.10"], ["1.0.rc1", "1.0"], ["0.9", "1.0.a"], ["1.0.a.2", "1.0.b"], ["5.0.0.rc1", "5.0.0"]])
    { assert.equal(W.vcmp(a, b, "gem"), -1, `${a} < ${b}`); assert.equal(W.vcmp(b, a, "gem"), 1); }
  for (const [a, b] of [["1.0", "1"], ["1.0.0", "1"], ["1.0.b1", "1.0.0.b1"], ["1.8.2.a10", "1.8.2.a10"], ["1.0-rc2", "1.0.pre.rc2"]]) assert.equal(W.vcmp(a, b, "gem"), 0, `${a} == ${b}`);
  assert.equal(W.vcmp("1376b", "1.0", "gem"), null, "Gem refuses letters straight after the first number");
});

// deb: test_version_compare of dpkg's lib/dpkg/t/t-version.c, in string form (the cases whose parts are valid in a version
// string; read at the dpkg maintainer's mirror https://github.com/guillemj/dpkg/blob/main/lib/dpkg/t/t-version.c), then
// hand-written cases following deb-version(7) https://manpages.debian.org/deb-version.7
test("deb: dpkg order with epochs, revisions and tilde (deb-version(7))", () => {
  for (const [a, b, c] of [["1-1", "2-1", -1], ["1-1", "1-2", -1], ["1:1-1", "2:1-1", -1], ["0-0", "0-0", 0], ["0-00", "00-0", 0], ["1:2-3", "1:2-3", 0], ["0:0-0", "1:0-0", -1],
    ["0-a", "0-b", -1]]) { assert.equal(W.vcmp(a, b, "deb"), c, `${a} vs ${b}`); assert.equal(W.vcmp(b, a, "deb"), -c || 0); }
  for (const [a, b] of [["1.0~rc1", "1.0"], ["1.0", "1.0-1"], ["1.0-1", "1.0+dfsg-1"], ["2.0~~", "2.0~"], ["2.0~", "2.0"], ["2.0", "2.0a"], ["2.0a", "2.0.1"], ["9:1.0", "10:0.1"],
    ["2.0", "1:0.9"], ["1.2.3-1ubuntu0.22.04.1", "1.2.3-1ubuntu1"], ["3.0.2-0ubuntu1.10", "3.0.2-0ubuntu1.12"], ["2.36.1-8+deb11u1", "2.36.1-8+deb11u2"]])
    { assert.equal(W.vcmp(a, b, "deb"), -1, `${a} < ${b}`); assert.equal(W.vcmp(b, a, "deb"), 1); }
  assert.equal(W.vcmp("0:1.0", "1.0", "deb"), 0);
  assert.equal(W.vcmp("1.00", "1.0", "deb"), 0);
  assert.equal(W.vcmp("a1.0", "1.0", "deb"), null, "an upstream version starts with a digit");
});

test("date: ISO dates and YYYYMMDD compared as days; impossible dates are not dates", () => {
  assert.equal(W.vcmp("2024-01-05", "20240106", "date"), -1);
  assert.equal(W.vcmp("2024-01-05", "20240105", "date"), 0);
  assert.equal(W.vcmp("2025-12-31", "2024-12-31", "date"), 1);
  assert.equal(W.vcmp("2024-02-30", "2024-03-01", "date"), null);
  assert.equal(W.vcmp("Jan 5 2024", "2024-01-05", "date"), null);
});

/* ---------------- 2. the independent reference implementation, on a large generated set ---------------- */
let seed = 4242;
const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
const pick = (a) => a[rnd(a.length)];
const nums = () => { let v = String(rnd(4) ? rnd(12) : rnd(100000)); for (let i = rnd(4); i > 0; i--) v += "." + (rnd(6) ? rnd(25) : "0" + rnd(9)); return v; };
const GARBAGE = ["", " ", "abc", "1..2", "-1", "1.0-", "v", "1.0 beta", "∞", "1,0", "1.0\u0000", "+", "~", "1:", ":1"];
const GEN = {
  rpm: () => (rnd(10) ? "" : rnd(3) + ":") + nums() + pick(["", "", "a", "~rc1", "^git2", "~beta^1", "p1", ".rc2", "_1", "+x"]) +
    pick(["", "-1", "-2.el9", "-10.el9_3", "-1.fc39", "-1.amzn2", "-0.1~rc1", "-3.el8_6.2"]),
  deb: () => (rnd(10) ? "" : rnd(3) + ":") + nums() + pick(["", "", "~rc1", "~", "~~", "+dfsg", "a", "+git20240101", "+really1.2", "b2"]) +
    pick(["", "", "-1", "-1ubuntu0.22.04.1", "-3+deb12u1", "-1~bpo12+1", "-0ubuntu0.1", "-1+b1", "-10", "-1.1", "-"]),
  python: () => pick(["", "", "", "v", "1!", "2!"]) + nums() + pick(["", "", "a1", "b2", "rc1", "c1", ".alpha3", "-beta.4", "_rc", "pre1", "preview2", "a", "RC2", "-foo"]) +
    pick(["", "", ".post1", "-1", ".rev2", "r3", "post", ".post0", "-post-2"]) + pick(["", "", ".dev0", ".dev3", "dev", "-dev1", "_DEV"]) + pick(["", "", "", "+local.1", "+ubuntu-2"]),
  maven: () => nums() + pick(["", "", "-alpha-1", "-a1", "-beta", "-b2", "-m3", "-milestone-1", "-rc1", "-cr2", "-RC", "-SNAPSHOT", ".GA", "-final", "-release", "-sp1",
    "-sp", "-abc", "-1", "-2-SNAPSHOT", ".Final", "a", "-foo-2", ".0-1", "-jre", "x", "--1", "..1", "-0.0"]),
  semver: () => pick(["", "", "", "v", "=", " v"]) + rnd(4) + "." + rnd(12) + "." + rnd(12) + pick(["", "", "", ".3", "-alpha", "-alpha.1", "-alpha.beta", "-beta.2", "-beta.11",
    "-rc.1", "-0", "-1", "-x.7.z.92", "-0.3.7", "-r2", "-R2", "-5-foo", "-01", "-a..b", "-"]) + pick(["", "", "", "+build.1", "+20130313144700", "+exp.sha.5114f85", "+"]),
  gem: () => nums() + pick(["", "", ".a", ".b1", ".pre", ".pre.1", ".rc1", "-rc2", ".beta.3", "a", ".0.a", "-x", ".1.a1", "b", "..1", "-"]),
  date: () => pick([`${2000 + rnd(30)}-${String(1 + rnd(13)).padStart(2, "0")}-${String(1 + rnd(31)).padStart(2, "0")}`,
    `${2000 + rnd(30)}${String(1 + rnd(12)).padStart(2, "0")}${String(1 + rnd(31)).padStart(2, "0")}`, "2024-1-5", "20240"]),
};
for (const s of Object.keys(GEN)) {
  test(`${s}: the site's code and the independent reference agree on 6,000 generated pairs and the hand-picked cases`, () => {
    const vs = Array.from({ length: 1500 }, GEN[s]).concat(GARBAGE);
    const pairs = [];
    for (let i = 0; i < 6000; i++) pairs.push([pick(vs), pick(vs)]);
    if (s === "rpm") RPM_AT.forEach(([a, b]) => pairs.push([a, b]));
    else if (["deb", "python", "maven", "semver", "gem"].includes(s)) fixture(s).pairs.forEach(([a, b]) => pairs.push([a, b]));
    const bad = [];
    for (const [a, b] of pairs) {
      const ref = String(a).trim() && String(b).trim() ? REF[s](a, b) : null, got = W.vcmp(a, b, s);
      if (got !== ref) bad.push(`${JSON.stringify(a)} vs ${JSON.stringify(b)}: reference ${ref}, site ${got}`);
    }
    assert.deepEqual(bad.slice(0, 10), []);
  });
}

/* ---------------- 3. order properties ---------------- */
for (const s of ["generic", "openssh", "windows_build", ...Object.keys(GEN)]) {
  test(`${s}: a consistent order (antisymmetric, reflexive, transitive) over random versions`, () => {
    const gen = GEN[s] || (s === "windows_build" ? () => `10.0.${pick([17763, 19044, 19045, 22621, 22631, 26100])}.${rnd(6000)}`
      : s === "openssh" ? () => `${rnd(10)}.${rnd(10)}${pick(["", "p1", "p2", "p10"])}` : () => nums() + pick(["", "", "p1", "a", "k", "rc1", "beta2", "b1", "-1", ":p1", "alpha", "zh"]));
    const vs = Array.from({ length: 800 }, gen);
    for (let i = 0; i < 3000; i++) {
      const a = pick(vs), b = pick(vs), c = pick(vs), ab = W.vcmp(a, b, s), ba = W.vcmp(b, a, s), bc = W.vcmp(b, c, s), ac = W.vcmp(a, c, s);
      if (ab === null) { assert.equal(ba, null, `null both ways ${a} ${b}`); continue; }
      assert.equal(ab + ba, 0, `antisymmetric ${a} ${b}`);
      assert.equal(W.vcmp(a, a, s), 0, `reflexive ${a}`);
      if (ab <= 0 && bc !== null && bc <= 0 && ac !== null) assert.ok(ac <= 0, `transitive ${a} <= ${b} <= ${c}`);
    }
  });
}

/* ---------------- generic, openssh, windows_build, cisco_ios, git: hand-written cases from vendors' release lists ---------------- */
test("generic (W.cmp): patch letters after the number, pre-releases before it (desktop patch 0003)", () => {
  for (const [lo, hi] of [["1.9", "1.10"], ["9.8", "9.8p1"], ["9.8p1", "9.8p2"], ["9.8p1", "9.9"], ["7.2rc1", "7.2"], ["7.2rc1", "7.2rc2"], ["2.0b1", "2.0"], ["1.0.2", "1.0.2k"],
    ["1.0.2k", "1.0.2zh"], ["1.3.5", "1.3.5a"], ["1.3.5rc3", "1.3.5"], ["1.3.5", "1.3.6rc1"], ["7.2.rc", "7.2.1"], ["22.7R1", "22.7R2"]]) {
    assert.equal(W.cmp(lo, hi), -1, `${lo} < ${hi}`); assert.equal(W.cmp(hi, lo), 1);
    assert.equal(W.vcmp(lo, hi, "generic"), -1, `sure: ${lo} < ${hi}`);
  }
  for (const [a, b] of [["1.0", "1"], ["1.0.0", "1"], ["v2.4", "2.4"], ["8.5:p1", "8.5p1"], ["1.2", "1.2.0"], ["V2.4", "2.4"], ["version 2.4", "2.4"]]) {
    assert.equal(W.cmp(a, b), 0, `${a} == ${b}`); assert.equal(W.vcmp(a, b, "generic"), 0);
  }
});
test("generic: two strings it cannot order with confidence give null, never a guess", () => {
  for (const [a, b] of [["1.0-foo", "1.0-bar"], ["1.0.2k", "1.0.2.1"], ["2.0a1", "2.0alpha1"], ["1.0", "1.0-final"], ["abc", "1.0"], ["1.0 beta", "1.0"], ["1.0", ""],
    ["1.0-cr1", "1.0-rc1"], ["1.0-snapshot", "1.0-rc1"], ["1.0-dev", "1.0-alpha"], ["1.2.x", "1.2.5"], ["1.0.build", "1.0"]])
    { assert.equal(W.vcmp(a, b, "generic"), null, `${a} ? ${b}`); assert.equal(W.vcmp(b, a, "generic"), null); }
  // pre-release words are sure against the release and a number; the four the schema orders are sure against each other
  for (const [a, b] of [["1.0-snapshot", "1.0"], ["1.0-dev", "1.0"], ["1.0alpha", "1.0beta"], ["1.0beta2", "1.0pre1"], ["1.0pre1", "1.0rc1"], ["1.0rc1", "1.0"]])
    assert.equal(W.vcmp(a, b, "generic"), -1, `${a} < ${b}`);
});
test("openssh: portable pN numbered, the bare OpenBSD release before its first portable build", () => {
  for (const [lo, hi] of [["9.8", "9.8p1"], ["9.8p1", "9.8p2"], ["9.7p1", "9.8"], ["8.5p1", "9.8p1"], ["9.8p2", "9.9p1"], ["9.8p9", "9.8p10"], ["4.4p1", "8.5p1"]])
    { assert.equal(W.vcmp(lo, hi, "openssh"), -1, `${lo} < ${hi}`); assert.equal(W.vcmp(hi, lo, "openssh"), 1); }
  assert.equal(W.vcmp("9.8:p1", "9.8p1", "openssh"), 0);
  assert.equal(W.vcmp("9.8.0p1", "9.8p1", "openssh"), 0);
  assert.equal(W.vcmp("9.8foo", "9.8p1", "openssh"), null);
});
test("windows_build: four numbers compared part by part; anything else is not a build", () => {
  assert.equal(W.vcmp("10.0.19045.4529", "10.0.19045.4651", "windows_build"), -1);
  assert.equal(W.vcmp("10.0.22631.3880", "10.0.19045.4651", "windows_build"), 1);
  assert.equal(W.vcmp("10.0.19045.0", "10.0.19045", "windows_build"), 0);
  assert.equal(W.vcmp("10.0.19045.4529 (build 4529)", "10.0.19045.4529", "windows_build"), 0);
  assert.equal(W.vcmp("22H2", "10.0.19045.1", "windows_build"), null);
});
test("cisco_ios and git: exact matches only, every ordering question is null", () => {
  assert.equal(W.vcmp("15.2(4)M3", "15.2(4)m3", "cisco_ios"), 0);
  assert.equal(W.vcmp("15.2(4)M3", "15.2(4)M4", "cisco_ios"), null);
  assert.equal(W.vcmp("daa7c04131f5", "daa7c04131f5", "git"), 0);
  assert.equal(W.vcmp("daa7c04131f5", "aaaaaaaaaaaa", "git"), null);
  assert.equal(W.vcmp("1.0", "1.0", "no-such-scheme"), 0, "an unknown scheme is read as generic");
  assert.equal(W.vcmp("1.0-foo", "1.0-bar", "no-such-scheme"), null);
});

/* ---------------- 5.1 picking the scheme ---------------- */
test("schemeOf: the row's versionType wins, then the product's default, then generic", () => {
  const cases = { semver: "semver", npm: "semver", cargo: "semver", go: "semver", NuGet: "semver", python: "python", PyPI: "python", maven: "maven", rpm: "rpm", RHEL: "rpm",
    suse: "rpm", fedora: "rpm", "amazon linux": "rpm", deb: "deb", debian: "deb", Ubuntu: "deb", gem: "gem", RubyGems: "gem", date: "date", git: "git", custom: "generic",
    "": "generic", cpe: "generic", openssh: "openssh", windows_build: "windows_build", cisco_ios: "cisco_ios", generic: "generic" };
  for (const [t, s] of Object.entries(cases)) assert.equal(W.schemeOf(t), s, t);
  assert.equal(W.schemeOf("custom", "openssh"), "openssh");
  assert.equal(W.schemeOf("", "openssh"), "openssh");
  assert.equal(W.schemeOf("rpm", "openssh"), "rpm");
  assert.equal(W.schemeOf(undefined), "generic");
  assert.deepEqual(plain(W.SCHEMES).sort(), ["cisco_ios", "date", "deb", "gem", "generic", "git", "maven", "openssh", "python", "rpm", "semver", "windows_build"]);
});

/* ---------------- 5.2 normalisation ---------------- */
test("normVersion: trims, drops v and 'version', cuts a bracketed build tag, reads wildcards and distro suffixes", () => {
  assert.deepEqual(plain(W.normVersion("  v1.2.3 ")), { v: "1.2.3", build: null, wild: null, distro: null });
  assert.equal(W.normVersion("Version 4.1", "generic").v, "4.1");
  assert.equal(W.normVersion("version: 4.1", "generic").v, "4.1");
  assert.deepEqual(plain(W.normVersion("5.4 (build 1234)", "generic")), { v: "5.4", build: "1234", wild: null, distro: null });
  assert.deepEqual(plain(W.normVersion("1.2.x")).wild, { from: "1.2", to: "1.3" });
  assert.deepEqual(plain(W.normVersion("1.2.*")).wild, { from: "1.2", to: "1.3" });
  assert.deepEqual(plain(W.normVersion("7.x")).wild, { from: "7", to: "8" });
  assert.deepEqual(plain(W.normVersion("1.9.X")).wild, { from: "1.9", to: "1.10" });
  assert.equal(W.normVersion("*").wild, "all");
  assert.equal(W.normVersion("1.2.x", "maven").wild, null, "Gem, Maven, rpm and dpkg compare the letter itself");
  assert.equal(W.normVersion(""), null);
  assert.deepEqual(plain(W.normVersion("1.2.3-4.el9_2", "rpm")), { v: "1.2.3-4.el9_2", build: null, wild: null, distro: { name: "rhel", release: "9" } });
  assert.deepEqual(plain(W.normVersion("2.36.1-8+deb11u1", "deb")).distro, { name: "debian", release: "11" });
  assert.deepEqual(plain(W.normVersion("3.0.2-0ubuntu1.10", "deb")).distro, null);
  assert.deepEqual(plain(W.normVersion("1.1.1f-1ubuntu2.22.04.1", "deb")).distro, null);
  assert.deepEqual(plain(W.normVersion("8.9p1-3ubuntu0.10", "deb")).distro, null);
  assert.deepEqual(plain(W.normVersion("2.4.52-1ubuntu4.12~22.04", "deb")).distro, { name: "ubuntu", release: "22.04" });
  assert.deepEqual(plain(W.normVersion("1.2-1ubuntu0.22.04.1", "deb")).distro, { name: "ubuntu", release: "22.04" });
  assert.deepEqual(plain(W.normVersion("7.76.1-26.el9_3.2", "rpm")).distro, { name: "rhel", release: "9" });
  assert.deepEqual(plain(W.normVersion("1.0-1.fc39", "rpm")).distro, { name: "fedora", release: "39" });
  assert.deepEqual(plain(W.normVersion("1.0-1.amzn2023", "rpm")).distro, { name: "amazon", release: "2023" });
  assert.equal(W.normVersion("1.2.3-4.el9", "generic").distro, null, "suffixes are only read for rpm and deb");
});

/* ---------------- 5.3 equality ---------------- */
test("equality is the scheme's: 1.2 = 1.2.0 under generic and python, not under deb or rpm", () => {
  assert.equal(W.vcmp("1.2", "1.2.0", "generic"), 0);
  assert.equal(W.vcmp("1.2", "1.2.0", "python"), 0);
  assert.equal(W.vcmp("1.2", "1.2.0", "maven"), 0);
  assert.equal(W.vcmp("1.2", "1.2.0", "deb"), -1);
  assert.equal(W.vcmp("1.2", "1.2.0", "rpm"), -1);
  assert.equal(W.vcmp("1.2.0", "1.2.0", "semver"), 0);
});

/* ---------------- ranges: W.inRange (old and new shapes) and W.evalRange ---------------- */
test("inRange: the 9.8p1 fix of CVE-2024-6387 (desktop 0003): 9.8p1 is fixed, 8.5p1 is in, from 8.5:p1", () => {
  const r = { from: "8.5:p1", from_incl: true, to: "9.8:p1" };
  assert.equal(W.inRange("9.6p1", r), true);
  assert.equal(W.inRange("8.5p1", r), true);
  assert.equal(W.inRange("9.8p1", r), false);
  assert.equal(W.inRange("9.8p1", { to: "9.8" }), false);
  assert.equal(W.inRange("9.7p1", { to: "9.8" }), true);
  assert.equal(W.inRange("1.3.5", { exact: "1.3.5" }), true);
  assert.equal(W.inRange("1.3.5a", { exact: "1.3.5" }), false);
});
test("inRange: null when the order is not certain, in any range shape", () => {
  assert.equal(W.inRange("1.0.2k", { to: "1.0.2.1" }), null);
  assert.equal(W.inRange("1.0-foo", { from: "1.0-bar", from_incl: true, to: "2.0" }), null);
  assert.equal(W.inRange("12.2(55)SE", { scheme: "cisco_ios", intro: "12.2(1)", fixed: "12.2(58)SE" }), null);
  assert.equal(W.inRange("12.2(55)SE", { scheme: "cisco_ios", exact: ["12.2(55)SE"] }), true);
  assert.equal(W.inRange("abc", { fixed: "2.0" }), null);
  assert.equal(W.inRange("", { fixed: "2.0" }), null);
});
test("inRange: the range's own scheme (scheme or versionType) decides the order", () => {
  assert.equal(W.inRange("1.2-1", { scheme: "deb", fixed: "1.2-1ubuntu1" }), true);
  assert.equal(W.inRange("1.2-1ubuntu1", { scheme: "deb", fixed: "1.2-1ubuntu1" }), false);
  assert.equal(W.inRange("1.0~rc1", { versionType: "rpm", intro: "1.0", intro_incl: true, fixed: "2.0" }), false);
  assert.equal(W.inRange("1.0rc1", { versionType: "python", intro: "1.0a1", intro_incl: true, fixed: "1.0" }), true);
  assert.equal(W.inRange("1.0.0-SNAPSHOT", { versionType: "maven", fixed: "1.0.0" }), true);
  assert.equal(W.inRange("1.0.0-beta.2", { versionType: "semver", intro: "1.0.0-beta.11", intro_incl: true, fixed: "1.0.0" }), false);
});
test("inRange: new range records (intro, fixed, last, exact list, open, all_versions)", () => {
  assert.equal(W.inRange("8.5p1", { scheme: "openssh", intro: "8.5p1", intro_incl: true, fixed: "9.8p1" }), true);
  assert.equal(W.inRange("8.5p1", { scheme: "openssh", intro: "8.5p1", intro_incl: false, fixed: "9.8p1" }), false);
  assert.equal(W.inRange("9.8p1", { scheme: "openssh", intro: null, last: "9.8p1" }), true);
  assert.equal(W.inRange("9.8p2", { scheme: "openssh", intro: null, last: "9.8p1" }), false);
  assert.equal(W.inRange("2.1", { exact: ["2.0", "2.1"] }), true);
  assert.equal(W.inRange("2.2", { exact: ["2.0", "2.1"] }), false);
  assert.equal(W.inRange("99.0", { intro: "1.0", intro_incl: true, open: true }), true);
  assert.equal(W.inRange("0.9", { intro: "1.0", intro_incl: true, open: true }), false);
  assert.equal(W.inRange("4.2", { all_versions: true }), true);
  assert.equal(W.inRange("7.2.4", { from: "6.4.0", from_incl: true, to: "7.4.10", to_incl: false }), true, "the old NVD shape still works");
});
test("inRange: wildcard versions are a range on either side (5.2)", () => {
  const r = { intro: "1.0", intro_incl: true, fixed: "1.3" };
  assert.equal(W.inRange("1.2.x", r), true);
  assert.equal(W.inRange("1.4.x", r), false);
  assert.equal(W.inRange("0.x", r), false);
  assert.equal(W.inRange("1.x", r), null, "1.x holds 1.2 (in) and 1.5 (out)");
  assert.equal(W.inRange("1.2.x", { fixed: "1.2.5" }), null);
  assert.equal(W.inRange("*", r), null);
  assert.equal(W.inRange("1.2.7", { exact: ["1.2.x"] }), true);
  assert.equal(W.inRange("1.3.0", { exact: ["1.2.x"] }), false);
  assert.equal(W.inRange("1.2.7", { from: "1.2.x", from_incl: true }), true, "an old-shape bound written as a wildcard starts at its first version");
});
test("evalRange: in, out, null and fixed_in_build, with the reason when it cannot tell", () => {
  const r = { status: "affected", scheme: "generic", intro: "3.0", intro_incl: true, last: "3.5", changes: [{ at: "3.2", status: "unaffected" }] };
  assert.deepEqual(plain(W.evalRange("3.1", r)), { result: "in", reasons: [] });
  assert.deepEqual(plain(W.evalRange("3.3", r)), { result: "fixed_in_build", reasons: [] });
  assert.deepEqual(plain(W.evalRange("3.6", r)), { result: "out", reasons: [] });
  assert.deepEqual(plain(W.evalRange("3.1", { ...r, changes: [{ at: "3.0.5", status: "unaffected" }, { at: "3.1", status: "affected" }] })), { result: "in", reasons: [] });
  assert.deepEqual(plain(W.evalRange("1.0-foo", { status: "affected", fixed: "1.0-bar" })), { result: null, reasons: ["UNORDERABLE_VERSION"] });
  assert.deepEqual(plain(W.evalRange("1.0-foo", { status: "affected", scheme: "cisco_ios", fixed: "1.0-bar" })), { result: null, reasons: ["UNORDERABLE_VERSION"] });
  assert.deepEqual(plain(W.evalRange("2.0", { status: "affected", scheme: "no-such", fixed: "3.0" })), { result: "in", reasons: ["UNKNOWN_SCHEME"] });
  assert.deepEqual(plain(W.evalRange("2.0", { status: "unaffected", intro: "1.0", intro_incl: true, fixed: "3.0" })), { result: "out", reasons: [] });
  assert.deepEqual(plain(W.evalRange("5.0", { status: "affected", intro: "1.0", intro_incl: true, open: true })), { result: "in", reasons: ["OPEN_RANGE"] });
  assert.deepEqual(plain(W.evalRange("5.0", { status: "affected", fixed: "6.0", text_parsed: true })), { result: "in", reasons: ["TEXT_PARSED_ONLY"] });
  assert.deepEqual(plain(W.evalRange("", { status: "affected", fixed: "6.0" })), { result: null, reasons: ["NO_VERSION_IN_LIST"] });
});

/* ---------------- 5.4 text patterns ---------------- */
test("parseVersionText: only the patterns the schema lists, each flagged text_parsed", () => {
  const T = (s) => plain(W.parseVersionText(s));
  const R = (o) => ({ intro: null, intro_incl: true, fixed: null, last: null, all_versions: false, text_parsed: true, ...o });
  assert.deepEqual(T("< 2.4.1"), R({ fixed: "2.4.1" }));
  assert.deepEqual(T("<2.4.1"), R({ fixed: "2.4.1" }));
  assert.deepEqual(T("<= 2.4.1"), R({ last: "2.4.1" }));
  assert.deepEqual(T(">= 2.0, < 2.4.1"), R({ intro: "2.0", fixed: "2.4.1" }));
  assert.deepEqual(T(">=2.0,<2.4.1"), R({ intro: "2.0", fixed: "2.4.1" }));
  assert.deepEqual(T("2.0 - 2.4.1"), R({ intro: "2.0", last: "2.4.1" }));
  assert.deepEqual(T("2.0 through 2.4.1"), R({ intro: "2.0", last: "2.4.1" }));
  assert.deepEqual(T("2.0 to 2.4.1"), R({ intro: "2.0", last: "2.4.1" }));
  assert.deepEqual(T("prior to 2.4.1"), R({ fixed: "2.4.1" }));
  assert.deepEqual(T("Prior to v2.4.1"), R({ fixed: "2.4.1" }));
  assert.deepEqual(T("before 2.4.1"), R({ fixed: "2.4.1" }));
  assert.deepEqual(T("up to 2.4.1"), R({ last: "2.4.1" }));
  assert.deepEqual(T("2.4.1 and earlier"), R({ last: "2.4.1" }));
  assert.deepEqual(T("2.4.1 and prior"), R({ last: "2.4.1" }));
  assert.deepEqual(T("All versions"), R({ all_versions: true }));
  for (const s of ["2.4.1", "> 2.4.1", "2.4.1 and later", "versions before the fix", "< ", "<= 2.4 or 3.0", "1.0 - 2.0 - 3.0", ">= 2.0", "up to and including 3", "", "before 2.4.1; after 3"])
    assert.equal(W.parseVersionText(s), null, s);
});

/* ---------------- CVE JSON 5 version rows (design section 1, schema 4.1) ---------------- */
test("cve5Ranges: lessThan, lessThanOrEqual, exact versions, unaffected rows, '*', changes, unknown rows and text patterns", () => {
  const entry = { vendor: "OpenBSD", product: "OpenSSH", defaultStatus: "unaffected", versions: [
    { version: "8.5p1", lessThan: "9.8p1", status: "affected", versionType: "custom" },
    { version: "0", lessThan: "4.4p1", status: "affected", versionType: "custom" },
    { version: "9.9p1", status: "unaffected" },
    { version: "2.0", status: "affected" }, { version: "2.1", status: "affected" },
    { version: "1.0", lessThan: "*", status: "affected", versionType: "semver" },
    { version: "3.0", lessThanOrEqual: "3.5", status: "affected", changes: [{ at: "3.2", status: "unaffected" }] },
    { version: "3.0", lessThanOrEqual: "*", status: "affected" },
    { version: "5", status: "unknown" },
    { version: "< 7.1", status: "affected" },
  ] };
  const out = plain(W.cve5Ranges(entry, { scheme: "openssh", src: "cna" }));
  const base = { src: "cna", status: "affected", scheme: "openssh", intro: null, intro_incl: true, fixed: null, last: null, exact: [], changes: [], open: false, all_versions: false, text_parsed: false };
  assert.equal(out.unknown, 1);
  assert.deepEqual(out.ranges, [
    { ...base, intro: "8.5p1", fixed: "9.8p1" },
    { ...base, fixed: "4.4p1" },
    { ...base, intro: "1.0", scheme: "semver", open: true },
    { ...base, intro: "3.0", last: "3.5", changes: [{ at: "3.2", status: "unaffected" }] },
    { ...base, intro: "3.0", open: true },
    { ...base, fixed: "7.1", text_parsed: true },
    { ...base, exact: ["2.0", "2.1"] },
    { ...base, status: "unaffected", exact: ["9.9p1"] },
  ]);
  assert.equal(W.evalRange("9.8p1", out.ranges[0]).result, "out");
  assert.equal(W.evalRange("9.7p1", out.ranges[0]).result, "in");
});
test("cve5Ranges: defaultStatus affected (every version, unaffected rows carve out) and bad input", () => {
  const all = plain(W.cve5Ranges({ defaultStatus: "affected" }));
  assert.equal(all.ranges.length, 1);
  assert.equal(all.ranges[0].all_versions, true);
  assert.equal(all.ranges[0].scheme, "generic");
  const carve = plain(W.cve5Ranges({ defaultStatus: "affected", versions: [{ version: "2.0", lessThan: "*", status: "unaffected", versionType: "semver" }] }));
  assert.deepEqual(carve.ranges.map((r) => [r.status, r.all_versions, r.intro, r.open]), [["affected", true, null, false], ["unaffected", false, "2.0", true]]);
  assert.deepEqual(plain(W.cve5Ranges({ versions: [] })), { ranges: [], unknown: 0, dropped: 0 });
  assert.deepEqual(plain(W.cve5Ranges(null)), { ranges: [], unknown: 0, dropped: 0 });
  assert.deepEqual(plain(W.cve5Ranges({ defaultStatus: "unaffected" })), { ranges: [], unknown: 0, dropped: 0 });
  const odd = plain(W.cve5Ranges({ versions: [{ version: "x".repeat(300), status: "affected" }, { version: "1.0", lessThan: "<script>", status: "affected" }, "junk", { status: "affected" }] }));
  assert.equal(odd.ranges.length, 0, "over-long, unsafe or missing versions are dropped");
  assert.equal(odd.dropped, 4);
});

// Found by the first match build on the real corpus (2026-11-29, gate 1): rpm compared "v6.8.1-431" after "vertx-http"
// because the site dropped the leading v; rpmvercmp compares it as a letter. rpm and dpkg keep it; other schemes drop it.
test("rpm and deb keep a leading v, as rpmvercmp and dpkg do; other schemes drop it", () => {
  assert.equal(rpmvercmp("v6.8.1-431", "vertx-http"), -1);
  assert.equal(W.vcmp("v6.8.1-431", "vertx-http", "rpm"), -1);
  assert.equal(W.vcmp("v6.8.1", "6.8.1", "rpm"), rpmvercmp("v6.8.1", "6.8.1"));
  assert.equal(W.vcmp("v1.2.3", "1.2.3", "semver"), 0);
  assert.equal(W.vcmp("v1.2.3", "1.2.3", "generic"), 0);
});
