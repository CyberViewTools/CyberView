#!/usr/bin/env node
// Writes the version-order vectors in this folder from each scheme's own reference tool (match schema 12.3b), so the unit
// tests check site/workbench-lib.js against the real thing without needing those tools in CI:
//   deb     dpkg --compare-versions                      (dpkg)
//   python  packaging.version.Version, local label cut   (pip install packaging)
//   maven   org.apache.maven.artifact.versioning.ComparableVersion (Maven's lib/maven-artifact-*.jar; set MAVEN_ARTIFACT_JAR)
//   semver  node-semver compare()                        (set SEMVER_MODULE to a node_modules/semver folder)
//   gem     Gem::Version#<=>                             (ruby)
// rpm has no tool here: its vectors are rpm's own tests/rpmvercmp.at, copied into the test.
// Usage: node tests/fixtures/versions/make.mjs [scheme ...]   (run by hand; the output files are committed)
import { execFileSync, spawnSync } from "node:child_process";
import { writeFileSync, mkdtempSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";

const HERE = new URL(".", import.meta.url).pathname;
let seed = 20261128;
const rnd = (n) => { seed = (seed * 1103515245 + 12345) & 0x7fffffff; return seed % n; };
const pick = (a) => a[rnd(a.length)];
const nums = () => { let v = String(rnd(4) ? rnd(12) : rnd(3000)); for (let i = rnd(4); i > 0; i--) v += "." + (rnd(5) ? rnd(20) : "0" + rnd(9)); return v; };

const GEN = {
  deb: () => (rnd(8) ? "" : rnd(3) + ":") + nums() + pick(["", "", "", "~rc1", "~beta2", "+dfsg", "a", "+git20240101", "~~", "+really1.2"]) +
    pick(["", "", "-1", "-2", "-1ubuntu0.22.04.1", "-1ubuntu1", "-3+deb12u1", "-1~bpo12+1", "-0ubuntu0.1", "-1+b1", "-10", "-1.1"]),
  python: () => (rnd(10) ? "" : rnd(3) + "!") + nums() + pick(["", "", "", "a1", "b2", "rc1", "c1", ".alpha3", "-beta.4", "_rc", "pre1", "preview2", "a", "RC2"]) +
    pick(["", "", "", ".post1", "-1", ".rev2", "r3", "post", ".post0"]) + pick(["", "", "", ".dev0", ".dev3", "dev", "-dev1"]) + pick(["", "", "", "", "+local.1"]),
  maven: () => nums() + pick(["", "", "", "-alpha-1", "-a1", "-beta", "-b2", "-m3", "-milestone-1", "-rc1", "-cr2", "-RC", "-SNAPSHOT", ".GA", "-final",
    "-release", "-sp1", "-sp", "-abc", "-1", "-2-SNAPSHOT", ".Final", "a", "-foo-2", ".0-1", "-jre", "x"]),
  semver: () => (rnd(6) ? "" : "v") + rnd(4) + "." + rnd(12) + "." + rnd(12) + pick(["", "", "", "-alpha", "-alpha.1", "-alpha.beta", "-beta", "-beta.2", "-beta.11",
    "-rc.1", "-0", "-1", "-x.7.z.92", "-0.3.7", "-r2", "-R2", "-5-foo"]) + pick(["", "", "", "+build.1", "+20130313144700", "+exp.sha.5114f85"]),
  gem: () => nums() + pick(["", "", "", ".a", ".b1", ".pre", ".pre.1", ".rc1", "-rc2", ".beta.3", "a", ".0.a", "-x", ".1.a1", "b"]),
};
// published vectors, so the tool is asked about them too (sources named in tests/unit/match-versions.test.mjs)
const KNOWN = {
  deb: ["1.0~rc1", "1.0", "1.0-1", "1.0+dfsg-1", "1:0.9", "2.0~~", "2.0~", "2.0", "2.0a", "2.0.1", "1.2.3-1ubuntu0.22.04.1", "1.2.3-1ubuntu1", "1.2.3-1"],
  python: ["1.0.dev456", "1.0a1", "1.0a2.dev456", "1.0a12.dev456", "1.0a12", "1.0b1.dev456", "1.0b2", "1.0b2.post345.dev456", "1.0b2.post345", "1.0rc1.dev456",
    "1.0rc1", "1.0", "1.0+abc.5", "1.0.post456.dev34", "1.0.post456", "1.1.dev1", "1!0.1", "1.0c1", "1.0.0"],
  maven: ["1-alpha2snapshot", "1-alpha2", "1-alpha-123", "1-beta-2", "1-beta123", "1-m2", "1-m11", "1-rc", "1-cr2", "1-rc123", "1-SNAPSHOT", "1", "1-sp",
    "1-sp2", "1-sp123", "1-abc", "1-def", "1-pom-1", "1-1-snapshot", "1-1", "1-2", "1-123", "2.0", "2.0.a", "2-1", "2.0.2", "2.0.123", "2.1.0", "2.1-a",
    "2.1b", "2.1-c", "2.1-1", "2.1.0.1", "2.2", "2.123", "11.a2", "11.a11", "11.b2", "11.b11", "11.m2", "11.m11", "11", "11.a", "11b", "11c", "11m"],
  semver: ["1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0",
    "0.0.0-20191109021931-daa7c04131f5", "0.0.0-20200101000000-aaaaaaaaaaaa", "1.2.3+incompatible"],
  gem: ["1.0.a", "1.0.b1", "1.0.0", "1.0", "1", "1.0.a.2", "1.0.rc1", "1.0.pre", "0.9", "1.9.3", "1.10"],
};

function pairsFor(list) {
  const out = [], seen = new Set(), add = (a, b) => { const k = a + "\u0000" + b; if (a !== b && !seen.has(k)) { seen.add(k); out.push([a, b]); } };
  for (let i = 0; i < list.length; i++) { add(list[i], list[(i + 1) % list.length]); for (let k = 0; k < 4; k++) add(list[i], list[rnd(list.length)]); }
  return out;
}

const ASK = {
  deb(pairs) { const ok = (v) => spawnSync("dpkg", ["--validate-version", v]).status === 0;
    return pairs.map(([a, b]) => !ok(a) || !ok(b) ? null : spawnSync("dpkg", ["--compare-versions", a, "lt", b]).status === 0 ? -1 : spawnSync("dpkg", ["--compare-versions", a, "eq", b]).status === 0 ? 0 : 1); },
  python(pairs) {
    const py = "import json,sys\nfrom packaging.version import Version\nP=json.load(sys.stdin)\nV=lambda s: Version(Version(s).public)\n" +
      "def c(a,b):\n try: return (V(a)>V(b))-(V(a)<V(b))\n except Exception: return None\nprint(json.dumps([c(a,b) for a,b in P]))";
    return JSON.parse(execFileSync("python3", ["-I", "-c", py], { input: JSON.stringify(pairs) }));
  },
  gem(pairs) {
    const rb = 'require "json"; P = JSON.parse(STDIN.read); puts JSON.generate(P.map { |a, b| (Gem::Version.new(a) <=> Gem::Version.new(b) rescue nil) })';
    return JSON.parse(execFileSync("ruby", ["-e", rb], { input: JSON.stringify(pairs) }));
  },
  semver(pairs) {
    const semver = createRequire(import.meta.url)(process.env.SEMVER_MODULE || "semver");
    return pairs.map(([a, b]) => { try { return semver.compare(a, b, { loose: true }); } catch { return null; } });
  },
  maven(pairs) {
    const jar = process.env.MAVEN_ARTIFACT_JAR; if (!jar) throw new Error("set MAVEN_ARTIFACT_JAR to Maven's lib/maven-artifact-*.jar");
    const dir = mkdtempSync(join(tmpdir(), "mvnvec-"));
    writeFileSync(join(dir, "Cmp.java"), "import org.apache.maven.artifact.versioning.ComparableVersion;import java.io.*;\n" +
      "public class Cmp{public static void main(String[] x)throws Exception{BufferedReader r=new BufferedReader(new InputStreamReader(System.in));String l;" +
      "while((l=r.readLine())!=null){String[] p=l.split(\"\\t\");int c=new ComparableVersion(p[0]).compareTo(new ComparableVersion(p[1]));System.out.println(c<0?-1:c>0?1:0);}}}");
    execFileSync("javac", ["-cp", jar, "-d", dir, join(dir, "Cmp.java")]);
    const out = execFileSync("java", ["-cp", jar + ":" + dir, "Cmp"], { input: pairs.map((p) => p.join("\t")).join("\n") + "\n" }).toString();
    return out.trim().split("\n").map(Number);
  },
};
const TOOL = { deb: "dpkg --compare-versions (" + execOr("dpkg", ["--version"]).split("\n")[0] + ")", python: "packaging.version.Version (local label cut)",
  gem: "Gem::Version#<=>", semver: "node-semver compare(loose)", maven: "Maven ComparableVersion (" + String(process.env.MAVEN_ARTIFACT_JAR || "").split("/").pop() + ")" };
function execOr(cmd, args) { try { return execFileSync(cmd, args).toString(); } catch { return cmd; } }

const want = process.argv.slice(2).length ? process.argv.slice(2) : Object.keys(GEN);
for (const s of want) {
  const list = [...new Set([...KNOWN[s], ...Array.from({ length: 360 }, GEN[s])])];
  const pairs = pairsFor(list), res = ASK[s](pairs);
  if (res.length !== pairs.length) throw new Error(s + ": tool answered " + res.length + " of " + pairs.length);
  const file = { scheme: s, tool: TOOL[s], made_by: "tests/fixtures/versions/make.mjs", pairs: pairs.map((p, i) => [p[0], p[1], res[i]]) };
  writeFileSync(join(HERE, s + ".json"), JSON.stringify(file).replace(/\],\[/g, "],\n[") + "\n");
  console.log(s, pairs.length, "pairs");
}
