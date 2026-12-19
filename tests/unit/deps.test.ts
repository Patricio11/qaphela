import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { advisoryOf, ecosystemOf, fixedAbove, normaliseOsv, normaliseTrivyConfig, normaliseTrivyPackages, ratedBy, severityOfScore, withHigher } from "@/lib/engine/normalisers/deps";
import type { ObservationDraft } from "@/lib/engine/types";
import { ECOSYSTEMS, lockfilesIn, osvCommand, osvFetchScript, parseOsvOutput } from "@/lib/runners/osv-scanner";
import { parseTrivyMetadata, parseTrivyOutput, trivyCommand, trivyFetchCommand, type TrivyReport } from "@/lib/runners/trivy";
import { FRESH_FOR_MS, isStale, parseDbState, sayWhen } from "@/lib/runners/vuln-db";
import { planFor, toolsFor } from "@/lib/scan/plan";
import { NOT_THE_PROJECTS, PLANTED_ADVISORIES, PLANTED_CHECKS, PLANTED_FILES } from "../fixtures/planted-repo.mjs";

// Real output of both tools over tests/fixtures/planted-repo.mjs, with long texts and lists cut.
const trivy = parseTrivyOutput(readFileSync("tests/fixtures/trivy.json", "utf8")) as TrivyReport;
const osv = parseOsvOutput(readFileSync("tests/fixtures/osv-scanner.json", "utf8"));
const titles = (drafts: ObservationDraft[]) => drafts.map((one) => one.title);

describe("the commands", () => {
  it("Trivy fetches nothing while it reads the project", () => {
    const cmd = trivyCommand();
    for (const flag of ["--skip-db-update", "--skip-check-update", "--offline-scan"]) expect(cmd).toContain(flag);
    expect(cmd.at(-1)).toBe("/repo");
    expect(cmd.join(" ")).not.toMatch(/--download|--server|--db-repository/);
  });

  it("Trivy leaves out folders that are not the project's own", () => {
    const skipped = trivyCommand()[trivyCommand().indexOf("--skip-dirs") + 1] ?? "";
    for (const one of ["node_modules", "vendor", ".git"]) expect(skipped.split(",")).toContain(`**/${one}`);
  });

  it("the fetch of Trivy's database is given no folder to read", () => {
    expect(trivyFetchCommand()).toEqual(["image", "--download-db-only", "--no-progress", "--cache-dir", "/db/trivy"]);
  });

  it("OSV-Scanner is offline, builds nothing, and is given each lockfile by name", () => {
    const cmd = osvCommand([{ path: "package-lock.json", ecosystem: "npm" }, { path: "api/composer.lock", ecosystem: "Packagist" }]);
    expect(cmd.slice(0, 4)).toEqual(["scan", "source", "--offline", "--no-call-analysis=all"]);
    expect(cmd.filter((one) => one.startsWith("/repo/"))).toEqual(["/repo/package-lock.json", "/repo/api/composer.lock"]);
    // No folder to walk: every path follows a --lockfile.
    cmd.forEach((one, index) => {
      if (one.startsWith("/")) expect(cmd[index - 1]).toBe("--lockfile");
    });
    expect(cmd).not.toContain("--recursive");
    expect(cmd.join(" ")).not.toContain("--download-offline-databases");
  });

  it("OSV-Scanner is not given a path that could be read as something else", () => {
    for (const path of ["../outside/package-lock.json", "a/../../package-lock.json", "-L/package-lock.json", "a/--config/package-lock.json", "a b/$(x)/package-lock.json", "a/pack;age-lock.json"]) {
      expect(() => osvCommand([{ path, ecosystem: "npm" }]), path).toThrow();
    }
    expect(() => osvCommand([])).toThrow();
  });
});

describe("which lockfiles are the project's", () => {
  it("knows them by name, in any folder, and names the ecosystem", () => {
    expect(lockfilesIn(["src/index.ts", "yarn.lock", "api/composer.lock", "package.json", "svc/go.mod", "py/requirements.txt", "package-lock.json.bak", "old-package-lock.json"])).toEqual([
      { path: "api/composer.lock", ecosystem: "Packagist" },
      { path: "py/requirements.txt", ecosystem: "PyPI" },
      { path: "svc/go.mod", ecosystem: "Go" },
      { path: "yarn.lock", ecosystem: "npm" },
    ]);
  });

  it("leaves out a path that cannot be an argument as it is", () => {
    expect(lockfilesIn(["a$b/package-lock.json", "-x/package-lock.json", "ok/package-lock.json"])).toEqual([{ path: "ok/package-lock.json", ecosystem: "npm" }]);
  });

  it("every ecosystem has a made-up lockfile that its own pattern knows", () => {
    for (const one of ECOSYSTEMS) {
      expect(one.files.test(one.stub.file), one.name).toBe(true);
      expect(one.stub.text).not.toContain("'");
    }
  });
});

describe("fetching the OSV databases", () => {
  const script = osvFetchScript(["npm", "Packagist"]);

  it("reads only made-up lockfiles, under /tmp", () => {
    const scanned = [...script.matchAll(/--lockfile (\S+)/g)].map((one) => one[1]);
    expect(scanned).toEqual(["/tmp/stub/npm/package-lock.json", "/tmp/stub/Packagist/composer.lock"]);
    expect(script).not.toContain("/repo");
  });

  it("notes the time only when the fetch worked and the database is there", () => {
    // Without the internet the tool exits with 127 and the older database stays. It must keep its older day.
    const lines = script.split("\n");
    for (const name of ["npm", "Packagist"]) {
      const scan = lines.findIndex((line) => line.includes(`--lockfile /tmp/stub/${name}/`));
      expect(lines[scan]).toMatch(/ > \/dev\/null; code=\$\?$/);
      expect(lines[scan + 1]).toContain(`if [ "$code" -le 1 ] && [ -s /db/osv/osv-scalibr/${name}/all.zip ]; then date -u +%Y-%m-%dT%H:%M:%SZ > /db/osv/fetched-${name}`);
    }
  });

  it("refuses an ecosystem it does not know", () => {
    expect(() => osvFetchScript(["npm; rm -rf /db"])).toThrow();
  });
});

describe("the state of the databases", () => {
  const now = new Date("2026-12-18T12:00:00Z");

  it("reads what the volume holds", () => {
    const state = parseDbState('trivy {"Version":2,"NextUpdate":"2026-12-19T01:19:06Z","UpdatedAt":"2026-12-18T01:19:06.3Z","DownloadedAt":"2026-12-18T03:15:43.1Z"}\nosv npm 2026-12-18T03:26:10Z\nosv crates.io 2026-12-17T03:26:10Z\nosv Go yesterday\n');
    expect(state).toEqual({ kev: null, epss: null, trivy: { updatedAt: "2026-12-18T01:19:06.3Z", downloadedAt: "2026-12-18T03:15:43.1Z" }, osv: { npm: "2026-12-18T03:26:10Z", "crates.io": "2026-12-17T03:26:10Z" } });
  });

  it("an empty volume has nothing", () => {
    expect(parseDbState("trivy \n")).toEqual({ kev: null, epss: null, trivy: null, osv: {} });
    expect(parseTrivyMetadata("{}")).toBeNull();
    expect(parseTrivyMetadata("not json")).toBeNull();
  });

  it("a database is fetched again after a day, and when its time cannot be right", () => {
    expect(isStale(null, now)).toBe(true);
    expect(isStale(new Date(now.getTime() - FRESH_FOR_MS + 1000).toISOString(), now)).toBe(false);
    expect(isStale(new Date(now.getTime() - FRESH_FOR_MS).toISOString(), now)).toBe(true);
    // A time in the future is not believed: with it a database would never be fetched again.
    expect(isStale("2027-01-01T00:00:00Z", now)).toBe(true);
    expect(isStale("never", now)).toBe(true);
  });

  it("says a time plainly", () => {
    expect(sayWhen("2026-12-18T01:19:06.324Z")).toBe("2026-12-18 01:19 UTC");
  });
});

describe("what the tools read", () => {
  it("Trivy read the project's three lockfiles and no other", () => {
    expect(trivy.files.map((one) => [one.file, one.type, one.packages])).toEqual([
      ["composer.lock", "composer", 5],
      ["package-lock.json", "npm", 2],
      ["tools/package-lock.json", "npm", 1],
    ]);
  });

  it("OSV-Scanner read the same three", () => {
    expect(osv?.files.map((one) => [one.file, one.ecosystem])).toEqual([
      ["composer.lock", "Packagist"],
      ["package-lock.json", "npm"],
      ["tools/package-lock.json", "npm"],
    ]);
  });

  it("something that is no report is no report", () => {
    expect(parseTrivyOutput("")).toBeNull();
    expect(parseTrivyOutput('{"SchemaVersion":1,"Results":[]}')).toBeNull();
    expect(parseOsvOutput("Scanning dir /repo")).toBeNull();
    expect(parseOsvOutput("{}")).toBeNull();
  });
});

describe("observations of packages", () => {
  const fromTrivy = normaliseTrivyPackages(trivy);
  const fromOsv = normaliseOsv(osv ?? { files: [], vulnerabilities: [] });

  it("both tools find every planted advisory", () => {
    for (const [name, advisories] of Object.entries(PLANTED_ADVISORIES)) {
      for (const advisory of advisories) {
        expect(titles(fromTrivy), "Trivy").toContain(`${name}: ${advisory}`);
        expect(titles(fromOsv), "OSV-Scanner").toContain(`${name}: ${advisory}`);
      }
    }
  });

  it("the same advisory from both tools is one finding", () => {
    const byTitle = new Map(fromTrivy.map((one) => [one.title, one.fingerprint]));
    expect(fromOsv.length).toBeGreaterThan(10);
    // Each tool also knows advisories that the other does not. Where both name one, it is the same finding.
    const shared = fromOsv.filter((one) => byTitle.has(one.title));
    expect(shared.length).toBeGreaterThan(fromOsv.length * 0.8);
    for (const one of shared) expect(byTitle.get(one.title), one.title).toBe(one.fingerprint);
    expect(new Set(fromOsv.map((one) => one.fingerprint)).size).toBe(fromOsv.length);
  });

  it("nothing from node_modules or vendor is reported", () => {
    const text = JSON.stringify([fromTrivy, fromOsv]);
    for (const name of NOT_THE_PROJECTS) expect(text).not.toContain(name);
    expect(Object.keys(PLANTED_FILES).filter((one) => /node_modules|vendor/.test(one)).length).toBe(3);
  });

  it("a package in two lockfiles is one observation that names both", () => {
    const lodash = fromTrivy.filter((one) => one.title === "lodash: CVE-2021-23337");
    expect(lodash).toHaveLength(1);
    expect(lodash[0]?.description).toContain("Named in 2 lockfiles: package-lock.json, tools/package-lock.json.");
  });

  it("an observation says the package, the version, the fix and the advisory", () => {
    const one = fromOsv.find((each) => each.title === "minimist: CVE-2021-44906");
    expect(one).toMatchObject({
      tool: "osv-scanner",
      ruleId: "osv-scanner:GHSA-xvch-5gv4-984h",
      category: "deps",
      severity: "critical",
      confidence: "high",
      location: { kind: "package", value: "minimist", ecosystem: "npm" },
      evidence: { kind: "package", name: "minimist", version: "1.2.5", fixedVersion: "1.2.6", advisory: "CVE-2021-44906" },
      remediation: "Update minimist from 1.2.5 to 1.2.6 or later, and run the application's tests.",
    });
    expect(one?.cvssVector).toMatch(/^CVSS:3\.1\//);
    expect(one?.severityReasons.at(-1)).toBe("Whether the application uses the part of the package that has the flaw is not known.");
  });

  it("the severity is the tool's, with who gave it", () => {
    const one = fromTrivy.find((each) => each.title === "minimist: CVE-2021-44906");
    expect([one?.severity, one?.toolSeverity, one?.severityReasons[0]]).toEqual(["critical", "CRITICAL", "Trivy rates it CRITICAL, from ghsa."]);
  });

  it("an advisory without a severity is Low and says so", () => {
    const [one] = normaliseTrivyPackages({ version: null, files: [], misconfigurations: [], vulnerabilities: [{ file: "a.lock", type: "npm", id: "CVE-2026-1", name: "x", version: "1.0.0", fixedVersion: null, severity: "UNKNOWN", severitySource: null, title: "", description: "", cwe: null, cvssVector: null, url: null, references: [] }] });
    expect(one?.severity).toBe("low");
    expect(one?.severityReasons).toContain("The advisory gives no severity, so it is recorded as Low. Read the advisory before deciding.");
    expect(one?.remediation).toContain("No version of x with a fix is listed above 1.0.0.");
    expect(one?.evidence).toEqual({ kind: "package", name: "x", version: "1.0.0", advisory: "CVE-2026-1" });
  });

  it("where the two tools disagree, the higher severity is shown with what each said", () => {
    const title = "symfony/http-kernel: CVE-2022-24894";
    const merged = withHigher(fromOsv, ratedBy(fromTrivy)).find((one) => one.title === title);
    expect(fromTrivy.find((one) => one.title === title)?.severity).toBe("high");
    expect(fromOsv.find((one) => one.title === title)?.severity).toBe("medium");
    expect(merged?.severity).toBe("high");
    expect(merged?.severityReasons).toEqual([
      "Trivy rates it HIGH, from nvd.",
      "The advisory GHSA-h7vf-5wrv-9fhv rates it MODERATE.",
      "Whether the application uses the part of the package that has the flaw is not known.",
      "The two do not agree. The higher one is shown.",
    ]);
    // The other way round too: the later tool's higher rating is not lowered.
    const lower = new Map([[merged?.fingerprint ?? "", { severity: "low" as const, reason: "Somebody rates it LOW." }]]);
    expect(withHigher(fromTrivy, lower).find((one) => one.title === title)?.severity).toBe("high");
    // Where they agree nothing is added.
    const same = fromOsv.find((one) => one.title === "minimist: CVE-2021-44906");
    expect(withHigher(fromOsv, ratedBy(fromTrivy)).find((one) => one.title === same?.title)).toEqual(same);
  });
});

describe("the words the two tools must share", () => {
  it("an advisory goes by its lowest CVE number, else its GHSA id, else what it has", () => {
    expect(advisoryOf(["GHSA-f2wf-25xc-69c9", "CVE-2022-31043", "cve-2022-31042", "BIT-drupal-2022-31042"])).toBe("CVE-2022-31042");
    expect(advisoryOf(["CVE-2026-10000", "CVE-2026-9999"])).toBe("CVE-2026-9999");
    expect(advisoryOf(["PYSEC-2021-1", "GHSA-zzzz-0000-1111", "GHSA-aaaa-0000-1111"])).toBe("GHSA-AAAA-0000-1111");
    expect(advisoryOf(["MAL-2026-7"])).toBe("MAL-2026-7");
  });

  it("Trivy's kinds of lockfile are OSV's ecosystems", () => {
    expect(["npm", "yarn", "pnpm", "composer", "pip", "poetry", "gomod", "bundler", "cargo", "gradle", "nuget"].map(ecosystemOf)).toEqual(["npm", "npm", "npm", "Packagist", "PyPI", "PyPI", "Go", "RubyGems", "crates.io", "Maven", "NuGet"]);
    expect(ecosystemOf("something-new")).toBe("something-new");
  });

  it("a CVSS score is put into words by the scale of the specification", () => {
    expect([0.1, 3.9, 4, 6.9, 7, 8.9, 9, 10].map(severityOfScore)).toEqual(["low", "low", "medium", "medium", "high", "high", "critical", "critical"]);
    expect([0, -1, 10.1, Number.NaN, null].map(severityOfScore)).toEqual([null, null, null, null, null]);
  });

  it("of the fixed versions only those above the installed one are of use", () => {
    expect(fixedAbove("v4.4.0", ["3.3.0", "4.4.50", " 5.4.20", "4.4.0", "6.0.20", "4.4.50"])).toEqual(["4.4.50", "5.4.20", "6.0.20"]);
    expect(fixedAbove("1.2.5", ["1.2.6", "0.2.4"])).toEqual(["1.2.6"]);
    expect(fixedAbove("4.17.20", ["4.17.21"])).toEqual(["4.17.21"]);
    // What cannot be compared is kept as it is.
    expect(fixedAbove("abc123", ["1.0.0"])).toEqual(["1.0.0"]);
    expect(fixedAbove("1.0.0", ["deadbeef", "2.0.0"])).toEqual(["deadbeef", "2.0.0"]);
  });
});

describe("observations of configuration files", () => {
  const drafts = normaliseTrivyConfig(trivy);

  it("the planted mistakes of the Dockerfile are found, with the line", () => {
    for (const check of PLANTED_CHECKS) expect(drafts.map((one) => one.ruleId)).toContain(`trivy:${check}`);
    const latest = drafts.find((one) => one.ruleId === "trivy:DS-0001");
    expect(latest).toMatchObject({
      tool: "trivy",
      category: "config",
      severity: "medium",
      location: { kind: "file", value: "Dockerfile", line: 1 },
      evidence: { kind: "code", path: "Dockerfile", startLine: 1, snippet: "FROM node:latest", flaggedLine: 1 },
    });
  });

  it("a check that passed is no observation", () => {
    const raw = JSON.stringify({ SchemaVersion: 2, Results: [{ Target: "Dockerfile", Class: "config", Type: "dockerfile", Misconfigurations: [{ ID: "DS-0001", Title: "x", Severity: "HIGH", Status: "PASS" }] }] });
    expect(normaliseTrivyConfig(parseTrivyOutput(raw) as TrivyReport)).toEqual([]);
  });

  it("a secret in a flagged line is not stored", () => {
    const raw = JSON.stringify({
      SchemaVersion: 2,
      Results: [{ Target: "deploy/Dockerfile", Class: "config", Type: "dockerfile", Misconfigurations: [{ ID: "DS-0031", Title: "Secrets in ENV", Severity: "CRITICAL", Status: "FAIL", Message: "password=hunter2-planted", CauseMetadata: { StartLine: 3, Code: { Lines: [{ Number: 3, Content: "ENV DB_PASSWORD=hunter2-planted", IsCause: true }] } } }] }],
    });
    const [one] = normaliseTrivyConfig(parseTrivyOutput(raw) as TrivyReport);
    expect(JSON.stringify(one)).not.toContain("hunter2-planted");
    expect(one?.location).toEqual({ kind: "file", value: "deploy/Dockerfile", line: 3 });
  });

  it("moving a flagged line does not make a new finding, and changing it does", () => {
    const of = (line: number, content: string) =>
      normaliseTrivyConfig(parseTrivyOutput(JSON.stringify({ SchemaVersion: 2, Results: [{ Target: "Dockerfile", Class: "config", Type: "dockerfile", Misconfigurations: [{ ID: "DS-0001", Title: "t", Severity: "LOW", Status: "FAIL", CauseMetadata: { StartLine: line, Code: { Lines: [{ Number: line, Content: content, IsCause: true }] } } }] }] })) as TrivyReport)[0]?.fingerprint;
    expect(of(1, "FROM node:latest")).toBe(of(7, "FROM  node:latest"));
    expect(of(1, "FROM node:latest")).not.toBe(of(1, "FROM php:latest"));
  });
});

describe("where the steps are", () => {
  it("on Standard and Deep, not on Recon, and before the tools that send the most", () => {
    const of = (profile: "recon" | "standard" | "deep") => toolsFor(profile).map((one) => one.tool);
    expect(of("recon")).not.toContain("trivy");
    expect(of("recon")).not.toContain("osv-scanner");
    for (const profile of ["standard", "deep"] as const) {
      const plan = planFor(profile).map((one) => one.tool);
      expect(plan.indexOf("trivy")).toBeGreaterThan(-1);
      // Trivy first: the other step takes the higher of the two severities.
      expect(plan.indexOf("osv-scanner")).toBe(plan.indexOf("trivy") + 1);
      expect(plan.indexOf("osv-scanner")).toBeLessThan(plan.indexOf("zap"));
    }
  });
});
