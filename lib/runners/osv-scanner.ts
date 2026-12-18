import { DB_DIR, REPO_DIR } from "./trivy";

/**
 * OSV-Scanner over the lockfiles of the source folder: known vulnerabilities from the OSV database.
 *
 * As with Trivy, the scan has no network, and the databases are fetched by another container that is
 * given nothing of the project. OSV-Scanner fetches the database of an ecosystem when it reads a
 * package of that ecosystem, so the fetch is given a made-up lockfile with one package in it.
 *
 * The worker names every lockfile itself. The scanner never walks the folder, so what is in
 * `node_modules` or `vendor` is not taken for the project's own, and nothing is built or run.
 */

export const OSV_CACHE = `${DB_DIR}/osv`;
export const OSV_ENV = { OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY: OSV_CACHE };

/** An ecosystem as OSV names it, the lockfiles that belong to it, and a made-up lockfile to fetch its database with. */
interface Ecosystem {
  name: string;
  files: RegExp;
  stub: { file: string; text: string };
}

export const ECOSYSTEMS: Ecosystem[] = [
  {
    name: "npm",
    files: /^(?:package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock)$/,
    stub: { file: "package-lock.json", text: '{"name":"stub","version":"1.0.0","lockfileVersion":3,"packages":{"":{"name":"stub","version":"1.0.0"},"node_modules/left-pad":{"version":"1.3.0"}}}' },
  },
  { name: "Packagist", files: /^composer\.lock$/, stub: { file: "composer.lock", text: '{"packages":[{"name":"psr/log","version":"1.0.0","type":"library"}],"packages-dev":[]}' } },
  { name: "PyPI", files: /^(?:requirements\.txt|poetry\.lock|Pipfile\.lock|uv\.lock|pdm\.lock)$/, stub: { file: "requirements.txt", text: "six==1.16.0\n" } },
  { name: "Go", files: /^go\.mod$/, stub: { file: "go.mod", text: "module stub\n\ngo 1.21\n\nrequire golang.org/x/text v0.14.0\n" } },
  { name: "RubyGems", files: /^Gemfile\.lock$/, stub: { file: "Gemfile.lock", text: "GEM\n  remote: https://rubygems.org/\n  specs:\n    rake (13.0.0)\n\nPLATFORMS\n  ruby\n\nDEPENDENCIES\n  rake\n" } },
  { name: "crates.io", files: /^Cargo\.lock$/, stub: { file: "Cargo.lock", text: 'version = 3\n\n[[package]]\nname = "cfg-if"\nversion = "1.0.0"\nsource = "registry+https://github.com/rust-lang/crates.io-index"\n' } },
  { name: "Maven", files: /^(?:gradle\.lockfile|buildscript-gradle\.lockfile)$/, stub: { file: "gradle.lockfile", text: "org.slf4j:slf4j-api:2.0.0=runtimeClasspath\nempty=\n" } },
  { name: "NuGet", files: /^packages\.lock\.json$/, stub: { file: "packages.lock.json", text: '{"version":1,"dependencies":{"net8.0":{"Newtonsoft.Json":{"type":"Direct","requested":"[13.0.3, )","resolved":"13.0.3"}}}}' } },
];

export interface Lockfile {
  /** Relative to the source folder, with forward slashes. */
  path: string;
  ecosystem: string;
}

/** Which of these files are lockfiles that OSV-Scanner is given, and of which ecosystem. `paths` are relative, with forward slashes. */
export function lockfilesIn(paths: string[]): Lockfile[] {
  const found: Lockfile[] = [];
  for (const path of [...paths].sort()) {
    const name = path.split("/").pop() ?? "";
    const ecosystem = ECOSYSTEMS.find((one) => one.files.test(name));
    if (ecosystem && SAFE_PATH.test(path)) found.push({ path, ecosystem: ecosystem.name });
  }
  return found;
}

/** A path that can be an argument as it is. Any other is left out and said. */
export const SAFE_PATH = /^(?!-)[\w@+.,=()[\] -]+(?:\/(?!-)[\w@+.,=()[\] -]+)*$/;

/** The scan of exactly these lockfiles. The report is all of stdout. */
export function osvCommand(lockfiles: Lockfile[]): string[] {
  if (lockfiles.length === 0) throw new Error("OSV-Scanner is not run without a lockfile.");
  for (const one of lockfiles) if (!SAFE_PATH.test(one.path) || one.path.split("/").includes("..")) throw new Error("A lockfile's path cannot be passed to OSV-Scanner.");
  // `--offline` also turns off everything else that would ask the internet. Nothing of the project is built: no call analysis.
  return ["scan", "source", "--offline", "--no-call-analysis=all", "--format", "json", "--verbosity", "warn", ...lockfiles.flatMap((one) => ["--lockfile", `${REPO_DIR}/${one.path}`])];
}

/** The note the fetch leaves beside the database of an ecosystem: when it was fetched. */
export const fetchedNote = (ecosystem: string) => `${OSV_CACHE}/fetched-${ecosystem}`;

/**
 * The script that fetches the databases of these ecosystems, in the scanner's own image. A line
 * `fetched <ecosystem>` is printed for each that is there afterwards. One that fails does not stop the others.
 */
export function osvFetchScript(ecosystems: string[]): string {
  const lines = ["mkdir -p " + OSV_CACHE];
  for (const name of ecosystems) {
    const one = ECOSYSTEMS.find((each) => each.name === name);
    if (!one) throw new Error(`No ecosystem is called ${name}.`);
    if (one.stub.text.includes("'")) throw new Error("A made-up lockfile cannot hold a quote.");
    const folder = `/tmp/stub/${one.name}`;
    lines.push(
      `mkdir -p ${folder} && printf '%s' '${one.stub.text}' > ${folder}/${one.stub.file}`,
      // It exits with 1 when the made-up package has an advisory, which is no failure. Anything higher is one:
      // without the internet it is 127, and the database that was there before is still there. That one
      // keeps the day it was fetched, so an old database is never said to be of today.
      `/osv-scanner scan source --offline-vulnerabilities --download-offline-databases --no-call-analysis=all --format json --verbosity error --lockfile ${folder}/${one.stub.file} > /dev/null; code=$?`,
      `if [ "$code" -le 1 ] && [ -s ${OSV_CACHE}/osv-scalibr/${one.name}/all.zip ]; then date -u +%Y-%m-%dT%H:%M:%SZ > ${fetchedNote(one.name)}; echo "fetched ${one.name}"; fi`,
    );
  }
  // The scan reads it as nobody.
  lines.push(`chmod -R a+rX ${OSV_CACHE}`);
  return lines.join("\n");
}

export interface OsvVulnerability {
  /** The lockfile, relative to the source folder. */
  file: string;
  ecosystem: string;
  name: string;
  version: string;
  /** The id in the OSV database, such as `GHSA-...`. */
  id: string;
  /** Other names of the same advisory, such as its CVE. */
  aliases: string[];
  summary: string;
  details: string;
  /** The lowest version that has the fix and is above the installed line, as the advisory lists them. */
  fixedVersions: string[];
  /** `CRITICAL`, `HIGH`, `MODERATE` or `LOW`, where the advisory says it in words. */
  severityWord: string | null;
  /** The highest CVSS score of the group, as OSV-Scanner worked it out from the advisory's vector. */
  score: number | null;
  cvssVector: string | null;
  cwe: string | null;
  references: string[];
}

export interface OsvReport {
  files: { file: string; ecosystem: string; packages: number }[];
  vulnerabilities: OsvVulnerability[];
}

const text = (value: unknown): string => (typeof value === "string" ? value : "");
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const record = (value: unknown): Record<string, unknown> => (value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {});
const strings = (value: unknown): string[] => list(value).filter((one): one is string => typeof one === "string");

/** Parse OSV-Scanner's JSON report. Null when it is not one. */
export function parseOsvOutput(stdout: string): OsvReport | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return null;
  }
  const root = record(parsed);
  if (!Array.isArray(root.results)) return null;
  const report: OsvReport = { files: [], vulnerabilities: [] };
  for (const rawResult of root.results) {
    const result = record(rawResult);
    const full = text(record(result.source).path).replace(/\\/g, "/");
    const file = full.startsWith(`${REPO_DIR}/`) ? full.slice(REPO_DIR.length + 1) : full;
    const packages = list(result.packages).map(record);
    if (!file) continue;
    report.files.push({ file, ecosystem: text(record(packages[0]?.package).ecosystem), packages: packages.length });
    for (const entry of packages) {
      const about = record(entry.package);
      const name = text(about.name);
      const version = text(about.version);
      const ecosystem = text(about.ecosystem);
      if (!name || !version || !ecosystem) continue;
      const scores = new Map<string, number>();
      for (const group of list(entry.groups).map(record)) {
        const score = Number.parseFloat(text(group.max_severity));
        if (Number.isFinite(score)) for (const id of strings(group.ids)) scores.set(id, score);
      }
      for (const one of list(entry.vulnerabilities).map(record)) {
        const id = text(one.id);
        if (!id) continue;
        const fixed = new Set<string>();
        for (const affected of list(one.affected).map(record)) {
          if (text(record(affected.package).name).toLowerCase() !== name.toLowerCase()) continue;
          for (const range of list(affected.ranges).map(record)) {
            if (range.type === "GIT") continue;
            for (const event of list(range.events).map(record)) if (typeof event.fixed === "string") fixed.add(event.fixed);
          }
        }
        const specific = record(one.database_specific);
        const vector = list(one.severity)
          .map(record)
          .map((each) => text(each.score))
          .find((each) => each.startsWith("CVSS:"));
        report.vulnerabilities.push({
          file,
          ecosystem,
          name,
          version,
          id,
          aliases: strings(one.aliases),
          summary: text(one.summary),
          details: text(one.details),
          fixedVersions: [...fixed],
          severityWord: text(specific.severity).toUpperCase() || null,
          score: scores.get(id) ?? null,
          cvssVector: vector ?? null,
          cwe: strings(specific.cwe_ids)[0] ?? null,
          references: list(one.references)
            .map(record)
            .map((each) => text(each.url))
            .filter((each) => each.length > 0),
        });
      }
    }
  }
  return report;
}
