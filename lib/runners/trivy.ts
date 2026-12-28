/**
 * Trivy over the source folder: known vulnerabilities in the packages that the lockfiles name, and the
 * configuration of Dockerfiles and infrastructure files.
 *
 * It reads the project and is given no network at all. The database of advisories is in a volume that
 * another container filled (see `trivyFetchCommand`), and that one is given nothing of the project. So
 * no name of a package, and no line of the source, leaves this computer.
 */

export const REPO_DIR = "/repo";
export const DB_DIR = "/db";
const CACHE = `${DB_DIR}/trivy`;

/** Folders that hold other people's code or what a build made. Their lockfiles are not the project's. */
export const SKIPPED_DIRS = ["node_modules", "vendor", ".git", ".next", "dist", "build", "out", "coverage", "test-results"];

/** The scan. The report is all of stdout. */
export function trivyCommand(): string[] {
  return [
    "fs",
    "--cache-dir",
    CACHE,
    // Nothing is fetched: not the database, not the checks, not a package's details.
    "--skip-db-update",
    "--skip-check-update",
    "--offline-scan",
    "--scanners",
    "vuln,misconfig",
    "--skip-dirs",
    SKIPPED_DIRS.map((one) => `**/${one}`).join(","),
    // Every package it read, so the step can say how many, and that a lockfile was understood at all.
    "--list-all-pkgs",
    "--format",
    "json",
    "--quiet",
    "--timeout",
    "9m",
    REPO_DIR,
  ];
}

/**
 * A container image, from an archive that was saved from Docker. No network and no registry. Java
 * archives need a second database that is not fetched, so they are passed over and the step says so.
 */
export function trivyImageCommand(archive: string): string[] {
  return ["image", "--cache-dir", CACHE, "--cache-backend", "memory", "--skip-db-update", "--skip-java-db-update", "--offline-scan", "--scanners", "vuln", "--skip-files", "**/*.jar,**/*.war,**/*.ear", "--list-all-pkgs", "--format", "json", "--quiet", "--timeout", "14m", "--input", archive];
}

/** Fetch the database into the volume. Trivy itself does nothing when the one there is still current. */
export function trivyFetchCommand(): string[] {
  return ["image", "--download-db-only", "--no-progress", "--cache-dir", CACHE];
}

/** Where Trivy writes when its database was made and fetched. */
export const TRIVY_METADATA = `${CACHE}/db/metadata.json`;

export interface TrivyVulnerability {
  /** The lockfile, relative to the source folder. */
  file: string;
  /** `npm`, `composer`, `pip`, ... as Trivy names it. */
  type: string;
  id: string;
  name: string;
  version: string;
  fixedVersion: string | null;
  severity: string;
  /** Who gave the severity: `nvd`, `ghsa`, ... */
  severitySource: string | null;
  title: string;
  description: string;
  cwe: string | null;
  cvssVector: string | null;
  url: string | null;
  references: string[];
}

export interface TrivyMisconfiguration {
  file: string;
  /** `dockerfile`, `kubernetes`, `terraform`, ... */
  type: string;
  id: string;
  title: string;
  description: string;
  message: string;
  resolution: string;
  severity: string;
  url: string | null;
  references: string[];
  startLine: number | null;
  /** The lines Trivy points at, as they are in the file. */
  lines: { number: number; content: string; cause: boolean }[];
}

export interface TrivyReport {
  version: string | null;
  /** Every file Trivy read packages from, with how many it found there. */
  files: { file: string; type: string; packages: number | null }[];
  vulnerabilities: TrivyVulnerability[];
  misconfigurations: TrivyMisconfiguration[];
}

const text = (value: unknown): string => (typeof value === "string" ? value : "");
const textOrNull = (value: unknown): string | null => (typeof value === "string" && value.length > 0 ? value : null);
const list = (value: unknown): unknown[] => (Array.isArray(value) ? value : []);
const record = (value: unknown): Record<string, unknown> => (value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {});
const strings = (value: unknown): string[] => list(value).filter((one): one is string => typeof one === "string");

/** The vector of the source that gave the severity, else of the first source that has one. Never worked out here. */
function vectorOf(cvss: unknown, source: string | null): string | null {
  const all = record(cvss);
  const of = (name: string) => {
    const one = record(all[name]);
    return textOrNull(one.V40Vector) ?? textOrNull(one.V3Vector);
  };
  if (source && of(source)) return of(source);
  for (const name of Object.keys(all).sort()) {
    const found = of(name);
    if (found) return found;
  }
  return null;
}

/** Parse Trivy's JSON report. Null when it is not one. */
export function parseTrivyOutput(stdout: string): TrivyReport | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(stdout);
  } catch {
    return null;
  }
  const root = record(parsed);
  if (root.SchemaVersion !== 2) return null;
  const report: TrivyReport = { version: textOrNull(record(root.Trivy).Version), files: [], vulnerabilities: [], misconfigurations: [] };
  for (const raw of list(root.Results)) {
    const result = record(raw);
    const file = text(result.Target);
    const type = text(result.Type);
    if (!file) continue;
    if (result.Class === "lang-pkgs" || result.Class === "os-pkgs") report.files.push({ file, type, packages: Array.isArray(result.Packages) ? result.Packages.length : null });
    for (const rawOne of list(result.Vulnerabilities)) {
      const one = record(rawOne);
      const id = text(one.VulnerabilityID);
      const name = text(one.PkgName);
      const version = text(one.InstalledVersion);
      if (!id || !name || !version) continue;
      const severitySource = textOrNull(one.SeveritySource);
      report.vulnerabilities.push({
        file,
        type,
        id,
        name,
        version,
        fixedVersion: textOrNull(one.FixedVersion),
        severity: text(one.Severity).toUpperCase() || "UNKNOWN",
        severitySource,
        title: text(one.Title),
        description: text(one.Description),
        cwe: strings(one.CweIDs)[0] ?? null,
        cvssVector: vectorOf(one.CVSS, severitySource),
        url: textOrNull(one.PrimaryURL),
        references: strings(one.References),
      });
    }
    for (const rawOne of list(result.Misconfigurations)) {
      const one = record(rawOne);
      const id = text(one.ID);
      if (!id || one.Status !== "FAIL") continue;
      const cause = record(one.CauseMetadata);
      const lines = list(record(cause.Code).Lines)
        .map(record)
        .filter((line) => typeof line.Number === "number" && typeof line.Content === "string")
        .map((line) => ({ number: line.Number as number, content: line.Content as string, cause: line.IsCause === true }));
      report.misconfigurations.push({
        file,
        type,
        id,
        title: text(one.Title),
        description: text(one.Description),
        message: text(one.Message),
        resolution: text(one.Resolution),
        severity: text(one.Severity).toUpperCase() || "UNKNOWN",
        url: textOrNull(one.PrimaryURL),
        references: strings(one.References),
        startLine: typeof cause.StartLine === "number" && cause.StartLine > 0 ? cause.StartLine : null,
        lines,
      });
    }
  }
  return report;
}

/** When the database in the volume was made and fetched. Null: there is none, or its note cannot be read. */
export function parseTrivyMetadata(textOf: string): { updatedAt: string; downloadedAt: string } | null {
  try {
    const one = record(JSON.parse(textOf));
    const updatedAt = textOrNull(one.UpdatedAt);
    const downloadedAt = textOrNull(one.DownloadedAt);
    if (!updatedAt || !downloadedAt || Number.isNaN(Date.parse(updatedAt)) || Number.isNaN(Date.parse(downloadedAt))) return null;
    return { updatedAt, downloadedAt };
  } catch {
    return null;
  }
}
