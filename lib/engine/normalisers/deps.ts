import type { OsvReport, OsvVulnerability } from "@/lib/runners/osv-scanner";
import type { TrivyMisconfiguration, TrivyReport, TrivyVulnerability } from "@/lib/runners/trivy";
import { fingerprint, normalisePath } from "../fingerprint";
import { cvesIn } from "../kev";
import { redactSecrets } from "../redact";
import { type ObservationDraft, SEVERITIES, type Severity } from "../types";

/**
 * What Trivy and OSV-Scanner say about the packages of the source, as observations. Pure: no clock,
 * no database, no network.
 *
 * One finding is one advisory for one package, whichever lockfile names it and whichever of the two
 * tools saw it. For that the two must agree on three words:
 *   - the ecosystem, as OSV names it (`npm`, `Packagist`, `PyPI`)
 *   - the package name, in lower case
 *   - the advisory, by its CVE number where it has one, else its GHSA id, else the tool's own id
 *
 * Severity is the tool's or the advisory's, never worked out here. Where an advisory gives only a
 * CVSS score, the score is put into words by the scale of the CVSS specification (FIRST, CVSS v3.1,
 * section 5: 0.1 to 3.9 Low, 4.0 to 6.9 Medium, 7.0 to 8.9 High, 9.0 to 10.0 Critical).
 */

/** Trivy's word for where a package came from, to OSV's name of the ecosystem. */
const ECOSYSTEM_OF: Record<string, string> = {
  npm: "npm",
  yarn: "npm",
  pnpm: "npm",
  bun: "npm",
  "node-pkg": "npm",
  composer: "Packagist",
  "composer-vendor": "Packagist",
  pip: "PyPI",
  pipenv: "PyPI",
  poetry: "PyPI",
  uv: "PyPI",
  "python-pkg": "PyPI",
  gomod: "Go",
  gobinary: "Go",
  bundler: "RubyGems",
  gemspec: "RubyGems",
  cargo: "crates.io",
  "rust-binary": "crates.io",
  pom: "Maven",
  gradle: "Maven",
  jar: "Maven",
  sbt: "Maven",
  nuget: "NuGet",
  "dotnet-core": "NuGet",
  "packages-props": "NuGet",
  pub: "Pub",
  hex: "Hex",
  swift: "SwiftURL",
  cocoapods: "CocoaPods",
  conan: "ConanCenter",
};

export function ecosystemOf(trivyType: string): string {
  return ECOSYSTEM_OF[trivyType] ?? trivyType;
}

/** The name both tools give one advisory: its lowest CVE number, else its lowest GHSA id, else the first id. */
export function advisoryOf(ids: string[]): string {
  const all = [...new Set(ids.map((one) => one.trim().toUpperCase()).filter((one) => one.length > 0))];
  const number = (one: string) => one.split("-").map((part) => part.padStart(12, "0")).join("-");
  const cve = all.filter((one) => /^CVE-\d{4}-\d+$/.test(one)).sort((a, b) => number(a).localeCompare(number(b)));
  if (cve[0]) return cve[0];
  const ghsa = all.filter((one) => one.startsWith("GHSA-")).sort();
  return ghsa[0] ?? all[0] ?? "";
}

const WORDS: Record<string, Severity> = { CRITICAL: "critical", HIGH: "high", MEDIUM: "medium", MODERATE: "medium", LOW: "low" };

/** A CVSS score in words, by the scale of the specification. Null for 0 and for what is no score. */
export function severityOfScore(score: number | null): Severity | null {
  if (score === null || !Number.isFinite(score) || score <= 0 || score > 10) return null;
  if (score >= 9) return "critical";
  if (score >= 7) return "high";
  if (score >= 4) return "medium";
  return "low";
}

const NO_SEVERITY = "The advisory gives no severity, so it is recorded as Low. Read the advisory before deciding.";

/** The parts of a version that are numbers: `v4.17.20` is [4, 17, 20]. Null when it does not start with a number. */
function numbers(version: string): number[] | null {
  const found = /^v?(\d+(?:\.\d+)*)/.exec(version.trim())?.[1];
  return found ? found.split(".").map(Number) : null;
}

function compare(a: number[], b: number[]): number {
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    const difference = (a[i] ?? 0) - (b[i] ?? 0);
    if (difference !== 0) return difference;
  }
  return 0;
}

/**
 * Of the versions an advisory lists as fixed, those above the installed one, lowest first. An advisory
 * lists one for each release line, and the ones below the installed version are of no use to the reader.
 * Where a version cannot be compared, all are kept as they are.
 */
export function fixedAbove(installed: string, fixed: string[]): string[] {
  const all = [...new Set(fixed.map((one) => one.trim()).filter((one) => one.length > 0))];
  const own = numbers(installed);
  if (!own || all.some((one) => !numbers(one))) return all;
  return all.filter((one) => compare(numbers(one) as number[], own) > 0).sort((a, b) => compare(numbers(a) as number[], numbers(b) as number[]));
}

const MOST_FIXES = 6;

function sayFix(name: string, installed: string, fixed: string[]): { remediation: string; fixedVersion?: string } {
  const above = fixedAbove(installed, fixed);
  if (above.length === 0) return { remediation: `No version of ${name} with a fix is listed above ${installed}. Read the advisory: the package may have to be replaced, or the flaw may not apply to how it is used.` };
  const shown = above.slice(0, MOST_FIXES).join(", ") + (above.length > MOST_FIXES ? `, and ${above.length - MOST_FIXES} more` : "");
  if (above.length === 1) return { remediation: `Update ${name} from ${installed} to ${above[0]} or later, and run the application's tests.`, fixedVersion: shown };
  return { remediation: `Update ${name} from ${installed}. The fix is in ${shown}: one for each release line. Take the one of your line or a later one, and run the application's tests.`, fixedVersion: shown };
}

const cut = (text: string, most: number) => (text.length > most ? `${text.slice(0, most).trimEnd()} ...` : text);
const MOST_REFERENCES = 8;

interface Seen {
  tool: string;
  toolId: string;
  ids: string[];
  ecosystem: string;
  name: string;
  version: string;
  file: string;
  fixed: string[];
  severity: Severity | null;
  toolSeverity: string | null;
  reason: string;
  summary: string;
  details: string;
  cwe: string | null;
  cvssVector: string | null;
  references: string[];
}

function draftOf(seen: Seen, files: string[]): ObservationDraft {
  const advisory = advisoryOf(seen.ids);
  const fix = sayFix(seen.name, seen.version, seen.fixed);
  const where = files.length === 1 ? `Named in ${files[0]}.` : `Named in ${files.length} lockfiles: ${files.join(", ")}.`;
  const also = [...new Set(seen.ids.map((one) => one.toUpperCase()))].filter((one) => one !== advisory);
  return {
    tool: seen.tool,
    ruleId: `${seen.tool}:${seen.toolId}`,
    toolSeverity: seen.toolSeverity,
    fingerprint: fingerprint({ kind: "package", category: "deps", ecosystem: seen.ecosystem, name: seen.name, advisoryId: advisory }),
    title: `${seen.name}: ${advisory}`,
    category: "deps",
    cwe: seen.cwe,
    severity: seen.severity ?? "low",
    severityReasons: [seen.reason, ...(seen.severity ? [] : [NO_SEVERITY]), "Whether the application uses the part of the package that has the flaw is not known."],
    confidence: "high",
    location: { kind: "package", value: seen.name, ecosystem: seen.ecosystem },
    description: [
      redactSecrets(cut(seen.summary || seen.details || `${advisory} affects ${seen.name} ${seen.version}.`, 400)),
      seen.summary && seen.details && seen.details !== seen.summary ? redactSecrets(cut(seen.details, 1500)) : "",
      `${seen.name} ${seen.version} is installed. ${where}${also.length > 0 ? ` Also known as ${also.slice(0, 6).join(", ")}.` : ""}`,
    ]
      .filter((one) => one.length > 0)
      .join("\n\n"),
    remediation: fix.remediation,
    references: [...new Set(seen.references)].slice(0, MOST_REFERENCES),
    ...(seen.cvssVector ? { cvssVector: seen.cvssVector } : {}),
    evidence: { kind: "package", name: seen.name, version: seen.version, ...(fix.fixedVersion ? { fixedVersion: fix.fixedVersion } : {}), advisory },
    cves: cvesIn(seen.ids),
  };
}

/** One draft for each package and advisory, with every lockfile that names it. */
function collect(all: Seen[]): ObservationDraft[] {
  const groups = new Map<string, Seen[]>();
  for (const one of all) {
    const key = `${one.ecosystem.toLowerCase()} ${one.name.toLowerCase()} ${advisoryOf(one.ids)}`;
    groups.set(key, [...(groups.get(key) ?? []), one]);
  }
  return [...groups.values()].map((group) => {
    const first = group[0] as Seen;
    const merged: Seen = { ...first, ids: group.flatMap((one) => one.ids), fixed: group.flatMap((one) => one.fixed), references: group.flatMap((one) => one.references) };
    return draftOf(merged, [...new Set(group.map((one) => one.file))].sort());
  });
}

function ofTrivy(one: TrivyVulnerability): Seen {
  const severity = WORDS[one.severity] ?? null;
  return {
    tool: "trivy",
    toolId: one.id,
    ids: [one.id],
    ecosystem: ecosystemOf(one.type),
    name: one.name,
    version: one.version,
    file: normalisePath(one.file),
    fixed: (one.fixedVersion ?? "").split(","),
    severity,
    toolSeverity: one.severity,
    reason: severity ? `Trivy rates it ${one.severity}${one.severitySource ? `, from ${one.severitySource}` : ""}.` : "Trivy has no severity for it.",
    summary: one.title,
    details: one.description,
    cwe: one.cwe,
    cvssVector: one.cvssVector,
    references: [...(one.url ? [one.url] : []), ...one.references],
  };
}

function ofOsv(one: OsvVulnerability): Seen {
  const word = one.severityWord ? (WORDS[one.severityWord] ?? null) : null;
  const scored = severityOfScore(one.score);
  const severity = word ?? scored;
  return {
    tool: "osv-scanner",
    toolId: one.id,
    ids: [one.id, ...one.aliases],
    ecosystem: one.ecosystem,
    name: one.name,
    version: one.version,
    file: normalisePath(one.file),
    fixed: one.fixedVersions,
    severity,
    toolSeverity: one.severityWord ?? (one.score === null ? null : String(one.score)),
    reason: word ? `The advisory ${one.id} rates it ${one.severityWord}.` : scored ? `The advisory ${one.id} has a CVSS score of ${one.score}, which the CVSS scale calls ${scored}.` : `The advisory ${one.id} has no severity.`,
    summary: one.summary,
    details: one.details,
    cwe: one.cwe,
    cvssVector: one.cvssVector,
    references: [`https://osv.dev/vulnerability/${one.id}`, ...one.references],
  };
}

export function normaliseTrivyPackages(report: TrivyReport): ObservationDraft[] {
  return collect(report.vulnerabilities.map(ofTrivy));
}

/** The name of an image without its tag or digest. */
export const repositoryOf = (image: string): string => image.replace(/@.*$/, "").replace(/:[^:/]*$/, "");

/**
 * The packages of a container image. A finding of an image is its own: the same advisory in the source
 * is repaired in a lockfile, and here by building the image again. The image is told by its name
 * without the tag or digest, so a rebuilt image keeps its findings.
 */
export function normaliseImagePackages(report: TrivyReport, image: string): ObservationDraft[] {
  const repository = repositoryOf(image);
  return collect(report.vulnerabilities.map(ofTrivy)).map((draft) => {
    const location = draft.location.kind === "package" ? draft.location : { kind: "package" as const, value: draft.title, ecosystem: "" };
    const advisory = draft.title.slice(draft.title.lastIndexOf(": ") + 2);
    return {
      ...draft,
      tool: "trivy-image",
      location: { ...location, image: repository },
      ruleId: draft.ruleId.replace(/^trivy:/, "trivy-image:"),
      fingerprint: fingerprint({ kind: "package", category: "deps", ecosystem: `image ${repository} ${location.ecosystem}`, name: location.value, advisoryId: advisory }),
      title: `${draft.title} in the image ${repository}`,
      description: `${draft.description}\n\nIt is in the container image ${image}.`,
      remediation: `${draft.remediation} In a container image that means: update the base image or the package in the Dockerfile, and build the image again.`,
    };
  });
}

export function normaliseOsv(report: OsvReport): ObservationDraft[] {
  return collect(report.vulnerabilities.map(ofOsv));
}

/** What an earlier tool of the same scan said about a finding, by fingerprint. */
export type Rated = Map<string, { severity: Severity; reason: string }>;

export function ratedBy(drafts: ObservationDraft[]): Rated {
  return new Map(drafts.map((one) => [one.fingerprint, { severity: one.severity, reason: one.severityReasons[0] ?? "" }]));
}

/**
 * Two tools, one finding, two severities: the higher one is shown, with what each said. A finding
 * shows what its last observation says, so without this the tool that runs last would decide, and
 * could lower what the other one rated high.
 */
export function withHigher(drafts: ObservationDraft[], earlier: Rated): ObservationDraft[] {
  return drafts.map((draft) => {
    const other = earlier.get(draft.fingerprint);
    if (!other || other.severity === draft.severity) return draft;
    const higher = SEVERITIES.indexOf(other.severity) > SEVERITIES.indexOf(draft.severity) ? other.severity : draft.severity;
    return { ...draft, severity: higher, severityReasons: [other.reason, ...draft.severityReasons, "The two do not agree. The higher one is shown."] };
  });
}

const MOST_LINES = 12;

function ofMisconfiguration(one: TrivyMisconfiguration): ObservationDraft {
  const path = normalisePath(one.file);
  const severity = WORDS[one.severity] ?? null;
  const lines = one.lines.slice(0, MOST_LINES);
  const flagged = lines.find((line) => line.cause)?.number ?? one.startLine ?? undefined;
  // The identity is the rule and the lines it points at, or the rule alone for something that is missing from the file.
  const code = lines.filter((line) => line.cause).map((line) => line.content).join("\n") || one.id;
  const snippet = redactSecrets(lines.map((line) => line.content).join("\n")) || one.message || one.title;
  return {
    tool: "trivy",
    ruleId: `trivy:${one.id}`,
    toolSeverity: one.severity,
    fingerprint: fingerprint({ kind: "file", category: "config", ruleFamily: `trivy:${one.id}`, path, code }),
    title: one.title || one.id,
    category: "config",
    cwe: null,
    severity: severity ?? "low",
    severityReasons: [severity ? `Trivy's check ${one.id} rates it ${one.severity}.` : `Trivy's check ${one.id} gives no severity, so it is recorded as Low.`, "It is about a file of the source. Whether the running target is built from that file is not known."],
    confidence: "high",
    location: { kind: "file", value: path, ...(one.startLine ? { line: one.startLine } : {}) },
    description: redactSecrets([one.description, one.message].filter((each) => each.length > 0).join("\n\n")),
    remediation: one.resolution || "Read the check's page for what to change.",
    references: [...new Set([...(one.url ? [one.url] : []), ...one.references])].slice(0, MOST_REFERENCES),
    evidence: { kind: "code", path, startLine: lines[0]?.number ?? one.startLine ?? 1, snippet, ...(flagged ? { flaggedLine: flagged } : {}) },
  };
}

export function normaliseTrivyConfig(report: TrivyReport): ObservationDraft[] {
  const seen = new Set<string>();
  const drafts: ObservationDraft[] = [];
  for (const one of report.misconfigurations) {
    const draft = ofMisconfiguration(one);
    if (seen.has(draft.fingerprint)) continue;
    seen.add(draft.fingerprint);
    drafts.push(draft);
  }
  return drafts;
}
