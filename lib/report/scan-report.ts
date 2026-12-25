import type { ImageRecord, ScanSummary } from "@/db/schema";
import { markWords, type ReachMark } from "@/lib/engine/impact";
import { type Category, type Confidence, type Evidence, type FindingLocation, type FindingStatus, type Profile, type ScanKind, type ScanStatus, SEVERITIES, type Severity, type StepStatus, type Verification } from "@/lib/engine/types";
import { type FindingView, locationText } from "@/lib/findings/view";
import type { NotTestedGroup } from "./not-tested";

/**
 * The report of one scan (ROADMAP.md, Phase 9), as one plain object. The page that prints, the JSON
 * file, the SARIF file and the CSV file are all written from it, so they cannot say different things.
 * Pure: `buildScanReport` is given what was read from the database and the time.
 */

export const REPORT_SCHEMA = "qaphela.scan-report/1";

export interface ReportEvidence {
  tool: string;
  ruleId: string;
  /** The label of the identity that saw it. Null: nobody was signed in. */
  identity: string | null;
  evidence: Evidence;
}

export interface ReportFinding {
  id: string;
  /** The stable identity of the finding on its target. The same weakness has the same one in every scan. */
  fingerprint: string;
  title: string;
  severity: Severity;
  severityReasons: string[];
  category: Category;
  cwe: string | null;
  /** Only where a tool or an advisory supplied it. */
  cvssVector: string | null;
  confidence: Confidence;
  verification: Verification;
  status: FindingStatus;
  /** True when this scan is the first that saw it. */
  isNew: boolean;
  location: FindingLocation;
  where: string;
  description: string;
  remediation: string;
  references: string[];
  tools: string[];
  /** The routes a person labelled that it is at or leads to, in words. */
  reaches: string[];
  /** Its entry in CISA's catalogue of known exploited vulnerabilities, by its CVE. Null: not in it, or not looked up. */
  knownExploited: string | null;
  evidence: ReportEvidence[];
}

export interface ReportComparedRow {
  id: string;
  title: string;
  severity: Severity;
  where: string;
  why?: string;
}

export interface ReportComparison {
  before: { id: string; queuedAt: string; profile: string | null };
  sentence: string;
  fresh: ReportComparedRow[];
  back: ReportComparedRow[];
  gone: ReportComparedRow[];
  notLooked: ReportComparedRow[];
  /** Only a count: they are the findings of the report that are not new. */
  still: number;
}

export interface ScanReport {
  schema: typeof REPORT_SCHEMA;
  generatedAt: string;
  generator: { name: "Qaphela"; version: string };
  scan: { id: string; kind: ScanKind; status: ScanStatus; profile: Profile | null; queuedAt: string; startedAt: string | null; finishedAt: string | null; error: string | null };
  target: { name: string; baseUrl: string; scope: string };
  identities: { label: string; role: string }[];
  images: { key: string; ref: string; id: string | null }[];
  steps: { tool: string; identity: string | null; title: string; status: StepStatus; summary: string | null }[];
  /** Findings of this scan at each severity, as the list below holds them. */
  counts: Record<Severity, number>;
  totals: { findings: number; fresh: number; observations: number | null; urls: number | null; requestsAllowed: number | null; requestsRefused: number | null };
  findings: ReportFinding[];
  /** Null: the target has no earlier scan to compare with. */
  comparison: ReportComparison | null;
  notTested: NotTestedGroup[];
}

export interface ScanReportInput {
  now: Date;
  version: string;
  scan: { id: string; kind: ScanKind; status: ScanStatus; profile: Profile | null; queuedAt: Date; startedAt: Date | null; finishedAt: Date | null; error: string | null; imageSet: ImageRecord[]; summary: ScanSummary | null };
  target: { name: string; baseUrl: string; scope: string };
  identities: { label: string; role: string }[];
  steps: ScanReport["steps"];
  findings: FindingView[];
  /** What the list does not carry, by the id of the finding. */
  more: Map<string, { fingerprint: string; cvssVector: string | null }>;
  reach: Map<string, ReachMark[]>;
  comparison: ReportComparison | null;
  notTested: NotTestedGroup[];
}

const iso = (date: Date | null) => (date ? date.toISOString() : null);

export function buildScanReport(input: ScanReportInput): ScanReport {
  const { scan } = input;
  const findings = input.findings.map((one): ReportFinding => ({
    id: one.id,
    fingerprint: input.more.get(one.id)?.fingerprint ?? one.id,
    title: one.title,
    severity: one.severity,
    severityReasons: one.severityReasons,
    category: one.category,
    cwe: one.cwe,
    cvssVector: input.more.get(one.id)?.cvssVector ?? null,
    confidence: one.confidence,
    verification: one.verification,
    status: one.status,
    isNew: one.isNew === true,
    location: one.location,
    where: locationText(one.location),
    description: one.description,
    remediation: one.remediation,
    references: one.references,
    tools: [...new Set([...one.evidence.map((e) => e.tool), ...one.alsoReportedBy])].sort(),
    reaches: (input.reach.get(one.id) ?? []).map((mark) => markWords(mark).long),
    knownExploited: one.knownExploited?.cve ?? null,
    evidence: one.evidence,
  }));
  const counts = Object.fromEntries(SEVERITIES.map((severity) => [severity, findings.filter((one) => one.severity === severity).length])) as Record<Severity, number>;
  const egress = scan.summary?.egress;
  return {
    schema: REPORT_SCHEMA,
    generatedAt: input.now.toISOString(),
    generator: { name: "Qaphela", version: input.version },
    scan: { id: scan.id, kind: scan.kind, status: scan.status, profile: scan.profile, queuedAt: scan.queuedAt.toISOString(), startedAt: iso(scan.startedAt), finishedAt: iso(scan.finishedAt), error: scan.error },
    target: input.target,
    identities: input.identities,
    images: scan.imageSet.map((image) => ({ key: image.key, ref: image.ref, id: image.id })),
    steps: input.steps,
    counts,
    totals: { findings: findings.length, fresh: findings.filter((one) => one.isNew).length, observations: scan.summary?.observations ?? null, urls: scan.summary?.urls ?? null, requestsAllowed: egress?.allowed ?? null, requestsRefused: egress?.refused ?? null },
    findings,
    comparison: input.comparison,
    notTested: input.notTested,
  };
}

/** The evidence as plain text, as the page of a finding shows it. */
export function evidenceText(evidence: Evidence): string {
  switch (evidence.kind) {
    case "http":
      return `${evidence.request}\n\n${evidence.response}`;
    case "code":
      return evidence.snippet;
    case "package":
      return `${evidence.name}@${evidence.version}${evidence.fixedVersion ? ` (fixed in ${evidence.fixedVersion})` : ""}${evidence.advisory ? ` ${evidence.advisory}` : ""}`;
    case "text":
      return evidence.text;
  }
}

/** The name of a file to save, without anything a target could have put there: `qaphela-scan-b1ac0a65.sarif`. */
export const fileName = (report: Pick<ScanReport, "scan">, extension: string) => `qaphela-scan-${report.scan.id.slice(0, 8)}.${extension}`;
