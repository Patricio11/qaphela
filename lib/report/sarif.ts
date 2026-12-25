import type { Severity } from "@/lib/engine/types";
import { evidenceText, type ReportFinding, type ScanReport } from "./scan-report";

/**
 * The findings of a scan as SARIF 2.1.0 (OASIS), the format that code hosts and editors read.
 * Pure. Three things to know:
 *   - A severity is given as SARIF's `level` and, in words, in `properties`. No number is made up for
 *     it: a CVSS vector is there only where a tool or an advisory supplied one.
 *   - A finding that a person marked as a false positive or as accepted is a result with a
 *     suppression, not a result that is left out.
 *   - What the scan did not test is in the run too, as notifications of the invocation, so a reader of
 *     the file alone is not told that the rest is fine.
 */

export const SARIF_VERSION = "2.1.0";
export const SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json";

const LEVEL: Record<Severity, "error" | "warning" | "note"> = { critical: "error", high: "error", medium: "warning", low: "note", info: "note" };

/** One rule for every tool rule that reported something: `zap/10038`. */
const ruleKey = (finding: ReportFinding): string => {
  const [first] = finding.evidence;
  return first ? `${first.tool}/${first.ruleId}` : `qaphela/${finding.category}`;
};

/** A path of the source as a relative URI: forward slashes, and nothing that climbs out of the folder. */
const sourceUri = (path: string) => path.replace(/\\/g, "/").replace(/^(\.\.?\/)+/, "").replace(/^\/+/, "").split("/").map(encodeURIComponent).join("/");

function locationsOf(finding: ReportFinding): Record<string, unknown>[] {
  const { location } = finding;
  switch (location.kind) {
    case "file":
      return [{ physicalLocation: { artifactLocation: { uri: sourceUri(location.value), uriBaseId: "SRCROOT" }, ...(location.line ? { region: { startLine: location.line } } : {}) } }];
    case "url":
      return [{ physicalLocation: { artifactLocation: { uri: location.value } }, logicalLocations: [{ name: `${location.method ?? "GET"} ${location.value}${location.param ? ` [${location.param}]` : ""}`, kind: "resource" }] }];
    case "package":
      return [{ logicalLocations: [{ name: location.value, kind: "package", ...(location.ecosystem ? { fullyQualifiedName: `${location.ecosystem}/${location.value}` } : {}) }] }];
    case "host":
      return [{ logicalLocations: [{ name: finding.where, kind: "resource" }] }];
  }
}

/** Evidence is cut in a result: the whole of it is in the JSON export and on the page of the finding. */
const EVIDENCE_MAX = 4000;

export function toSarif(report: ScanReport): Record<string, unknown> {
  const rules = new Map<string, Record<string, unknown>>();
  for (const finding of report.findings) {
    const id = ruleKey(finding);
    if (rules.has(id)) continue;
    rules.set(id, {
      id,
      name: id,
      shortDescription: { text: finding.title },
      fullDescription: { text: finding.description },
      help: { text: finding.remediation },
      ...(finding.references[0] ? { helpUri: finding.references[0] } : {}),
      defaultConfiguration: { level: LEVEL[finding.severity] },
      properties: { category: finding.category, tags: ["security", finding.category, ...(finding.cwe ? [`external/cwe/${finding.cwe.toLowerCase()}`] : [])] },
    });
  }
  const results = report.findings.map((finding) => {
    const [first] = finding.evidence;
    const proof = first ? evidenceText(first.evidence) : "";
    const suppressed = finding.status === "false_positive" || finding.status === "accepted";
    return {
      ruleId: ruleKey(finding),
      level: LEVEL[finding.severity],
      kind: "fail",
      message: { text: `${finding.title}. ${finding.description}` },
      locations: locationsOf(finding),
      partialFingerprints: { "qaphela/v1": finding.fingerprint },
      baselineState: finding.isNew ? "new" : "unchanged",
      ...(suppressed ? { suppressions: [{ kind: "external", status: "accepted", justification: finding.status === "false_positive" ? "Marked as a false positive by a person in Qaphela." : "Accepted as a risk by a person in Qaphela." }] } : {}),
      properties: {
        id: finding.id,
        severity: finding.severity,
        severityReasons: finding.severityReasons,
        confidence: finding.confidence,
        verification: finding.verification,
        status: finding.status,
        tools: finding.tools,
        ...(finding.cwe ? { cwe: finding.cwe } : {}),
        ...(finding.cvssVector ? { cvssVector: finding.cvssVector } : {}),
        ...(finding.knownExploited ? { knownExploited: finding.knownExploited } : {}),
        ...(finding.reaches.length > 0 ? { reaches: finding.reaches } : {}),
        ...(proof ? { evidence: proof.length > EVIDENCE_MAX ? `${proof.slice(0, EVIDENCE_MAX)}\n[cut]` : proof } : {}),
      },
    };
  });
  return {
    $schema: SARIF_SCHEMA,
    version: SARIF_VERSION,
    runs: [
      {
        tool: { driver: { name: report.generator.name, semanticVersion: report.generator.version, rules: [...rules.values()] } },
        automationDetails: { id: `scan/${report.scan.id}` },
        originalUriBaseIds: { SRCROOT: { description: { text: "The source folder of the project, as it was mounted for the scan." } } },
        invocations: [
          {
            executionSuccessful: report.scan.status === "done",
            ...(report.scan.startedAt ? { startTimeUtc: report.scan.startedAt } : {}),
            ...(report.scan.finishedAt ? { endTimeUtc: report.scan.finishedAt } : {}),
            toolExecutionNotifications: report.notTested.map((group) => ({
              descriptor: { id: `not-tested/${group.id.replace(/-\d+$/, "")}` },
              level: "note",
              message: { text: `Not tested: ${group.title}${group.count !== null ? ` (${group.count})` : ""}. ${group.why}${group.items.length > 0 ? ` The first: ${group.items.join("; ")}.` : ""}${group.more > 0 ? ` And ${group.more} more.` : ""}` },
            })),
          },
        ],
        properties: { target: report.target.baseUrl, scope: report.target.scope, profile: report.scan.profile, identities: report.identities.map((one) => one.label), images: report.images.map((image) => image.ref) },
        results,
      },
    ],
  };
}
