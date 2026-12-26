import { and, asc, eq, inArray, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingViews } from "@/db/queries";
import { accessRoutes, findings, scans, scanStepLogs, scanSteps, targets } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { sayCompared } from "@/lib/engine/diff";
import { locationText } from "@/lib/findings/view";
import { type ComparedRow, scanComparison } from "@/lib/scan/diff";
import { TOOLS } from "@/lib/scan/plan";
import { marksOfProject } from "@/lib/targets/labels";
import { describeScope } from "@/lib/targets/validate";
import packageJson from "@/package.json";
import { notTested } from "./not-tested";
import { buildScanReport, type ReportComparedRow, type ScanReport } from "./scan-report";

/** No report holds more findings than this. A scan that saw more says so in its not-tested section. */
export const MOST_FINDINGS = 20_000;

/** The rule of a request that the real-world floor held back (`lib/engine/access-sensitive.ts`). */
const HELD_RULE = "access:sensitive-route-held";

/** What the access step writes in its log about routes that its table does not hold. */
const LEFT_OUT = /left out|are not listed/;

const row = (one: ComparedRow): ReportComparedRow => ({ id: one.id, title: one.title, severity: one.severity, where: locationText(one.location), ...(one.why ? { why: one.why } : {}) });

/**
 * Everything the report of one scan says, read from the database. Null: there is no such scan, it is a
 * self-test or a retest, or it has not ended. Nothing is stored: a report is worked out when it is asked
 * for, so a status that a person changed since the scan is the status it shows.
 */
export async function loadScanReport(db: Db, clock: Clock, scanId: string): Promise<{ report: ScanReport; projectId: string } | null> {
  const [found] = await db.select({ scan: scans, targetName: targets.name }).from(scans).leftJoin(targets, eq(targets.id, scans.targetId)).where(eq(scans.id, scanId)).limit(1);
  if (!found || found.scan.kind !== "scan" || !found.scan.projectId) return null;
  const { scan } = found;
  if (scan.status === "queued" || scan.status === "running") return null;
  const projectId = found.scan.projectId;

  const [steps, views, access, compared] = await Promise.all([
    db.select({ id: scanSteps.id, tool: scanSteps.tool, identity: scanSteps.identity, title: scanSteps.title, status: scanSteps.status, summary: scanSteps.summary }).from(scanSteps).where(eq(scanSteps.scanId, scanId)).orderBy(asc(scanSteps.position)),
    findingViews(db, { projectId, scanId, limit: MOST_FINDINGS }),
    db.select({ route: accessRoutes.route, cells: accessRoutes.cells }).from(accessRoutes).where(eq(accessRoutes.scanId, scanId)).orderBy(asc(accessRoutes.route)),
    scanComparison(db, scanId),
  ]);
  const ids = views.map((one) => one.id);
  const accessSteps = steps.filter((step) => step.tool === "access").map((step) => step.id);
  const [more, reach, notes] = await Promise.all([
    ids.length === 0 ? [] : db.select({ id: findings.id, fingerprint: findings.fingerprint, cvssVector: findings.cvssVector }).from(findings).where(inArray(findings.id, ids)),
    ids.length === 0 ? new Map() : marksOfProject(db, projectId).then((all) => all.marks),
    accessSteps.length === 0 ? [] : db.select({ line: scanStepLogs.line }).from(scanStepLogs).where(and(eq(scanStepLogs.scanId, scanId), inArray(scanStepLogs.stepId, accessSteps), eq(scanStepLogs.stream, "system"), sql`${scanStepLogs.line} ~ ${LEFT_OUT.source}`)).orderBy(asc(scanStepLogs.id)).limit(20),
  ]);

  const identities = (scan.config.identities ?? []).map((one) => ({ label: one.label, role: one.role }));
  const held = views.filter((one) => one.evidence.some((e) => e.ruleId === HELD_RULE)).map((one) => locationText(one.location));
  const groups = notTested({
    kind: "scan",
    status: scan.status,
    profile: scan.profile,
    steps,
    summary: scan.summary,
    identities,
    activeSignedIn: scan.config.activeSignedIn === true,
    disposable: scan.targetSnapshot?.disposable !== undefined,
    approved: scan.config.approval !== undefined,
    uncontained: scan.config.approval?.uncontained === true,
    notInProfile: scan.profile ? TOOLS.filter((tool) => !tool.profiles.includes(scan.profile!)).map((tool) => tool.title("deep")) : [],
    access: access.map((one) => ({ route: one.route, cells: one.cells.map((cell) => ({ label: cell.label, outcome: cell.outcome, detail: cell.detail })) })),
    accessNotes: notes.map((one) => one.line),
    held,
    unverified: views.filter((one) => one.verification === "unverified").length,
    findings: views.length,
  });

  const report = buildScanReport({
    now: clock.now(),
    version: packageJson.version,
    scan,
    target: { name: found.targetName ?? "a removed target", baseUrl: scan.targetSnapshot?.baseUrl ?? "", scope: scan.targetSnapshot ? describeScope(scan.targetSnapshot.scope) : "" },
    identities,
    steps: steps.map(({ tool, identity, title, status, summary }) => ({ tool, identity, title, status, summary })),
    findings: views,
    more: new Map(more.map((one) => [one.id, { fingerprint: one.fingerprint, cvssVector: one.cvssVector }])),
    reach,
    comparison: compared?.before
      ? {
          before: { id: compared.before.id, queuedAt: compared.before.queuedAt.toISOString(), profile: compared.before.profile },
          sentence: sayCompared({ fresh: compared.fresh.length, back: compared.back.length, still: compared.still.length, gone: compared.gone.length, notLooked: compared.notLooked.length }),
          fresh: compared.fresh.map(row),
          back: compared.back.map(row),
          gone: compared.gone.map(row),
          notLooked: compared.notLooked.map(row),
          still: compared.still.length,
        }
      : null,
    notTested: groups,
  });
  return { report, projectId };
}
