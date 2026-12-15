import { and, asc, count, desc, eq, gt, inArray, sql } from "drizzle-orm";
import { SEVERITIES, type Severity } from "@/lib/engine/types";
import type { FindingView } from "@/lib/findings/view";
import type { Db } from "./client";
import { findings, observations, projects, scans, scanStepLogs, scanSteps, targets } from "./schema";

/** Statuses that still need someone's attention. Suppressed and fixed findings are not "open". */
const OPEN_STATUSES = ["new", "triaged", "confirmed"] as const;

const emptyCounts = () => Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;

/** Open findings by severity for a project, or zeroes when there is no project yet. */
export async function openSeverityCounts(db: Db, projectId: string | null): Promise<Record<Severity, number>> {
  const counts = emptyCounts();
  if (!projectId) return counts;
  const rows = await db
    .select({ severity: findings.severity, n: count() })
    .from(findings)
    .where(and(eq(findings.projectId, projectId), inArray(findings.status, [...OPEN_STATUSES])))
    .groupBy(findings.severity);
  for (const row of rows) counts[row.severity] = row.n;
  return counts;
}

export async function projectCounts(db: Db, projectId: string): Promise<{ targets: number; scans: number }> {
  const [[t], [s]] = await Promise.all([
    db.select({ n: count() }).from(targets).where(eq(targets.projectId, projectId)),
    db.select({ n: count() }).from(scans).where(and(eq(scans.projectId, projectId), eq(scans.kind, "scan"))),
  ]);
  return { targets: t?.n ?? 0, scans: s?.n ?? 0 };
}

export function listProjects(db: Db) {
  return db
    .select({
      id: projects.id,
      name: projects.name,
      stack: projects.stack,
      repoPath: projects.repoPath,
      targets: sql<number>`(select count(*)::int from ${targets} where ${targets.projectId} = ${projects.id})`,
    })
    .from(projects)
    .orderBy(asc(projects.createdAt));
}

/** A project's targets, each with its most recent scan and its open findings by severity. */
export async function listTargets(db: Db, projectId: string) {
  const rows = await db.select().from(targets).where(eq(targets.projectId, projectId)).orderBy(asc(targets.createdAt));
  if (rows.length === 0) return [];
  const ids = rows.map((t) => t.id);
  const [lastScans, severityRows] = await Promise.all([
    db
      .selectDistinctOn([scans.targetId], { targetId: scans.targetId, id: scans.id, status: scans.status, queuedAt: scans.queuedAt })
      .from(scans)
      .where(inArray(scans.targetId, ids))
      .orderBy(scans.targetId, desc(scans.queuedAt)),
    db
      .select({ targetId: findings.targetId, severity: findings.severity, n: count() })
      .from(findings)
      .where(and(inArray(findings.targetId, ids), inArray(findings.status, [...OPEN_STATUSES])))
      .groupBy(findings.targetId, findings.severity),
  ]);
  return rows.map((target) => {
    const open = emptyCounts();
    for (const row of severityRows) if (row.targetId === target.id) open[row.severity] = row.n;
    return { ...target, lastScan: lastScans.find((s) => s.targetId === target.id) ?? null, open };
  });
}

export function listScans(db: Db, projectId: string, limit = 100) {
  return db
    .select({
      id: scans.id,
      status: scans.status,
      profile: scans.profile,
      queuedAt: scans.queuedAt,
      startedAt: scans.startedAt,
      finishedAt: scans.finishedAt,
      summary: scans.summary,
      targetName: targets.name,
      baseUrl: targets.baseUrl,
    })
    .from(scans)
    .innerJoin(targets, eq(targets.id, scans.targetId))
    .where(and(eq(scans.projectId, projectId), eq(scans.kind, "scan")))
    .orderBy(desc(scans.queuedAt))
    .limit(limit);
}

export async function scanWithTarget(db: Db, scanId: string) {
  const [row] = await db
    .select({ scan: scans, targetName: targets.name })
    .from(scans)
    .leftJoin(targets, eq(targets.id, scans.targetId))
    .where(eq(scans.id, scanId))
    .limit(1);
  return row ?? null;
}

export async function latestSelfTest(db: Db) {
  const [scan] = await db.select().from(scans).where(eq(scans.kind, "selftest")).orderBy(desc(scans.queuedAt)).limit(1);
  return scan ?? null;
}

/** A scan, its steps, and the log lines after `afterLogId`. The scan page polls this while a scan runs. */
export async function scanProgress(db: Db, scanId: string, afterLogId: number) {
  const [scan] = await db.select().from(scans).where(eq(scans.id, scanId)).limit(1);
  if (!scan) return null;
  const [steps, logs] = await Promise.all([
    db.select().from(scanSteps).where(eq(scanSteps.scanId, scanId)).orderBy(asc(scanSteps.position)),
    db
      .select({ id: scanStepLogs.id, stepId: scanStepLogs.stepId, stream: scanStepLogs.stream, line: scanStepLogs.line })
      .from(scanStepLogs)
      .where(and(eq(scanStepLogs.scanId, scanId), gt(scanStepLogs.id, afterLogId)))
      .orderBy(asc(scanStepLogs.id))
      .limit(2000),
  ]);
  return { scan, steps, logs };
}

/** Highest severity first, then the order they were first stored. */
const SEVERITY_RANK = sql`array_position(array['critical','high','medium','low','info'], ${findings.severity})`;

/**
 * Findings as the list shows them. With `scanId`: the findings that scan observed, each with that
 * scan's evidence. Without: every finding of the project, each with its most recent evidence.
 */
export async function findingViews(db: Db, filter: { projectId: string; scanId?: string }): Promise<FindingView[]> {
  const seenInScan = filter.scanId
    ? inArray(findings.id, db.select({ id: observations.findingId }).from(observations).where(eq(observations.scanId, filter.scanId)))
    : undefined;
  const rows = await db
    .select({ finding: findings, targetName: targets.name })
    .from(findings)
    .innerJoin(targets, eq(targets.id, findings.targetId))
    .where(and(eq(findings.projectId, filter.projectId), seenInScan))
    .orderBy(SEVERITY_RANK, asc(findings.createdAt))
    .limit(500);
  if (rows.length === 0) return [];

  // One piece of evidence per tool rule: from the scan being shown, or else from the last scan that saw the finding.
  const evidenceRows = await db
    .selectDistinctOn([observations.findingId, observations.tool, observations.ruleId], {
      findingId: observations.findingId,
      tool: observations.tool,
      ruleId: observations.ruleId,
      evidence: observations.evidence,
    })
    .from(observations)
    .where(
      and(
        inArray(observations.findingId, rows.map((r) => r.finding.id)),
        filter.scanId ? eq(observations.scanId, filter.scanId) : undefined,
      ),
    )
    .orderBy(observations.findingId, observations.tool, observations.ruleId, desc(observations.createdAt));

  return rows.map(({ finding, targetName }) => ({
    id: finding.id,
    title: finding.title,
    category: finding.category,
    cwe: finding.cwe,
    severity: finding.severity,
    severityReasons: finding.severityReasons,
    confidence: finding.confidence,
    verification: finding.verification,
    location: finding.location,
    description: finding.description,
    remediation: finding.remediation,
    references: finding.references,
    status: finding.status,
    targetName,
    isNew: filter.scanId ? finding.firstSeenScanId === filter.scanId : null,
    evidence: evidenceRows.filter((e) => e.findingId === finding.id).map(({ tool, ruleId, evidence }) => ({ tool, ruleId, evidence })),
  }));
}
