import { and, asc, count, desc, eq, gt, inArray } from "drizzle-orm";
import { SEVERITIES, type Severity } from "@/lib/engine/types";
import type { Db } from "./client";
import { findings, projects, scans, scanStepLogs, scanSteps, targets } from "./schema";

/** Statuses that still need someone's attention. Suppressed and fixed findings are not "open". */
const OPEN_STATUSES = ["new", "triaged", "confirmed"] as const;

export async function openSeverityCounts(db: Db): Promise<Record<Severity, number>> {
  const rows = await db
    .select({ severity: findings.severity, n: count() })
    .from(findings)
    .where(inArray(findings.status, [...OPEN_STATUSES]))
    .groupBy(findings.severity);
  const counts = Object.fromEntries(SEVERITIES.map((s) => [s, 0])) as Record<Severity, number>;
  for (const row of rows) counts[row.severity] = row.n;
  return counts;
}

export async function instanceCounts(db: Db): Promise<{ projects: number; targets: number; scans: number }> {
  const [[p], [t], [s]] = await Promise.all([
    db.select({ n: count() }).from(projects),
    db.select({ n: count() }).from(targets),
    db.select({ n: count() }).from(scans).where(eq(scans.kind, "scan")),
  ]);
  return { projects: p?.n ?? 0, targets: t?.n ?? 0, scans: s?.n ?? 0 };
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
