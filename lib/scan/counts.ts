import { and, eq, inArray, not, sql } from "drizzle-orm";
import { PUTS_BEHIND } from "@/db/behind";
import type { Db } from "@/db/client";
import { findingLinks, findings, observations } from "@/db/schema";
import { SEVERITIES, type Severity } from "@/lib/engine/types";

/** How many findings a scan saw at each severity. */
export type SeenBySeverity = Record<Severity, number>;

export const noneSeen = (): SeenBySeverity => ({ info: 0, low: 0, medium: 0, high: 0, critical: 0 });

/**
 * What each of these scans saw, by severity, as the findings are rated and joined at the moment of
 * asking. A finding that stands behind another one the same scan saw (`lib/engine/same-weakness.ts`)
 * is not counted: the list shows the two as one.
 *
 * A scan keeps this in its summary when it ends (`run-scan.ts`), because both the rating and the
 * joining change later. Asked later, it says how the scan looks today and not how it looked then.
 */
export async function seenCounts(db: Db, scanIds: string[]): Promise<Map<string, SeenBySeverity>> {
  const counts = new Map<string, SeenBySeverity>(scanIds.map((id) => [id, noneSeen()]));
  if (scanIds.length === 0) return counts;
  const behind = sql`exists (select 1 from ${findingLinks} where ${findingLinks.findingId} = ${findings.id} and ${PUTS_BEHIND} and ${findingLinks.relatedFindingId} in (select o2.finding_id from observations o2 where o2.scan_id = ${observations.scanId}))`;
  const rows = await db
    .select({ scanId: observations.scanId, severity: findings.severity, n: sql<number>`count(distinct ${findings.id})::int` })
    .from(observations)
    .innerJoin(findings, eq(findings.id, observations.findingId))
    .where(and(inArray(observations.scanId, scanIds), not(behind)))
    .groupBy(observations.scanId, findings.severity);
  for (const row of rows) {
    const of = counts.get(row.scanId);
    if (of && (SEVERITIES as readonly string[]).includes(row.severity)) of[row.severity as Severity] = row.n;
  }
  return counts;
}
