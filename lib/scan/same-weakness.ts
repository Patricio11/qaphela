import { and, eq, inArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, observations, scans } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { type Reported, sameWeakness } from "@/lib/engine/same-weakness";

/**
 * After a scan: say again which findings of the target are one weakness that several tools reported.
 *
 * It is worked out from every finding of the target each time, not added to. So a link goes away by
 * itself when its reason does: when the finding in front was not seen by the last scan any more, or
 * when the table of rules changed. Nothing but the links is written, and no finding is changed.
 */
export async function linkSameWeakness(db: Db, clock: Clock, target: { projectId: string; targetId: string }): Promise<number> {
  const rows = await db
    .select({ id: findings.id, location: findings.location, createdAt: findings.createdAt, lastSeenAt: scans.queuedAt })
    .from(findings)
    .innerJoin(scans, eq(scans.id, findings.lastSeenScanId))
    .where(eq(findings.targetId, target.targetId));
  if (rows.length === 0) return 0;
  const ids = rows.map((row) => row.id);
  const said = await db
    .selectDistinct({ findingId: observations.findingId, tool: observations.tool, ruleId: observations.ruleId })
    .from(observations)
    .where(inArray(observations.findingId, ids));

  const reported: Reported[] = rows.map((row) => ({
    id: row.id,
    location: row.location,
    createdAt: row.createdAt.getTime(),
    lastSeenAt: row.lastSeenAt.getTime(),
    rules: said.filter((one) => one.findingId === row.id).map(({ tool, ruleId }) => ({ tool, ruleId })),
  }));
  const links = sameWeakness(reported);
  const now = clock.now();
  await db.transaction(async (tx) => {
    await tx.delete(findingLinks).where(and(eq(findingLinks.kind, "duplicates"), inArray(findingLinks.findingId, ids)));
    if (links.length > 0) {
      await tx.insert(findingLinks).values(
        links.map((link) => ({ projectId: target.projectId, findingId: link.findingId, relatedFindingId: link.leaderId, kind: "duplicates" as const, about: link.label, createdAt: now })),
      );
    }
  });
  return links.length;
}
