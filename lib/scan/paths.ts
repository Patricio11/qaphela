import { and, eq, inArray, isNotNull } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, observations } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { joinFindings, type Reported } from "@/lib/engine/paths";

/**
 * After a scan: say again which findings of the target lead to which (`lib/engine/paths.ts`).
 *
 * Worked out from every finding of the target each time, as the links of the same weakness are. What a
 * finding gives and needs is taken from the scan that saw it last, never from an older one. Nothing but
 * the links is written, and no finding is changed.
 */
export async function linkPaths(db: Db, clock: Clock, target: { projectId: string; targetId: string }): Promise<number> {
  const rows = await db.select({ id: findings.id, verification: findings.verification, scanId: findings.lastSeenScanId }).from(findings).where(eq(findings.targetId, target.targetId));
  if (rows.length === 0) return 0;
  const ids = rows.map((row) => row.id);
  const declared = await db
    .select({ findingId: observations.findingId, scanId: observations.scanId, reader: observations.identity, facts: observations.facts })
    .from(observations)
    .where(and(inArray(observations.findingId, ids), isNotNull(observations.facts)));

  const reported: Reported[] = rows.map((row) => ({
    id: row.id,
    verified: row.verification === "verified",
    scanId: row.scanId,
    said: declared.flatMap((one) => (one.findingId === row.id && one.scanId === row.scanId && one.facts ? [{ reader: one.reader, facts: one.facts }] : [])),
  }));
  const links = joinFindings(reported);
  const now = clock.now();
  await db.transaction(async (tx) => {
    await tx.delete(findingLinks).where(and(eq(findingLinks.kind, "leads_to"), inArray(findingLinks.findingId, ids)));
    if (links.length > 0) {
      await tx.insert(findingLinks).values(links.map((link) => ({ projectId: target.projectId, findingId: link.fromId, relatedFindingId: link.toId, kind: "leads_to" as const, about: link.about, state: link.state, createdAt: now })));
    }
  });
  return links.length;
}
