import { and, eq, inArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, observations } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { fixedTogether, type Placed } from "@/lib/engine/fixed-together";

/**
 * After a scan: say again which findings of the target are faults of one piece of code, to be repaired in one
 * visit (`lib/engine/fixed-together.ts`). Like the other links, these are worked out from every finding of the
 * target each time, so a link goes away by itself when its reason does. Nothing but the links is written, no
 * finding is changed, and none goes behind another: each stays in the list.
 */
export async function linkFixedTogether(db: Db, clock: Clock, target: { projectId: string; targetId: string }): Promise<number> {
  const rows = await db.select({ id: findings.id, location: findings.location, lastSeenScanId: findings.lastSeenScanId }).from(findings).where(eq(findings.targetId, target.targetId));
  if (rows.length === 0) return 0;
  const ids = rows.map((row) => row.id);
  const said = await db.selectDistinct({ findingId: observations.findingId, ruleId: observations.ruleId }).from(observations).where(inArray(observations.findingId, ids));
  const placed: Placed[] = rows.map((row) => ({ ...row, rules: said.filter((one) => one.findingId === row.id).map((one) => one.ruleId) }));
  const links = fixedTogether(placed);
  const now = clock.now();
  await db.transaction(async (tx) => {
    await tx.delete(findingLinks).where(and(eq(findingLinks.kind, "fixed_together"), inArray(findingLinks.findingId, ids)));
    if (links.length > 0) await tx.insert(findingLinks).values(links.map((link) => ({ projectId: target.projectId, findingId: link.findingId, relatedFindingId: link.otherId, kind: "fixed_together" as const, about: link.about, createdAt: now })));
  });
  return links.length;
}
