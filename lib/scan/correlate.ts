import { and, eq, inArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, observations, scans } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { correlate, correlateSettings, type Ruled, SOURCE_RULE_TOOLS } from "@/lib/engine/correlate";
import type { SourceRoute } from "@/lib/engine/routes";

/**
 * After a scan: say again which finding of the source rules is the code behind which finding of the
 * running target (`lib/engine/correlate.ts`). Like the links of one weakness, these are worked out from
 * every finding of the target each time, so a link goes away by itself when its reason does.
 *
 * It runs after `linkSameWeakness`: where the finding of the running target itself stands behind
 * another, the source finding goes behind that one, so nothing is hidden behind a finding that is hidden.
 *
 * `routes`: the inventory as this scan read it. Without one nothing is changed: a scan of a project
 * that has no source folder any more does not take the links of an earlier scan away.
 */
export async function linkSourceToRunning(db: Db, clock: Clock, target: { projectId: string; targetId: string }, routes: readonly SourceRoute[] | undefined): Promise<number> {
  if (!routes) return 0;
  const rows = await db
    .select({ id: findings.id, location: findings.location, cwe: findings.cwe, severity: findings.severity, lastSeenAt: scans.queuedAt })
    .from(findings)
    .innerJoin(scans, eq(scans.id, findings.lastSeenScanId))
    .where(eq(findings.targetId, target.targetId));
  if (rows.length === 0) return 0;
  const ids = rows.map((row) => row.id);
  const fromSource = new Set(
    (await db.selectDistinct({ findingId: observations.findingId }).from(observations).where(and(inArray(observations.findingId, ids), inArray(observations.tool, SOURCE_RULE_TOOLS)))).map((row) => row.findingId),
  );
  const rules = new Map<string, string[]>();
  for (const row of await db.selectDistinct({ findingId: observations.findingId, ruleId: observations.ruleId }).from(observations).where(inArray(observations.findingId, ids))) rules.set(row.findingId, [...(rules.get(row.findingId) ?? []), row.ruleId]);
  const all: Ruled[] = rows.map((row) => ({ ...row, lastSeenAt: row.lastSeenAt.getTime(), rules: rules.get(row.id) ?? [] }));
  const source = all.filter((one) => fromSource.has(one.id));
  const running = all.filter((one) => !fromSource.has(one.id) && one.location.kind === "url");
  // The code of a route, and a setting of the whole application.
  const pairs = [...correlate(source, running, routes), ...correlateSettings(source, running)];
  // The finding in front of the running one, where it has one.
  const fronts = pairs.length === 0 ? [] : await db.select({ behind: findingLinks.findingId, front: findingLinks.relatedFindingId }).from(findingLinks).where(and(eq(findingLinks.kind, "duplicates"), inArray(findingLinks.findingId, pairs.map((pair) => pair.runningId))));
  const links = new Map<string, { findingId: string; relatedFindingId: string; about: string }>();
  for (const pair of pairs) {
    const front = fronts.find((one) => one.behind === pair.runningId)?.front ?? pair.runningId;
    links.set(`${pair.sourceId} ${front}`, { findingId: pair.sourceId, relatedFindingId: front, about: pair.about });
  }
  const now = clock.now();
  await db.transaction(async (tx) => {
    await tx.delete(findingLinks).where(and(eq(findingLinks.kind, "correlates"), inArray(findingLinks.findingId, ids)));
    if (links.size > 0) await tx.insert(findingLinks).values([...links.values()].map((link) => ({ projectId: target.projectId, kind: "correlates" as const, createdAt: now, ...link })));
  });
  return links.size;
}
