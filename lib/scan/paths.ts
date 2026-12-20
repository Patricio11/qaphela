import { and, eq, inArray, isNotNull, isNull, ne } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findingLinks, findings, observations, scans, scanSteps } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import { ranAs, type StepRan } from "@/lib/engine/diff";
import { joinFindings, type Reported, type Said } from "@/lib/engine/paths";
import type { Evidence } from "@/lib/engine/types";
import { TOOL as VERIFIER } from "@/lib/engine/verify";

/** What an observation declared, with what a page shows of it. */
export type Declared = Said & { evidence: Evidence; ruleId: string };

/**
 * The findings of a target as the engine reads them: what the scan that saw each one last declared, and
 * whether a later scan looked for it and did not see it. One place, so that the sentence of a link and
 * the evidence a page shows beside it are chosen from the same things.
 */
export async function reportedFindings(db: Db, targetId: string): Promise<Reported<Declared>[]> {
  const rows = await db
    .select({ id: findings.id, verification: findings.verification, scanId: findings.lastSeenScanId, lastSeenAt: scans.queuedAt })
    .from(findings)
    .innerJoin(scans, eq(scans.id, findings.lastSeenScanId))
    .where(eq(findings.targetId, targetId));
  if (rows.length === 0) return [];
  const declared = await db
    .select({ findingId: observations.findingId, scanId: observations.scanId, reader: observations.identity, facts: observations.facts, tool: observations.tool, evidence: observations.evidence, ruleId: observations.ruleId })
    .from(observations)
    .innerJoin(findings, eq(findings.id, observations.findingId))
    .where(and(eq(findings.targetId, targetId), isNotNull(observations.facts)));
  // The runs of this target in which a check that declares something ran. A finding is gone when a later
  // run looked for it and did not see it: the step of its reader ran to its end, and the reader was signed in.
  // The findings that a visitor saw too, in the scan that saw each last. The verification stage always asks as a visitor, so it does not count.
  const open = new Set(
    (
      await db
        .selectDistinct({ findingId: observations.findingId })
        .from(observations)
        .innerJoin(findings, eq(findings.id, observations.findingId))
        .where(and(eq(findings.targetId, targetId), eq(observations.scanId, findings.lastSeenScanId), isNull(observations.identity), ne(observations.tool, VERIFIER)))
    ).map((row) => row.findingId),
  );
  const tools = [...new Set(declared.map((one) => one.tool))];
  const steps =
    tools.length === 0
      ? []
      : await db.select({ scanId: scanSteps.scanId, tool: scanSteps.tool, identity: scanSteps.identity, status: scanSteps.status, at: scans.queuedAt }).from(scanSteps).innerJoin(scans, eq(scans.id, scanSteps.scanId)).where(and(eq(scans.targetId, targetId), inArray(scanSteps.tool, [...tools, "sign-in"])));
  const runs = new Map<string, { at: Date; ran: StepRan[] }>();
  for (const step of steps) {
    const run = runs.get(step.scanId) ?? { at: step.at, ran: [] };
    run.ran.push({ tool: step.tool, identity: step.identity, done: step.status === "done" });
    runs.set(step.scanId, run);
  }
  return rows.map((row) => {
    const own = declared.filter((one) => one.findingId === row.id && one.scanId === row.scanId);
    return {
      id: row.id,
      verified: row.verification === "verified",
      scanId: row.scanId,
      visitor: open.has(row.id),
      gone: own.some((one) => [...runs.values()].some((run) => run.at.getTime() > row.lastSeenAt.getTime() && ranAs(run.ran, one.tool, one.reader))),
      said: own.flatMap((one) => (one.facts ? [{ reader: one.reader, facts: one.facts, evidence: one.evidence, ruleId: one.ruleId }] : [])),
    };
  });
}

/**
 * After a scan: say again which findings of the target lead to which (`lib/engine/paths.ts`).
 *
 * Worked out from every finding of the target each time, as the links of the same weakness are. What a
 * finding gives and needs is taken from the scan that saw it last, never from an older one. Nothing but
 * the links is written, and no finding is changed.
 */
export async function linkPaths(db: Db, clock: Clock, target: { projectId: string; targetId: string }): Promise<number> {
  const ids = (await db.select({ id: findings.id }).from(findings).where(eq(findings.targetId, target.targetId))).map((row) => row.id);
  if (ids.length === 0) return 0;
  const links = joinFindings(await reportedFindings(db, target.targetId));
  const now = clock.now();
  await db.transaction(async (tx) => {
    await tx.delete(findingLinks).where(and(eq(findingLinks.kind, "leads_to"), inArray(findingLinks.findingId, ids)));
    if (links.length > 0) {
      await tx.insert(findingLinks).values(links.map((link) => ({ projectId: target.projectId, findingId: link.fromId, relatedFindingId: link.toId, kind: "leads_to" as const, about: link.about, state: link.state, createdAt: now })));
    }
  });
  return links.length;
}
