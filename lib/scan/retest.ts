import { and, desc, eq, inArray, lt, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findings, observations, type ScanConfig, scanSteps, scans, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { placeOf, type Sighting } from "@/lib/engine/diff";
import { planRetest, type RetestOutcome, type RetestPlan, retestOutcome, retestSeed } from "@/lib/engine/retest";
import { inScope } from "@/lib/scope";
import { guardReason } from "@/scanner-images/egress-proxy/identity";
import { seenBy } from "./diff";
import { budgetFor } from "./budget";
import { stepsFor } from "./plan";
import { ScanRequestError } from "./run-scan";
import { planSteps } from "./steps";

/** What reported a finding in the last run that saw it, before `before` when that is given. Null: no run saw it. */
async function lastSighting(db: Db, findingId: string, before?: Date): Promise<{ scanId: string; reported: Sighting[] } | null> {
  const [last] = await db
    .select({ scanId: observations.scanId })
    .from(observations)
    .innerJoin(scans, eq(scans.id, observations.scanId))
    .where(and(eq(observations.findingId, findingId), ...(before ? [lt(scans.queuedAt, before)] : [])))
    .orderBy(desc(scans.queuedAt))
    .limit(1);
  if (!last) return null;
  const reported = await db
    .select({ findingId: observations.findingId, step: scanSteps.tool, identity: observations.identity })
    .from(observations)
    .leftJoin(scanSteps, eq(scanSteps.id, observations.stepId))
    .where(and(eq(observations.findingId, findingId), eq(observations.scanId, last.scanId)));
  return { scanId: last.scanId, reported };
}

/** Whether a finding can be retested, and with which steps (`lib/engine/retest.ts`). Null: no such finding of a target. */
export async function retestPlanOf(db: Db, findingId: string): Promise<{ plan: RetestPlan; targetId: string } | null> {
  const [row] = await db.select({ finding: findings, target: targets }).from(findings).innerJoin(targets, eq(targets.id, findings.targetId)).where(eq(findings.id, findingId)).limit(1);
  if (!row) return null;
  const last = await lastSighting(db, findingId);
  const planned = stepsFor(row.target.profile).map((step) => step.tool);
  return { plan: planRetest(last?.reported ?? [], planned), targetId: row.target.id };
}

/**
 * Queue a retest of one finding. The rules of a scan hold: only a registered target, its base URL in
 * its own scope, and one run of a target at a time. A retest signs in as nobody and writes nothing.
 */
export async function createRetest(db: Db, clock: Clock, input: { findingId: string; userId: string }): Promise<string> {
  const [row] = await db.select({ finding: findings, target: targets }).from(findings).innerJoin(targets, eq(targets.id, findings.targetId)).where(eq(findings.id, input.findingId)).limit(1);
  if (!row) throw new ScanRequestError("No such finding.");
  const { finding, target } = row;
  const decision = inScope(target.scope, target.baseUrl);
  if (!decision.allowed) throw new ScanRequestError(`Blocked: the base URL is out of scope (${decision.reason}). Edit the target.`);
  const [active] = await db.select({ id: scans.id }).from(scans).where(and(eq(scans.targetId, target.id), inArray(scans.status, ["queued", "running"]))).limit(1);
  if (active) throw new ScanRequestError("A scan or a retest of this target is already queued or running.");

  const last = await lastSighting(db, finding.id);
  const plan = planRetest(last?.reported ?? [], stepsFor(target.profile).map((step) => step.tool));
  if (!plan.ok) throw new ScanRequestError(plan.why);

  // The crawl also starts from the address of the finding, when the scope has it and it does not look like it changes something.
  const place = retestSeed(finding.location);
  const seed = place !== null && inScope(target.scope, place).allowed && guardReason(place.slice(new URL(place).origin.length)) === null ? place : undefined;
  const config: ScanConfig = { retest: { findingId: finding.id, steps: plan.steps, ...(seed ? { seed } : {}) } };
  const [scan] = await db
    .insert(scans)
    .values({ kind: "retest", projectId: target.projectId, targetId: target.id, status: "queued", profile: target.profile, targetSnapshot: { baseUrl: target.baseUrl, scope: target.scope, requestBudget: budgetFor(target.profile, target.requestBudget) }, config, startedBy: input.userId, queuedAt: clock.now() })
    .returning({ id: scans.id });
  if (!scan) throw new Error("Could not create the retest.");
  await planSteps({ db, scanId: scan.id, projectId: target.projectId }, stepsFor(target.profile, config));
  await logAction(db, clock, { action: "retest.started", subjectType: "finding", subjectId: finding.id, userId: input.userId, projectId: target.projectId, detail: { scanId: scan.id, targetId: target.id, baseUrl: target.baseUrl, steps: plan.steps, ...(seed ? { startsAlsoAt: seed } : {}) } });
  return scan.id;
}

export interface RetestRow {
  scanId: string;
  queuedAt: Date;
  steps: string[];
  outcome: RetestOutcome;
}

/** No more retests than this are listed on the page of a finding. */
export const RETESTS_SHOWN = 5;

/** The last retests of a finding, the newest first, each with what it says (`retestOutcome`). */
export async function retestsOf(db: Db, findingId: string): Promise<RetestRow[]> {
  const [finding] = await db.select({ location: findings.location }).from(findings).where(eq(findings.id, findingId)).limit(1);
  if (!finding) return [];
  const runs = await db
    .select()
    .from(scans)
    .where(and(eq(scans.kind, "retest"), sql`${scans.config}->'retest'->>'findingId' = ${findingId}`))
    .orderBy(desc(scans.queuedAt))
    .limit(RETESTS_SHOWN);
  const place = finding.location.kind === "url" ? placeOf(finding.location.value) : null;
  const rows: RetestRow[] = [];
  for (const run of runs) {
    // What reported it in the last run before this retest that saw it, and where the steps of that run asked.
    const before = await lastSighting(db, findingId, run.queuedAt);
    const [retest, then] = await seenBy(db, [{ id: run.id, identities: [] }, ...(before ? [{ id: before.scanId, identities: [] }] : [])], place === null ? [] : [place]);
    if (!retest) continue;
    rows.push({ scanId: run.id, queuedAt: run.queuedAt, steps: run.config?.retest?.steps ?? [], outcome: retestOutcome({ status: run.status, findingId, reported: before?.reported ?? [], then: then?.asked, retest, place }) });
  }
  return rows;
}
