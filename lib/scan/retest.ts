import { and, desc, eq, inArray, lt, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { findings, type IdentityRef, observations, type ScanConfig, scanIdentities, scanSteps, scans, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import { approve } from "@/lib/containment/approval";
import type { ApprovalInput } from "@/lib/containment/approval-words";
import { changeOffer, type ChangeOffer, changePlanOf } from "@/lib/containment/check";
import type { Clock } from "@/lib/clock";
import { placeOf, type Sighting } from "@/lib/engine/diff";
import { paymentNotLooked } from "@/lib/engine/payment-looked";
import { planRetest, type RetestOutcome, type RetestPlan, retestOutcome, retestSeed } from "@/lib/engine/retest";
import type { Profile } from "@/lib/engine/types";
import { selectChanges, selectTemplates } from "@/lib/runners/nuclei-reviewed";
import { disposableProblem, recoveryProblemOn } from "@/lib/writes/permission";
import { confirmedPayment, identitiesOf } from "@/lib/writes/payment";
import { paymentProblemOn } from "@/lib/writes/payment-permission";
import { confirmedRecovery, signInNames } from "@/lib/writes/recovery";
import { confirmedRecipes } from "@/lib/writes/store";
import { inScope } from "@/lib/scope";
import { guardReason } from "@/scanner-images/egress-proxy/identity";
import { seenBy } from "./diff";
import { budgetFor } from "./budget";
import { stepsFor } from "./plan";
import { ownershipProblem, ownershipProblemOutside } from "@/lib/ownership/check";
import { NOT_PROVEN } from "@/lib/ownership/proof";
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

type Target = typeof targets.$inferSelect;
type Changes = Pick<ScanConfig, "writeRecipes" | "recovery" | "paymentFlow" | "changeTemplates">;

/** What a scan of the target would change today, as a scan is queued with it. Nothing when the target is not disposable, or may not be. */
async function changesOf(db: Db, target: Target): Promise<Changes> {
  if (!target.disposableConfirmedAt || disposableProblem(target)) return {};
  const [recipes, recovery, payment] = await Promise.all([confirmedRecipes(db, target.id), confirmedRecovery(db, target.id), confirmedPayment(db, target.id)]);
  const templates = target.profile === "recon" ? [] : selectChanges(target.profile);
  return { ...(recipes.length > 0 ? { writeRecipes: recipes } : {}), ...(recovery ? { recovery } : {}), ...(payment ? { paymentFlow: payment.settings } : {}), ...(templates.length > 0 ? { changeTemplates: templates } : {}) };
}

/** The plan of a retest of a finding, from what a scan of its target would run and sign in as today. */
async function planOf(db: Db, findingId: string, target: Target): Promise<{ plan: RetestPlan; identities: IdentityRef[]; changes: Changes }> {
  // Only what names them, as for a scan. The credentials stay in the vault until the worker signs in.
  const identities: IdentityRef[] = await db.select({ id: scanIdentities.id, label: scanIdentities.label, role: scanIdentities.role }).from(scanIdentities).where(and(eq(scanIdentities.targetId, target.id), eq(scanIdentities.enabled, true))).orderBy(scanIdentities.createdAt);
  const last = await lastSighting(db, findingId);
  const changes = await changesOf(db, target);
  const planned = stepsFor(target.profile, { identities, ...changes }).map((step) => step.tool);
  return { plan: planRetest(last?.reported ?? [], planned, identities.map((identity) => identity.label)), identities, changes };
}

/**
 * Whether a finding can be retested, and with which steps (`lib/engine/retest.ts`). Null: no such finding of a target.
 * `asks`: the retest changes the target. `offer`: what a person is asked before it is queued. `why`: why it cannot be asked now.
 */
export async function retestPlanOf(db: Db, findingId: string, now: Date): Promise<{ plan: RetestPlan; targetId: string; profile: Profile; asks?: { offer: ChangeOffer } | { why: string } } | null> {
  const [row] = await db.select({ finding: findings, target: targets }).from(findings).innerJoin(targets, eq(targets.id, findings.targetId)).where(eq(findings.id, findingId)).limit(1);
  if (!row) return null;
  const { plan } = await planOf(db, findingId, row.target);
  const asks = plan.ok && plan.changes.length > 0 ? ((await changeOffer(db, row.target, now, plan.changes)) ?? { why: "there is nothing left for it to run" }) : undefined;
  return { plan, targetId: row.target.id, profile: row.target.profile, ...(asks ? { asks } : {}) };
}

/**
 * Queue a retest of one finding. The rules of a scan hold: only a registered target, its base URL in
 * its own scope, and one run of a target at a time. A retest signs in only as the people who saw the
 * finding, or as everybody for the steps that compare people.
 *
 * A step that changes the target is run under the rules of a scan that changes it, and none of them is
 * left out: the target must be disposable, and `approval` must be a person's yes for this one retest,
 * bound to the containment that was verified and to everything a scan of the target would change. Without
 * it nothing is queued. The worker asks all of it again before the first change, as for a scan.
 */
export async function createRetest(db: Db, clock: Clock, input: { findingId: string; userId: string; approval?: ApprovalInput }): Promise<string> {
  const [row] = await db.select({ finding: findings, target: targets }).from(findings).innerJoin(targets, eq(targets.id, findings.targetId)).where(eq(findings.id, input.findingId)).limit(1);
  if (!row) throw new ScanRequestError("No such finding.");
  const { finding, target } = row;
  const decision = inScope(target.scope, target.baseUrl);
  if (!decision.allowed) throw new ScanRequestError(`Blocked: the base URL is out of scope (${decision.reason}). Edit the target.`);
  const [active] = await db.select({ id: scans.id }).from(scans).where(and(eq(scans.targetId, target.id), inArray(scans.status, ["queued", "running"]))).limit(1);
  if (active) throw new ScanRequestError("A scan or a retest of this target is already queued or running.");
  const unproven = await ownershipProblem(db, clock, target);
  if (unproven) throw new ScanRequestError(NOT_PROVEN(new URL(target.baseUrl).host, unproven));

  const { plan, identities, changes } = await planOf(db, finding.id, target);
  if (!plan.ok) throw new ScanRequestError(plan.why);
  const changing = plan.changes.length > 0;
  // Only what the steps of this retest work with. The rest of what a scan would change is not passed on, so it cannot run.
  const own: Changes = { ...(plan.changes.includes("writes") && changes.writeRecipes ? { writeRecipes: changes.writeRecipes } : {}), ...(plan.changes.includes("recovery") && changes.recovery ? { recovery: changes.recovery } : {}), ...(plan.changes.includes("change-templates") && changes.changeTemplates ? { changeTemplates: changes.changeTemplates } : {}), ...(plan.changes.includes("payment-flow") && changes.paymentFlow ? { paymentFlow: changes.paymentFlow } : {}) };
  if (changing) {
    // Rule 7, as for a scan: a target that is marked but may not be is refused out loud.
    const writeProblem = disposableProblem(target);
    if (writeProblem) throw new ScanRequestError(`Blocked: ${writeProblem} Edit the target.`);
    const recoveryProblem = own.recovery ? recoveryProblemOn(target, own.recovery, await signInNames(db, target.id)) : null;
    if (recoveryProblem) throw new ScanRequestError(`Blocked: ${recoveryProblem} Edit or remove the recovery check of the target.`);
    // As for a scan: settings that no longer fit the target are refused out loud. The containment and the place of the stand-in are for the approval and for the worker.
    const paymentProblem = own.paymentFlow ? paymentProblemOn(target, own.paymentFlow, await identitiesOf(db, target.id)) : null;
    if (paymentProblem) throw new ScanRequestError(`Blocked: ${paymentProblem} Edit or remove the payment checks of the target.`);
    if (!input.approval) throw new ScanRequestError("This retest changes the target, so it needs your approval for this one retest. Nothing was started.");
  }
  // A yes is read only where it is needed: a retest that reads carries no approval, whatever was sent with it.
  const approved = changing && input.approval ? approve(input.approval, { at: clock.now(), by: input.userId, plan: await changePlanOf(db, target), containment: target.containment }) : null;
  if (approved && !approved.ok) throw new ScanRequestError(approved.error);
  // Level 3: before anything is changed outside a container, the target is proven to be the person's own.
  const notOwn = approved?.ok && approved.value.uncontained ? await ownershipProblemOutside(db, clock, target) : null;
  if (notOwn) throw new ScanRequestError(NOT_PROVEN(new URL(target.baseUrl).host, notOwn));
  const signedIn = identities.filter((identity) => plan.signIn.includes(identity.label));

  // The crawl also starts from the address of the finding, when the scope has it and it does not look like it changes something.
  const place = retestSeed(finding.location);
  const seed = place !== null && inScope(target.scope, place).allowed && guardReason(place.slice(new URL(place).origin.length)) === null ? place : undefined;
  const config: ScanConfig = { ...(approved ? { approval: approved.value, ...own } : {}), ...(signedIn.length > 0 ? { identities: signedIn } : {}), retest: { findingId: finding.id, steps: plan.steps, ...(plan.also.length > 0 ? { also: plan.also } : {}), ...(plan.signIn.length > 0 ? { signIn: plan.signIn } : {}), ...(seed && plan.crawl ? { seed } : {}) } };
  if (plan.steps.includes("nuclei")) {
    const { templates, digest } = selectTemplates(target.profile, target.scope);
    config.probes = { templates: templates.length, digest };
  }
  const [scan] = await db
    .insert(scans)
    .values({ kind: "retest", projectId: target.projectId, targetId: target.id, status: "queued", profile: target.profile, targetSnapshot: { baseUrl: target.baseUrl, scope: target.scope, ...(approved && target.disposableConfirmedAt ? { disposable: { confirmedAt: target.disposableConfirmedAt.toISOString() } } : {}), ...(approved && target.uncontainedAt ? { uncontained: { at: target.uncontainedAt.toISOString() } } : {}), ...(target.containerName && plan.crawl ? { containerName: target.containerName } : {}), requestBudget: budgetFor(target.profile, target.requestBudget) }, config, startedBy: input.userId, queuedAt: clock.now() })
    .returning({ id: scans.id });
  if (!scan) throw new Error("Could not create the retest.");
  await planSteps({ db, scanId: scan.id, projectId: target.projectId }, stepsFor(target.profile, config));
  await logAction(db, clock, { action: "retest.started", subjectType: "finding", subjectId: finding.id, userId: input.userId, projectId: target.projectId, detail: { scanId: scan.id, targetId: target.id, baseUrl: target.baseUrl, steps: plan.steps, ...(plan.also.length > 0 ? { alsoRuns: plan.also } : {}), ...(plan.signIn.length > 0 ? { identities: plan.signIn } : {}), ...(seed && plan.crawl ? { startsAlsoAt: seed } : {}), ...(changing ? { changesTheTarget: plan.changes } : {}) } });
  if (approved)
    await logAction(db, clock, {
      action: "scan.changes_approved",
      subjectType: "scan",
      subjectId: scan.id,
      userId: input.userId,
      projectId: target.projectId,
      detail: { retestOf: finding.id, targetId: target.id, baseUrl: target.baseUrl, container: approved.value.container, ...(approved.value.uncontained ? { uncontained: true, declaredAt: target.uncontainedAt?.toISOString() } : {}), recipes: (own.writeRecipes ?? []).map((one) => one.name), recoveryCheck: own.recovery !== undefined, paymentChecks: own.paymentFlow ? { provider: own.paymentFlow.provider } : null, templates: (own.changeTemplates ?? []).map(({ id, sha256, class: of }) => ({ id, sha256, class: of })), plan: approved.value.plan, fingerprint: approved.value.fingerprint, endsAt: approved.value.endsAt, noRealData: true },
    });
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
  const rules = (await db.selectDistinct({ ruleId: observations.ruleId }).from(observations).where(eq(observations.findingId, findingId))).map((one) => one.ruleId);
  const rows: RetestRow[] = [];
  for (const run of runs) {
    // What reported it in the last run before this retest that saw it, and where the steps of that run asked.
    const before = await lastSighting(db, findingId, run.queuedAt);
    const [retest, then] = await seenBy(db, [{ id: run.id, identities: (run.config?.identities ?? []).map((identity) => identity.label) }, ...(before ? [{ id: before.scanId, identities: [] }] : [])], place === null ? [] : [place]);
    if (!retest) continue;
    const outcome = retestOutcome({ status: run.status, findingId, reported: before?.reported ?? [], then: then?.asked, retest, place });
    // The payment checks run to their end also where a case was not tried or could not be judged. That is not "not seen".
    const untried = outcome.result === "not-seen" && (run.config?.retest?.steps ?? []).includes("payment-flow") ? paymentNotLooked(rules, run.summary?.paymentFlow) : null;
    rows.push({ scanId: run.id, queuedAt: run.queuedAt, steps: run.config?.retest?.steps ?? [], outcome: untried ? { result: "not-looked", text: `${untried} It says nothing about the finding.` } : outcome });
  }
  return rows;
}
