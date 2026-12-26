"use server";

import { and, eq, isNotNull } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { guardAllowances, recoveryChecks, targets, writeRecipes } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { currentProject } from "@/lib/project";
import { type TargetInput, validateTarget } from "@/lib/targets/validate";
import { makingRecords } from "@/lib/writes/canaries";
import { changeUnderWay, leaveToPerson } from "@/lib/writes/changes";

const Id = z.uuid();

/** Its own line in the audit log, so turning it on can be found without comparing settings. */
const logDisposable = (id: string, projectId: string, baseUrl: string, on: boolean) =>
  logAction(getDb(), systemClock, { action: on ? "target.disposable_confirmed" : "target.disposable_removed", subjectType: "target", subjectId: id, projectId, userId: LOCAL_USER_ID, detail: { baseUrl } });

/**
 * Create or edit a target. This is the scope control (Rule 1): what is saved here is the only
 * thing a scan may touch. Every change to scope or profile is audited with the old and new values.
 */
export async function saveTargetAction(input: TargetInput & { id?: string }): Promise<ActionResult<{ id: string }>> {
  try {
    const db = getDb();
    // Level 3: what was declared for this target, read here and never taken from the form.
    const [declared] = input.id && Id.safeParse(input.id).success ? await db.select({ baseUrl: targets.baseUrl, at: targets.uncontainedAt }).from(targets).where(eq(targets.id, input.id)).limit(1) : [];
    const validation = validateTarget(input, declared?.at ? declared.baseUrl : undefined);
    if (!validation.ok) return { ok: false, error: "Check the marked fields.", fieldErrors: validation.fieldErrors };
    const { disposable, ...value } = validation.value;
    const now = systemClock.now();

    if (input.id) {
      if (!Id.safeParse(input.id).success) return { ok: false, error: "No such target." };
      const [before] = await db.select().from(targets).where(eq(targets.id, input.id)).limit(1);
      if (!before) return { ok: false, error: "No such target." };
      const moved = new URL(before.baseUrl).origin !== new URL(value.baseUrl).origin;
      // A new address is a new confirmation. Saving the same one again is not.
      const disposableConfirmedAt = !disposable ? null : moved ? now : (before.disposableConfirmedAt ?? now);
      const another = before.containerName !== value.containerName;
      const rescoped = another || before.baseUrl !== value.baseUrl || JSON.stringify(before.scope.pathPrefixes) !== JSON.stringify(value.scope.pathPrefixes);
      let allowancesRemoved = 0;
      const unconfirmed = await db.transaction(async (tx) => {
        await tx.update(targets).set({ ...value, disposableConfirmedAt, updatedAt: now, ...(another || before.baseUrl !== value.baseUrl ? { containment: null, containmentRequestedAt: null } : {}), ...(moved ? { ownership: null, activeSignedInAt: null, activeSignedInBy: null, activeRules: null } : {}), ...(moved || !disposable ? { uncontainedAt: null, uncontainedBy: null } : {}) }).where(eq(targets.id, before.id));
        // What is harmless on one server may not be on another.
        if (moved) allowancesRemoved = (await tx.delete(guardAllowances).where(eq(guardAllowances.targetId, before.id)).returning({ id: guardAllowances.id })).length;
        // A recipe was confirmed for one address, on a target that was disposable then.
        if (disposable && !rescoped) return [];
        await tx.update(recoveryChecks).set({ confirmedAt: null, confirmedBy: null, updatedAt: now }).where(eq(recoveryChecks.targetId, before.id));
        return tx.update(writeRecipes).set({ confirmedAt: null, confirmedBy: null, updatedAt: now }).where(and(eq(writeRecipes.targetId, before.id), isNotNull(writeRecipes.confirmedAt))).returning({ id: writeRecipes.id });
      });
      await logAction(db, systemClock, {
        action: "target.updated",
        subjectType: "target",
        subjectId: before.id,
        projectId: before.projectId,
        userId: LOCAL_USER_ID,
        detail: {
          before: { baseUrl: before.baseUrl, scope: before.scope, profile: before.profile, container: before.containerName, disposable: before.disposableConfirmedAt !== null, requestBudget: before.requestBudget },
          after: { baseUrl: value.baseUrl, scope: value.scope, profile: value.profile, container: value.containerName, disposable, requestBudget: value.requestBudget },
          ...(unconfirmed.length > 0 ? { recipesUnconfirmed: unconfirmed.length } : {}),
          ...(allowancesRemoved > 0 ? { allowancesRemoved } : {}),
        },
      });
      // Level 3: the declaration was for the old address, or for a target that was disposable.
      if (before.uncontainedAt && (moved || !disposable)) await logAction(db, systemClock, { action: "target.uncontained_withdrawn", subjectType: "target", subjectId: before.id, projectId: before.projectId, userId: LOCAL_USER_ID, detail: { baseUrl: before.baseUrl, because: moved ? "the address of the target changed" : "the target is no longer marked disposable" } });
      if (disposableConfirmedAt?.getTime() !== before.disposableConfirmedAt?.getTime()) await logDisposable(before.id, before.projectId, value.baseUrl, disposable);
      revalidatePath("/targets");
      return { ok: true, value: { id: before.id } };
    }

    const project = await currentProject();
    if (!project) return { ok: false, error: "Create a project first." };
    const [created] = await db
      .insert(targets)
      .values({ ...value, disposableConfirmedAt: disposable ? now : null, projectId: project.id, createdBy: LOCAL_USER_ID, createdAt: now, updatedAt: now })
      .returning({ id: targets.id });
    if (!created) return { ok: false, error: "The target was not saved." };
    await logAction(db, systemClock, {
      action: "target.created",
      subjectType: "target",
      subjectId: created.id,
      projectId: project.id,
      userId: LOCAL_USER_ID,
      detail: { baseUrl: value.baseUrl, scope: value.scope, profile: value.profile, container: value.containerName, disposable, requestBudget: value.requestBudget },
    });
    if (disposable) await logDisposable(created.id, project.id, value.baseUrl, true);
    revalidatePath("/", "layout");
    return { ok: true, value: { id: created.id } };
  } catch (error) {
    return failure(error);
  }
}

/** Remove a target with its scans and findings. */
export async function removeTargetAction(id: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(id).success) return { ok: false, error: "No such target." };
    const db = getDb();
    if (await makingRecords(db, id)) return { ok: false, error: "A scan has made test records on this target and is still running. Cancel it first, so they are removed." };
    if (await changeUnderWay(db, id)) return { ok: false, error: "A scan is changing something on this target right now. Cancel it first, or wait until it ends." };
    const [removed] = await db.transaction(async (tx) => {
      await leaveToPerson(tx, systemClock, id);
      return tx.delete(targets).where(eq(targets.id, id)).returning();
    });
    if (!removed) return { ok: false, error: "No such target." };
    await logAction(db, systemClock, {
      action: "target.removed",
      subjectType: "target",
      subjectId: removed.id,
      projectId: removed.projectId,
      userId: LOCAL_USER_ID,
      detail: { name: removed.name, baseUrl: removed.baseUrl },
    });
    revalidatePath("/", "layout");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
