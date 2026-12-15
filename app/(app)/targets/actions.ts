"use server";

import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { targets } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { currentProject } from "@/lib/project";
import { type TargetInput, validateTarget } from "@/lib/targets/validate";

const Id = z.uuid();

/**
 * Create or edit a target. This is the scope control (Rule 1): what is saved here is the only
 * thing a scan may touch. Every change to scope or profile is audited with the old and new values.
 */
export async function saveTargetAction(input: TargetInput & { id?: string }): Promise<ActionResult<{ id: string }>> {
  try {
    const validation = validateTarget(input);
    if (!validation.ok) return { ok: false, error: "Check the marked fields.", fieldErrors: validation.fieldErrors };
    const value = validation.value;
    const db = getDb();
    const now = systemClock.now();

    if (input.id) {
      if (!Id.safeParse(input.id).success) return { ok: false, error: "No such target." };
      const [before] = await db.select().from(targets).where(eq(targets.id, input.id)).limit(1);
      if (!before) return { ok: false, error: "No such target." };
      await db.update(targets).set({ ...value, updatedAt: now }).where(eq(targets.id, before.id));
      await logAction(db, systemClock, {
        action: "target.updated",
        subjectType: "target",
        subjectId: before.id,
        projectId: before.projectId,
        userId: LOCAL_USER_ID,
        detail: {
          before: { baseUrl: before.baseUrl, scope: before.scope, profile: before.profile },
          after: { baseUrl: value.baseUrl, scope: value.scope, profile: value.profile },
        },
      });
      revalidatePath("/targets");
      return { ok: true, value: { id: before.id } };
    }

    const project = await currentProject();
    if (!project) return { ok: false, error: "Create a project first." };
    const [created] = await db
      .insert(targets)
      .values({ ...value, projectId: project.id, createdBy: LOCAL_USER_ID, createdAt: now, updatedAt: now })
      .returning({ id: targets.id });
    if (!created) return { ok: false, error: "The target was not saved." };
    await logAction(db, systemClock, {
      action: "target.created",
      subjectType: "target",
      subjectId: created.id,
      projectId: project.id,
      userId: LOCAL_USER_ID,
      detail: { baseUrl: value.baseUrl, scope: value.scope, profile: value.profile },
    });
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
    const [removed] = await db.delete(targets).where(eq(targets.id, id)).returning();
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
