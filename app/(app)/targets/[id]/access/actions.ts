"use server";

import { and, eq, inArray, isNull } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { accessRules, scanIdentities, targets } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { EXPECTATIONS } from "@/lib/engine/access";

const Input = z.object({
  targetId: z.uuid(),
  route: z.string().min(1).max(2000).startsWith("/"),
  decisions: z
    .array(z.object({ subject: z.uuid().nullable(), expected: z.enum(EXPECTATIONS).nullable() }))
    .min(1)
    .max(20),
});

/** Record what a person says should happen at one route, for each reader. `expected: null` takes a decision back. */
export async function decideAccessAction(input: z.input<typeof Input>): Promise<ActionResult> {
  try {
    const parsed = Input.safeParse(input);
    if (!parsed.success) return { ok: false, error: "The decision could not be read." };
    const { targetId, route, decisions } = parsed.data;
    const db = getDb();
    const [target] = await db.select({ id: targets.id, projectId: targets.projectId }).from(targets).where(eq(targets.id, targetId)).limit(1);
    if (!target) return { ok: false, error: "No such target." };
    const ids = decisions.flatMap((d) => (d.subject ? [d.subject] : []));
    const known = ids.length > 0 ? await db.select({ id: scanIdentities.id, label: scanIdentities.label }).from(scanIdentities).where(and(eq(scanIdentities.targetId, targetId), inArray(scanIdentities.id, ids))) : [];
    if (known.length !== new Set(ids).size) return { ok: false, error: "One of these identities has been removed. Reload the page." };

    const now = systemClock.now();
    await db.transaction(async (tx) => {
      for (const { subject, expected } of decisions) {
        const whose = subject === null ? isNull(accessRules.identityId) : eq(accessRules.identityId, subject);
        await tx.delete(accessRules).where(and(eq(accessRules.targetId, targetId), eq(accessRules.route, route), whose));
        if (expected) await tx.insert(accessRules).values({ projectId: target.projectId, targetId, route, identityId: subject, expected, decidedBy: LOCAL_USER_ID, decidedAt: now });
      }
    });
    await logAction(db, systemClock, {
      action: "access.decided",
      subjectType: "target",
      subjectId: targetId,
      projectId: target.projectId,
      userId: LOCAL_USER_ID,
      detail: { route, decisions: decisions.map((d) => ({ reader: d.subject === null ? "Signed out" : (known.find((k) => k.id === d.subject)?.label ?? ""), expected: d.expected ?? "not decided" })) },
    });
    revalidatePath(`/targets/${targetId}/access`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
