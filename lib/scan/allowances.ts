import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { guardAllowances, scans } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { mayAllow } from "@/lib/engine/source-changes";

/**
 * What a person allows although the source reader refuses it, such as a page that counts its views. Only
 * the refusal that comes from the source is lifted: an address whose name or link says that it changes
 * something stays shut, and so does everything outside the scope.
 */

export const REASON_LENGTH = { min: 10, max: 500 } as const;

export const allowancesOf = (db: Db, targetId: string) => db.select().from(guardAllowances).where(eq(guardAllowances.targetId, targetId)).orderBy(guardAllowances.place);

type Outcome = { ok: true; targetId: string } | { ok: false; error: string };

/** The writes come from what the scan stored, and never from the browser. */
export async function allowPlace(db: Db, clock: Clock, input: { scanId: string; place: string; reason: string; userId: string }): Promise<Outcome> {
  const reason = input.reason.trim();
  if (reason.length < REASON_LENGTH.min || reason.length > REASON_LENGTH.max) return { ok: false, error: `Write a reason of ${REASON_LENGTH.min} to ${REASON_LENGTH.max} characters.` };
  const [scan] = await db.select({ targetId: scans.targetId, projectId: scans.projectId, summary: scans.summary }).from(scans).where(eq(scans.id, input.scanId)).limit(1);
  const found = scan?.summary?.source?.changingRoutes.find((one) => one.route === input.place);
  if (!scan?.targetId || !scan.projectId || !found?.writes?.length) return { ok: false, error: "This scan did not refuse that route because of its source." };
  if (!found.writes.every(mayAllow)) return { ok: false, error: "This cannot be allowed. It removes something, pays, sends a message or changes another system, or it cannot be told what it changes. Test it by hand." };
  const values = { writes: found.writes, reason, allowedBy: input.userId, allowedAt: clock.now() };
  await db
    .insert(guardAllowances)
    .values({ projectId: scan.projectId, targetId: scan.targetId, place: input.place, ...values })
    .onConflictDoUpdate({ target: [guardAllowances.targetId, guardAllowances.place], set: values });
  await logAction(db, clock, { action: "guard.allowed", subjectType: "target", subjectId: scan.targetId, projectId: scan.projectId, userId: input.userId, detail: { place: input.place, writes: found.writes, reason, scanId: input.scanId } });
  return { ok: true, targetId: scan.targetId };
}

export async function removeAllowance(db: Db, clock: Clock, input: { id: string; userId: string }): Promise<Outcome> {
  const [removed] = await db.delete(guardAllowances).where(eq(guardAllowances.id, input.id)).returning();
  if (!removed) return { ok: false, error: "This was already removed." };
  await logAction(db, clock, { action: "guard.allowance_removed", subjectType: "target", subjectId: removed.targetId, projectId: removed.projectId, userId: input.userId, detail: { place: removed.place, writes: removed.writes, reason: removed.reason } });
  return { ok: true, targetId: removed.targetId };
}
