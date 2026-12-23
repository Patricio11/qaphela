import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { readActiveRules } from "./active-rules";

/**
 * Level 2 (ROADMAP 6C): the yes of a person to attack requests as the signed-in identities of one target.
 * Off by default, a switch of its own, and it says nothing of write tests or payments. It counts on Deep
 * only, and only where somebody signs in. Whether the target is the person's own is asked where the
 * platform asks it of every scan (lib/ownership).
 */

/** What the person is told before the yes. Shown as it is, and kept in the audit row. */
export const ACTIVE_CONSENT =
  "A Deep scan will send its forms and its attack requests as the identities of this target, a POST too. Forms are sent many times with odd values, so records are made and changed on the target, and a form that sends a message may send one. Qaphela does not undo any of it. It never goes to an address that by its name signs out, deletes, cancels, refunds, pays, sends a message or changes a password or a role, and every such request is written down before it is sent. Use accounts that are made for testing.";

/** What the person is told before the deep yes. Shown as it is, and kept in the audit row. */
export const DEEP_CONSENT =
  "With this on, a Deep scan will fire its destructive attack requests at this target as its identities, to test them: it may delete a record, change a role, a permission or a password of the accounts you test with. Records are removed and changed and Qaphela does not undo any of it, so use accounts and data made for testing. It still never sends anything that moves real money, reaches a real person, or changes another system: those it reports instead. It does nothing unless attack requests are also allowed and the profile is Deep.";

type Outcome = { ok: true } | { ok: false; error: string };

export async function saveActiveRules(db: Db, clock: Clock, input: { targetId: string; never: string; may: string; userId: string }): Promise<Outcome> {
  const [target] = await db.select().from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  const read = readActiveRules(input);
  if (!read.ok) return read;
  const { rules } = read;
  await db.update(targets).set({ activeRules: rules, updatedAt: clock.now() }).where(eq(targets.id, target.id));
  await logAction(db, clock, { action: "target.active_rules_changed", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { before: target.activeRules ?? null, after: rules } });
  return { ok: true };
}

export async function setActiveSignedIn(db: Db, clock: Clock, input: { targetId: string; on: boolean; userId: string }): Promise<Outcome> {
  const [target] = await db.select().from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  const was = target.activeSignedInAt !== null;
  if (was === input.on) return { ok: true };
  await db.update(targets).set({ activeSignedInAt: input.on ? clock.now() : null, activeSignedInBy: input.on ? input.userId : null, updatedAt: clock.now() }).where(eq(targets.id, target.id));
  await logAction(db, clock, { action: input.on ? "target.active_signed_in_allowed" : "target.active_signed_in_stopped", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { baseUrl: target.baseUrl, profile: target.profile, ...(input.on ? { told: ACTIVE_CONSENT } : {}) } });
  return { ok: true };
}

export async function setActiveDeep(db: Db, clock: Clock, input: { targetId: string; on: boolean; userId: string }): Promise<Outcome> {
  const [target] = await db.select().from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  if ((target.activeDeepAt !== null) === input.on) return { ok: true };
  await db.update(targets).set({ activeDeepAt: input.on ? clock.now() : null, activeDeepBy: input.on ? input.userId : null, updatedAt: clock.now() }).where(eq(targets.id, target.id));
  await logAction(db, clock, { action: input.on ? "target.active_deep_allowed" : "target.active_deep_stopped", subjectType: "target", subjectId: target.id, projectId: target.projectId, userId: input.userId, detail: { baseUrl: target.baseUrl, profile: target.profile, ...(input.on ? { told: DEEP_CONSENT } : {}) } });
  return { ok: true };
}
