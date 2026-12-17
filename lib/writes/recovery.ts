import { and, desc, eq, sql } from "drizzle-orm";
import type { Db } from "@/db/client";
import { type IdentitySettings, recoveryChecks, scanIdentities, scans, targets } from "@/db/schema";
import type { ActionResult } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import type { IdentityKind } from "@/lib/engine/types";
import type { LeftToken, RecoveryConfig } from "@/scanner-images/egress-proxy/recovery-rules";
import { disposableProblem, recoveryProblemOn } from "./permission";
import { type RecoveryInput, recoveryOf } from "./recovery-input";

/** The account recovery check of a target: its settings, confirmed by a person, or removed. Every change is audited. */

interface Who {
  targetId: string;
  userId: string;
}

export async function recoveryRow(db: Db, targetId: string) {
  const [row] = await db.select().from(recoveryChecks).where(eq(recoveryChecks.targetId, targetId)).limit(1);
  return row ?? null;
}

export async function confirmedRecovery(db: Db, targetId: string): Promise<RecoveryConfig | null> {
  const row = await recoveryRow(db, targetId);
  return row?.confirmedAt ? row.settings : null;
}

/** The token that the last recovery check of this target left unused, for the next one to try. Only the last: every check asks for new ones. */
export async function leftToken(db: Db, targetId: string): Promise<LeftToken | null> {
  const [last] = await db
    .select({ summary: scans.summary })
    .from(scans)
    .where(and(eq(scans.targetId, targetId), sql`${scans.summary}->'recovery' is not null`))
    .orderBy(desc(scans.startedAt))
    .limit(1);
  return last?.summary?.recovery?.left ?? null;
}

/** The names the scan identities sign in with. The throwaway account is none of them: its password is thrown away. */
export async function signInNames(db: Db, targetId: string): Promise<string[]> {
  const rows = await db.select({ settings: scanIdentities.settings }).from(scanIdentities).where(eq(scanIdentities.targetId, targetId));
  return rows.flatMap((row) => row.settings.username ?? []);
}

/** How an identity signs in, without anything that says who it is. */
function signInOf(kind: IdentityKind, settings: IdentitySettings): RecoveryConfig["signIn"] | null {
  const { loginPath, usernameField, passwordField, tokenField, checkPath, checkText } = settings;
  if ((kind !== "json" && kind !== "form") || !loginPath || !usernameField || !passwordField || settings.otpField) return null;
  return { kind, loginPath, usernameField, passwordField, checkPath, ...(tokenField ? { tokenField } : {}), ...(checkText ? { checkText } : {}) };
}

export async function confirmRecovery(db: Db, clock: Clock, who: Who, input: RecoveryInput, confirmed: boolean): Promise<ActionResult> {
  const [target] = await db.select().from(targets).where(eq(targets.id, who.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  const closed = disposableProblem(target);
  if (closed) return { ok: false, error: `${closed} Account recovery is tested only on a disposable target.` };
  const identities = await db.select().from(scanIdentities).where(eq(scanIdentities.targetId, target.id));
  const like = identities.find((one) => one.id === input.identityId);
  const signIn = like ? signInOf(like.kind, like.settings) : null;
  if (!like || !signIn) return { ok: false, error: "Check the marked fields.", fieldErrors: { identityId: "Choose an identity that signs in with a form or with JSON, without a two-factor code." } };
  const read = recoveryOf(input, signIn);
  if (!read.ok) return { ok: false, error: "Check the marked fields.", fieldErrors: read.fieldErrors };
  const problem = recoveryProblemOn(target, read.config, identities.flatMap((one) => one.settings.username ?? []));
  if (problem) return { ok: false, error: problem };
  if (confirmed !== true) return { ok: false, error: "Check the marked fields.", fieldErrors: { confirmed: "Tick the box to confirm that this account can be thrown away." } };
  const now = clock.now();
  const values = { settings: read.config, identityId: like.id, confirmedAt: now, confirmedBy: who.userId, updatedAt: now };
  await db.insert(recoveryChecks).values({ ...values, projectId: target.projectId, targetId: target.id, createdAt: now }).onConflictDoUpdate({ target: recoveryChecks.targetId, set: values });
  const { email, second, lifetimeMinutes, wrongCodes, mailbox, request, reset } = read.config;
  await logAction(db, clock, {
    action: "recovery_check.confirmed",
    subjectType: "target",
    subjectId: target.id,
    projectId: target.projectId,
    userId: who.userId,
    detail: { account: email, second: second ?? null, lifetimeMinutes: lifetimeMinutes ?? null, wrongCodes: wrongCodes ?? null, mailbox, request: `POST ${request.path}`, reset: `POST ${reset.path}` },
  });
  return { ok: true, value: undefined };
}

export async function removeRecovery(db: Db, clock: Clock, who: Who): Promise<ActionResult> {
  const [removed] = await db.delete(recoveryChecks).where(eq(recoveryChecks.targetId, who.targetId)).returning();
  if (!removed) return { ok: false, error: "There is no recovery check on this target." };
  await logAction(db, clock, { action: "recovery_check.removed", subjectType: "target", subjectId: who.targetId, projectId: removed.projectId, userId: who.userId, detail: { account: removed.settings.email } });
  return { ok: true, value: undefined };
}
