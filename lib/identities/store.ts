import { randomUUID } from "node:crypto";
import { and, count, eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { scanIdentities, targets } from "@/db/schema";
import type { ActionResult } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { encryptSecret, identityContext, otpContext } from "@/lib/vault";
import { readOtpKey } from "@/scanner-images/egress-proxy/otp";
import { type IdentityInput, MAX_IDENTITIES, validateIdentity } from "./validate";

const isDuplicate = (error: unknown): boolean => {
  for (let at = error; at instanceof Error; at = at.cause) if ((at as { code?: string }).code === "23505") return true;
  return false;
};

/**
 * Create or edit a scan identity. The credential is encrypted before it reaches a query, and neither
 * the result nor the audit row says anything about it beyond whether it was replaced (Rules 9 and 10).
 */
export async function saveIdentity(db: Db, clock: Clock, request: { targetId: string; identityId?: string; userId: string; input: IdentityInput }): Promise<ActionResult<{ id: string }>> {
  const [target] = await db.select().from(targets).where(eq(targets.id, request.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  const [before] = request.identityId
    ? await db.select().from(scanIdentities).where(and(eq(scanIdentities.id, request.identityId), eq(scanIdentities.targetId, target.id))).limit(1)
    : [];
  if (request.identityId && !before) return { ok: false, error: "No such identity." };

  const validation = validateIdentity(request.input, target, before ?? null);
  if (!validation.ok) return { ok: false, error: "Check the marked fields.", fieldErrors: validation.fieldErrors };
  if (!before) {
    const [existing] = await db.select({ n: count() }).from(scanIdentities).where(eq(scanIdentities.targetId, target.id));
    if ((existing?.n ?? 0) >= MAX_IDENTITIES) return { ok: false, error: `A target can have at most ${MAX_IDENTITIES} identities. Remove one first.` };
  }

  const { secret, otpSecret, ...value } = validation.value;
  if (otpSecret !== null && otpSecret !== "keep" && !readOtpKey(otpSecret)) {
    return { ok: false, error: "Check the marked fields.", fieldErrors: { otpSecret: "This is not a setup key. It is letters A to Z and digits 2 to 7, or an address that starts with otpauth://totp." } };
  }
  const now = clock.now();
  const id = before?.id ?? randomUUID();
  const origin = new URL(target.baseUrl).origin;
  const credential = secret === null ? {} : { secret: encryptSecret(secret, identityContext(id, origin)), origin };
  const otp = otpSecret === "keep" ? {} : { otpSecret: otpSecret === null ? null : encryptSecret(otpSecret, otpContext(id, origin)) };
  try {
    if (before) {
      // The last result was about the old settings, so it is cleared.
      await db
        .update(scanIdentities)
        .set({ ...value, ...credential, ...otp, testAccountConfirmedAt: now, lastLoginAt: null, lastLoginOk: null, lastLoginNote: null, checkRequestedAt: null, updatedAt: now })
        .where(eq(scanIdentities.id, before.id));
    } else {
      if (!credential.secret) return { ok: false, error: "Enter the credential." };
      await db.insert(scanIdentities).values({ ...value, ...otp, id, projectId: target.projectId, targetId: target.id, secret: credential.secret, origin, testAccountConfirmedAt: now, createdBy: request.userId, createdAt: now, updatedAt: now });
    }
  } catch (error) {
    if (isDuplicate(error)) return { ok: false, error: "Check the marked fields.", fieldErrors: { label: "This target already has an identity with that label." } };
    throw error;
  }
  await logAction(db, clock, {
    action: before ? "identity.updated" : "identity.created",
    subjectType: "identity",
    subjectId: id,
    projectId: target.projectId,
    userId: request.userId,
    detail: { targetId: target.id, label: value.label, role: value.role, kind: value.kind, enabled: value.enabled, testAccountConfirmed: true, twoFactor: otpSecret !== null, ...(before ? { credentialReplaced: secret !== null } : {}) },
  });
  return { ok: true, value: { id } };
}
