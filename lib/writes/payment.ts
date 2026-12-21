import { eq } from "drizzle-orm";
import type { Db } from "@/db/client";
import { paymentChecks, scanIdentities, targets } from "@/db/schema";
import type { ActionResult } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { VaultError } from "@/lib/vault";
import type { PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import { type PaymentInput, paymentOf } from "./payment-input";
import { type KnownIdentity, paymentProblemOn } from "./payment-permission";
import { openPaymentSecrets, type PaymentSecrets, sealPaymentSecrets, secretsProblem } from "./payment-secrets";

/**
 * The payment checks of a target (Phase 6B): their settings, confirmed by a person, or removed. Every change
 * is audited, without a secret. Only `paymentSecretsOf` reads the two encrypted columns, and only the worker
 * calls it.
 */

interface Who {
  targetId: string;
  userId: string;
}

/** What may be shown and compared. The encrypted columns are not selected. */
const SHOWN = { targetId: paymentChecks.targetId, projectId: paymentChecks.projectId, settings: paymentChecks.settings, confirmedAt: paymentChecks.confirmedAt, confirmedBy: paymentChecks.confirmedBy, updatedAt: paymentChecks.updatedAt };

export async function paymentRow(db: Db, targetId: string) {
  const [row] = await db.select(SHOWN).from(paymentChecks).where(eq(paymentChecks.targetId, targetId)).limit(1);
  return row ?? null;
}

/** The confirmed settings, and when they and the secrets were last saved. A person's yes to a scan is bound to both. */
export async function confirmedPayment(db: Db, targetId: string): Promise<{ settings: PaymentFlowConfig; savedAt: string } | null> {
  const row = await paymentRow(db, targetId);
  return row?.confirmedAt ? { settings: row.settings, savedAt: row.updatedAt.toISOString() } : null;
}

/** The identities of a target, as far as the payment checks ask. */
export async function identitiesOf(db: Db, targetId: string): Promise<KnownIdentity[]> {
  return db.select({ id: scanIdentities.id, enabled: scanIdentities.enabled }).from(scanIdentities).where(eq(scanIdentities.targetId, targetId));
}

/**
 * For the worker alone, and for the one step that needs them. Null when there is no confirmed check. Throws a
 * VaultError when they were saved for another address of the stand-in, or with another key.
 */
export async function paymentSecretsOf(db: Db, targetId: string): Promise<PaymentSecrets | null> {
  const [row] = await db.select().from(paymentChecks).where(eq(paymentChecks.targetId, targetId)).limit(1);
  if (!row?.confirmedAt) return null;
  return openPaymentSecrets({ webhookSecret: row.webhookSecret, controlToken: row.controlToken }, { targetId, provider: row.settings.provider });
}

/** Both left empty: keep the ones that are saved. They are never handed back to a form, so this is how they stay. */
export const keepsSecrets = (secrets: PaymentSecrets): boolean => secrets.webhookSecret === "" && secrets.controlToken === "";

/**
 * Save the settings and both secrets, as confirmed. The secrets are kept as they are only when both fields are
 * left empty and the stand-in is at the same address: saved ones are bound to that address and would not decrypt
 * for another. Either way it is another question for a scan, and takes a new yes.
 */
export async function confirmPayment(db: Db, clock: Clock, who: Who, input: PaymentInput, secrets: PaymentSecrets, confirmed: boolean): Promise<ActionResult> {
  const [target] = await db.select().from(targets).where(eq(targets.id, who.targetId)).limit(1);
  if (!target) return { ok: false, error: "No such target." };
  const read = paymentOf(input);
  if (!read.ok) return { ok: false, error: "Check the marked fields.", fieldErrors: read.fieldErrors };
  const problem = paymentProblemOn(target, read.config, await identitiesOf(db, target.id));
  if (problem) return { ok: false, error: problem };
  const [saved] = await db.select({ settings: paymentChecks.settings }).from(paymentChecks).where(eq(paymentChecks.targetId, target.id)).limit(1);
  const kept = keepsSecrets(secrets) && saved !== undefined && new URL(saved.settings.provider).origin === new URL(read.config.provider).origin;
  if (keepsSecrets(secrets) && saved && !kept) return { ok: false, error: "Check the marked fields.", fieldErrors: { webhookSecret: "The address of the stand-in changed, so its secrets have to be entered again.", controlToken: "Enter the token again too." } };
  const wrong = kept ? null : secretsProblem(secrets);
  if (wrong) return { ok: false, error: "Check the marked fields.", fieldErrors: wrong };
  if (confirmed !== true) return { ok: false, error: "Check the marked fields.", fieldErrors: { confirmed: "Tick the box to confirm that the provider is the stand-in and that no real money can move." } };
  let sealed: Partial<ReturnType<typeof sealPaymentSecrets>> = {};
  try {
    if (!kept) sealed = sealPaymentSecrets(secrets, { targetId: target.id, provider: read.config.provider });
  } catch (error) {
    return { ok: false, error: error instanceof VaultError ? error.message : "The payment checks were not saved." };
  }
  const now = clock.now();
  const values = { settings: read.config, ...sealed, confirmedAt: now, confirmedBy: who.userId, updatedAt: now };
  if (kept) await db.update(paymentChecks).set(values).where(eq(paymentChecks.targetId, target.id));
  else await db.insert(paymentChecks).values({ ...values, webhookSecret: sealed.webhookSecret ?? "", controlToken: sealed.controlToken ?? "", projectId: target.projectId, targetId: target.id, createdAt: now }).onConflictDoUpdate({ target: paymentChecks.targetId, set: values });
  const { provider, card, owner, other, order, pay, webhook, returnPath, voucher, refundPath, cancelPath } = read.config;
  await logAction(db, clock, {
    action: "payment_check.confirmed",
    subjectType: "target",
    subjectId: target.id,
    projectId: target.projectId,
    userId: who.userId,
    // Of the card its last four digits, as the stand-in keeps it. Of the secrets nothing.
    detail: { provider, cardLast4: card.replace(/\D/g, "").slice(-4), owner, other: other ?? null, order: `POST ${order.path}`, pay: `POST ${pay.path}`, webhook, returnPath: returnPath ?? null, voucher: voucher !== undefined, refund: refundPath ?? null, cancel: cancelPath ?? null, secretsReplaced: !kept },
  });
  return { ok: true, value: undefined };
}

export async function removePayment(db: Db, clock: Clock, who: Who): Promise<ActionResult> {
  const [removed] = await db.delete(paymentChecks).where(eq(paymentChecks.targetId, who.targetId)).returning({ projectId: paymentChecks.projectId, settings: paymentChecks.settings });
  if (!removed) return { ok: false, error: "There is no payment check on this target." };
  await logAction(db, clock, { action: "payment_check.removed", subjectType: "target", subjectId: who.targetId, projectId: removed.projectId, userId: who.userId, detail: { provider: removed.settings.provider } });
  return { ok: true, value: undefined };
}
