import { decryptSecret, encryptSecret } from "@/lib/vault";
import { secretProblem } from "@/scanner-images/egress-proxy/payment-rules";

/**
 * The two secrets of the stand-in provider (Rule 9): the secret its messages are signed with, and the token
 * for its record of calls. They are encrypted with the vault, each bound to the target, the address of the
 * stand-in and what it is for. Copied to another target, swapped with each other, or left behind when the
 * address of the stand-in changes, they no longer decrypt.
 *
 * They are opened only by the worker, for the one step that needs them, and go to the proxy on its standard
 * input. They are never in the settings of a scan, in an environment variable, in a log or in an answer to
 * the browser.
 */

export interface PaymentSecrets {
  webhookSecret: string;
  controlToken: string;
}

/** As the database keeps them: `v1:` and the ciphertext. */
export interface SealedPaymentSecrets {
  webhookSecret: string;
  controlToken: string;
}

const PARTS = { webhookSecret: "webhook", controlToken: "control" } as const;

/** What a secret of the stand-in is bound to. */
export const paymentContext = (targetId: string, provider: string, part: keyof PaymentSecrets): string => `${targetId}|${new URL(provider).origin}|payment-${PARTS[part]}`;

/** What is wrong with what a person entered, by field, or null. */
export function secretsProblem(secrets: PaymentSecrets): Record<string, string> | null {
  const errors: Record<string, string> = {};
  const webhook = secretProblem(secrets.webhookSecret, "The secret for the messages");
  const control = secretProblem(secrets.controlToken, "The token for the record");
  if (webhook) errors.webhookSecret = webhook;
  if (control) errors.controlToken = control;
  // One value for both would let the application under test, which knows the first, read the record.
  if (!webhook && !control && secrets.webhookSecret === secrets.controlToken) errors.controlToken = "The token for the record has to be another value than the secret for the messages. The application under test knows that one.";
  return Object.keys(errors).length > 0 ? errors : null;
}

export function sealPaymentSecrets(secrets: PaymentSecrets, bound: { targetId: string; provider: string }, key?: string): SealedPaymentSecrets {
  const seal = (part: keyof PaymentSecrets) => encryptSecret(secrets[part], paymentContext(bound.targetId, bound.provider, part), key ?? process.env.QAPHELA_SECRET_KEY);
  return { webhookSecret: seal("webhookSecret"), controlToken: seal("controlToken") };
}

/** Throws a VaultError when they were saved for another target or another stand-in, or with another key. */
export function openPaymentSecrets(sealed: SealedPaymentSecrets, bound: { targetId: string; provider: string }, key?: string): PaymentSecrets {
  const open = (part: keyof PaymentSecrets) => decryptSecret(sealed[part], paymentContext(bound.targetId, bound.provider, part), key ?? process.env.QAPHELA_SECRET_KEY);
  return { webhookSecret: open("webhookSecret"), controlToken: open("controlToken") };
}
