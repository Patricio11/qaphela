import type { PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";

/**
 * Whether a run of the payment checks looked for a payment finding. Pure.
 *
 * The step runs to its end also where the honest payment did not go through, or where one case could not be
 * judged: it then says so, and reports nothing for that case. For a retest that is not "looked for and not
 * seen". So the cases behind the rule of the finding are read out of the facts of the run, and only where
 * each was tried and judged does the run count as having looked.
 */

type Kind = "callbacks" | "amounts" | "returns" | "races" | "whose";

/** The cases behind each rule, as the builders of the findings group them (`payment-*.ts`). */
const CASES: Readonly<Record<string, { kind: Kind; checks: readonly string[] }>> = {
  "payment-callback:signature": { kind: "callbacks", checks: ["unsigned", "mismatched", "tampered"] },
  "payment-callback:replay": { kind: "callbacks", checks: ["old"] },
  "payment-callback:idempotency": { kind: "callbacks", checks: ["twice"] },
  "payment-amount:client": { kind: "amounts", checks: ["client-amount", "client-currency", "free-order"] },
  "payment-amount:unchecked": { kind: "amounts", checks: ["unchecked"] },
  "payment-return:marks-paid": { kind: "returns", checks: ["marks-paid"] },
  "payment-race:voucher": { kind: "races", checks: ["voucher"] },
  "payment-race:refund": { kind: "races", checks: ["refund"] },
  "payment-whose:other-read": { kind: "whose", checks: ["other-read"] },
  "payment-whose:other-cancel": { kind: "whose", checks: ["other-cancel"] },
  "payment-whose:other-refund": { kind: "whose", checks: ["other-refund"] },
};

/** The rules of the payment checks that this file knows. */
export const PAYMENT_RULES: readonly string[] = Object.keys(CASES);

/**
 * `rules`: the rules that reported the finding. `facts`: what the payment checks of the run came to, or
 * undefined when it kept none. Null: no rule is of the payment checks, or every case behind them was tried
 * and judged. Otherwise one sentence that says why the run did not look.
 */
export function paymentNotLooked(rules: readonly string[], facts: PaymentFacts | undefined): string | null {
  const own = rules.filter((rule) => rule in CASES);
  if (own.length === 0) return null;
  if (!facts) return "The payment checks of the retest left no record of what they tried.";
  if (!facts.worked) return `The honest payment of the retest did not go through, so no case was tried.${facts.notes.length > 0 ? ` ${facts.notes.join(" ")}` : ""}`;
  for (const rule of own) {
    const { kind, checks } = CASES[rule] as { kind: Kind; checks: readonly string[] };
    const results: readonly { check: string; outcome: "weak" | "sound" | "unknown"; detail: string }[] = facts[kind] ?? [];
    for (const check of checks) {
      const one = results.find((result) => result.check === check);
      if (!one) return "The payment checks of the retest ran, but the case of this finding was not tried: the settings of the target no longer ask for it, or an earlier case stopped the run.";
      if (one.outcome === "unknown") return `The payment checks of the retest ran, but the case of this finding could not be judged. ${one.detail}`;
    }
  }
  return null;
}
