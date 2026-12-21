import type { PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";

const count = (n: number, one: string) => `${n} ${one}${n === 1 ? "" : "s"}`;

/** What the payment checks still cannot say. The same words in the summary of the step and on the page of the scan. */
export const PAYMENT_REMAINING = "The amount, the return page, the same request twice at once, and whose payment it is, are not checked yet, so this does not yet say everything about how safe the payments of this target are.";

export interface PaymentFlowWords {
  /** Did the honest payment go through, in one sentence. */
  outcome: string;
  /** The two halves of the proof: what the buyer read back, and what the stand-in's own record holds. Empty where it did not go through. */
  proof: string[];
  /** What the stand-in's record shows of the calls during the check, whichever way it went. */
  record: string;
}

/**
 * The honest payment of a scan in words (scanner-images/egress-proxy/payment-check.ts). Pure. The facts hold no
 * card number, no secret and no body, so neither do the words: of the card only its last four digits.
 */
export function paymentFlowWords(facts: PaymentFacts): PaymentFlowWords {
  const record = `The stand-in's own record shows ${count(facts.standIn.merchant, "call")} of the application, ${count(facts.standIn.payer, "call")} of a payer and ${count(facts.standIn.messages, "message")} to the application during the check.`;
  if (!facts.worked || !facts.baseline) return { outcome: "The honest payment did not go through, so nothing can be concluded.", proof: [], record };
  const { amount, currency, cardLast4, messageStatus } = facts.baseline;
  return {
    outcome: `The honest payment went through: an order was paid at the stand-in provider with the test card that ends in ${cardLast4}, ${(amount / 100).toFixed(2)} ${currency}.`,
    proof: ["The buyer read the order back as paid.", `The stand-in's record shows the payment as paid, and its message to the target as taken (${messageStatus}).`],
    record,
  };
}

export interface PaymentCallbackWords {
  /** The provider's message check in one sentence. Empty where it did not run. */
  summary: string;
  /** One sentence for each case that was tried. */
  lines: string[];
}

/**
 * The provider's message (webhook) check in words (scanner-images/egress-proxy/payment-check.ts). Pure. The
 * facts hold no secret, signature or body, so neither do the words.
 */
export function paymentCallbackWords(facts: Pick<PaymentFacts, "callbacks">): PaymentCallbackWords {
  // A scan from before this check was built has no callbacks in its stored facts.
  const callbacks = facts.callbacks ?? [];
  if (callbacks.length === 0) return { summary: "The provider's message was not checked.", lines: [] };
  const of = (outcome: string) => callbacks.filter((one) => one.outcome === outcome).length;
  return {
    summary: `The provider's message check: ${count(of("weak"), "weak point")}, ${of("sound")} held, ${of("unknown")} not judged.`,
    lines: callbacks.map((one) => one.detail),
  };
}
