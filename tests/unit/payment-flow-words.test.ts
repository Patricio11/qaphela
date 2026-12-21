import { describe, expect, it } from "vitest";
import { PAYMENT_REMAINING, paymentCallbackWords, paymentFlowWords } from "@/lib/scan/payment-flow-sentences";
import type { PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";

/** The words of the honest payment, shared by the summary of the step and the panel on the page of the scan. */

const paid: PaymentFacts = { worked: true, baseline: { amount: 15000, currency: "ZAR", cardLast4: "4444", messageStatus: 200 }, callbacks: [], notes: [], standIn: { merchant: 1, payer: 1, messages: 1 } };

describe("the words of the honest payment", () => {
  it("say what was paid, with the last four digits of the card, and both halves of the proof", () => {
    const words = paymentFlowWords(paid);
    expect(words.outcome).toBe("The honest payment went through: an order was paid at the stand-in provider with the test card that ends in 4444, 150.00 ZAR.");
    expect(words.proof).toEqual(["The buyer read the order back as paid.", "The stand-in's record shows the payment as paid, and its message to the target as taken (200)."]);
    expect(words.record).toBe("The stand-in's own record shows 1 call of the application, 1 call of a payer and 1 message to the application during the check.");
  });

  it("claim no proof where the payment did not go through, and still say what the stand-in saw", () => {
    for (const facts of [{ ...paid, worked: false }, { ...paid, baseline: null }]) {
      const words = paymentFlowWords({ ...facts, standIn: { merchant: 0, payer: 0, messages: 2 } });
      expect(words.outcome).toBe("The honest payment did not go through, so nothing can be concluded.");
      expect(words.proof).toEqual([]);
      expect(words.record).toContain("0 calls of the application, 0 calls of a payer and 2 messages");
    }
  });

  it("never hold more of a card than its last four digits, and promise no safety yet", () => {
    const words = paymentFlowWords({ ...paid, baseline: { ...paid.baseline!, cardLast4: "4242" } });
    expect(JSON.stringify(words)).not.toMatch(/\d{12,19}/);
    expect(PAYMENT_REMAINING).toContain("does not yet say everything about how safe the payments of this target are");
  });

  it("count the provider's message check by its outcomes, and list each case", () => {
    const facts: PaymentFacts = {
      ...paid,
      callbacks: [
        { check: "unsigned", outcome: "weak", detail: "A message of the provider with no signature was believed." },
        { check: "old", outcome: "sound", detail: "A message of the provider from outside the tolerance window was refused." },
        { check: "twice", outcome: "unknown", detail: "The same message twice was not tried: it needs a top-up order and the balance." },
      ],
    };
    const words = paymentCallbackWords(facts);
    expect(words.summary).toBe("The provider's message check: 1 weak point, 1 held, 1 not judged.");
    expect(words.lines).toHaveLength(3);
    expect(paymentCallbackWords({ callbacks: [] }).summary).toBe("The provider's message was not checked.");
  });
});
