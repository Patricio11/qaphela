import { describe, expect, it } from "vitest";
import { PAYMENT_NOT_BUILT, paymentFlowWords } from "@/lib/scan/payment-flow-sentences";
import type { PaymentFacts } from "@/scanner-images/egress-proxy/payment-rules";

/** The words of the honest payment, shared by the summary of the step and the panel on the page of the scan. */

const paid: PaymentFacts = { worked: true, baseline: { amount: 15000, currency: "ZAR", cardLast4: "4444", messageStatus: 200 }, notes: [], standIn: { merchant: 1, payer: 1, messages: 1 } };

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

  it("never hold more of a card than its last four digits, and promise no safety", () => {
    const words = paymentFlowWords({ ...paid, baseline: { ...paid.baseline!, cardLast4: "4242" } });
    expect(JSON.stringify(words)).not.toMatch(/\d{12,19}/);
    expect(PAYMENT_NOT_BUILT).toContain("says nothing about how safe the payments of this target are");
  });
});
