import { describe, expect, it } from "vitest";
import { amountDrafts } from "@/lib/engine/payment-amount";
import { callbackDrafts } from "@/lib/engine/payment-callbacks";
import { PAYMENT_RULES, paymentNotLooked } from "@/lib/engine/payment-looked";
import { raceDrafts } from "@/lib/engine/payment-race";
import { returnDrafts } from "@/lib/engine/payment-return";
import { whoseDrafts } from "@/lib/engine/payment-whose";
import { AMOUNT_CHECKS, CALLBACK_CHECKS, type PaymentFacts, RACE_CHECKS, RETURN_CHECKS, WHOSE_CHECKS } from "@/scanner-images/egress-proxy/payment-rules";

type Outcome = "weak" | "sound" | "unknown";
const each = <T extends string>(checks: readonly T[], outcome: Outcome) => checks.map((check) => ({ check, outcome, detail: `The case ${check} was ${outcome}.` }));
const facts = (outcome: Outcome, more: Partial<PaymentFacts> = {}): PaymentFacts =>
  ({ worked: true, notes: [], callbacks: each(CALLBACK_CHECKS, outcome), amounts: each(AMOUNT_CHECKS, outcome), returns: each(RETURN_CHECKS, outcome), races: each(RACE_CHECKS, outcome), whose: each(WHOSE_CHECKS, outcome), ...more }) as PaymentFacts;

describe("whether a run of the payment checks looked for a finding", () => {
  it("knows every rule that the payment checks report, and no other", () => {
    const at = { origin: "http://shop:8080", webhook: "/webhooks/pay", orderPath: "/api/orders", returnPath: "/pay/return", refundPath: "/api/orders/{order}/refund", cancelPath: "/api/orders/{order}/cancel", readPath: "/api/orders/{order}", voucher: { redeem: { path: "/api/vouchers/redeem" } } };
    const weak = facts("weak");
    const reported = [...callbackDrafts(weak, at), ...amountDrafts(weak, at), ...returnDrafts(weak, at), ...raceDrafts(weak, at as never), ...whoseDrafts(weak, at)].map((draft) => draft.ruleId);
    expect([...new Set(reported)].sort()).toEqual([...PAYMENT_RULES].sort());
  });

  it("says nothing of a finding of another step", () => {
    expect(paymentNotLooked(["zap:40018", "headers:hsts"], undefined)).toBeNull();
  });

  it("looked, where every case behind the rule was tried and judged", () => {
    for (const rule of PAYMENT_RULES) {
      expect(paymentNotLooked([rule], facts("sound"))).toBeNull();
      expect(paymentNotLooked([rule], facts("weak"))).toBeNull();
    }
  });

  it("did not look, where the honest payment did not go through", () => {
    expect(paymentNotLooked(["payment-race:refund"], { ...facts("sound"), worked: false, notes: ["The order did not read as paid."] })).toBe("The honest payment of the retest did not go through, so no case was tried. The order did not read as paid.");
    expect(paymentNotLooked(["payment-race:refund"], undefined)).toBe("The payment checks of the retest left no record of what they tried.");
  });

  it("did not look, where the case of the finding could not be judged or was not tried", () => {
    const unknown = facts("sound", { whose: [{ check: "other-refund", outcome: "unknown", detail: "The order was refunded already." }] });
    expect(paymentNotLooked(["payment-whose:other-refund"], unknown)).toBe("The payment checks of the retest ran, but the case of this finding could not be judged. The order was refunded already.");
    expect(paymentNotLooked(["payment-whose:other-read"], unknown)).toBe("The payment checks of the retest ran, but the case of this finding was not tried: the settings of the target no longer ask for it, or an earlier case stopped the run.");
    // Another case of the same run was judged, and its finding is looked for.
    expect(paymentNotLooked(["payment-race:refund"], unknown)).toBeNull();
    // A finding of three cases is looked for only when all three were judged.
    const two = facts("sound", { callbacks: [...each(["unsigned", "mismatched"] as const, "sound"), { check: "tampered", outcome: "unknown", detail: "No answer came." }] });
    expect(paymentNotLooked(["payment-callback:signature"], two)).toBe("The payment checks of the retest ran, but the case of this finding could not be judged. No answer came.");
    // A fact list that an older proxy did not send reads as not tried.
    expect(paymentNotLooked(["payment-callback:replay"], { ...facts("sound"), callbacks: undefined } as never)).toContain("was not tried");
  });
});
