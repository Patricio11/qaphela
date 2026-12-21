import { describe, expect, it } from "vitest";
import { fixedTogether, type Placed, TOGETHER } from "@/lib/engine/fixed-together";
import { PAYMENT_RULES } from "@/lib/engine/payment-looked";
import { LINES } from "@/lib/engine/same-weakness";

const SHOP = "http://shop:8080";
function finding(id: string, rule: string, path: string, method = "POST", more: Partial<Placed> = {}): Placed {
  return { id, rules: [rule], location: { kind: "url", value: SHOP + path, method }, lastSeenScanId: "scan-1", ...more };
}
/** `a+b`: a names b. Each pair is there both ways. */
const pairs = (findings: Placed[]) => fixedTogether(findings).map((one) => `${one.findingId}+${one.otherId}`);

/** The eleven findings of the copy with every planted case, where the checks put them. */
const ALL: Placed[] = [
  finding("sig", "payment-callback:signature", "/webhooks/pay"),
  finding("old", "payment-callback:replay", "/webhooks/pay"),
  finding("twice", "payment-callback:idempotency", "/webhooks/pay"),
  finding("unchecked", "payment-amount:unchecked", "/webhooks/pay"),
  finding("client", "payment-amount:client", "/api/orders"),
  finding("return", "payment-return:marks-paid", "/pay/return", "GET"),
  finding("voucher", "payment-race:voucher", "/api/vouchers/redeem"),
  finding("race", "payment-race:refund", "/api/orders/1/refund"),
  finding("read", "payment-whose:other-read", "/api/orders/1", "GET"),
  finding("cancel", "payment-whose:other-cancel", "/api/orders/1/cancel"),
  finding("refund", "payment-whose:other-refund", "/api/orders/1/refund"),
];

describe("weaknesses of one piece of code", () => {
  it("joins the four faults of the handler of the provider's message, each to each", () => {
    const handler = ["sig", "old", "twice", "unchecked"];
    const got = pairs(ALL).filter((pair) => handler.includes(pair.split("+")[0] ?? ""));
    expect(got).toHaveLength(12);
    for (const one of handler) for (const other of handler) if (one !== other) expect(got).toContain(`${one}+${other}`);
  });

  it("joins the refund that is taken twice with the refund that a stranger takes, and the three faults of whose order it is", () => {
    const of = (id: string) => fixedTogether(ALL).filter((one) => one.findingId === id).map((one) => `${one.otherId}:${one.code}`);
    expect(of("race")).toEqual(["refund:refund"]);
    // The first line that joins a pair says why: the stranger's refund is joined to the race by the refund, and to the others by the check of whose order it is.
    expect(of("refund").sort()).toEqual(["cancel:whose-order", "race:refund", "read:whose-order"]);
    expect(of("read").sort()).toEqual(["cancel:whose-order", "refund:whose-order"]);
  });

  it("joins nothing else: a finding alone in its code names nobody", () => {
    for (const alone of ["client", "return", "voucher"]) expect(pairs(ALL).filter((pair) => pair.includes(alone))).toEqual([]);
    expect(fixedTogether(ALL)).toHaveLength(12 + 2 + 6);
  });

  it("says what both are in and what to do there, in words", () => {
    const [one] = fixedTogether([finding("a", "payment-race:refund", "/api/orders/7/refund"), finding("b", "payment-whose:other-refund", "/api/orders/9/refund")]);
    expect(one).toEqual({
      findingId: "a",
      otherId: "b",
      code: "refund",
      about: "Both are in the code that refunds an order. Check that the order belongs to the account that asks, and record the refund and credit the wallet in one step that only one request can win. While either is missing, a refund can still be taken by the wrong account or more than once.",
    });
  });

  it("joins only what is at the same place: another address, another method and another server are other code", () => {
    expect(pairs([finding("a", "payment-callback:signature", "/webhooks/pay"), finding("b", "payment-callback:replay", "/webhooks/other")])).toEqual([]);
    expect(pairs([finding("a", "payment-callback:signature", "/webhooks/pay"), finding("b", "payment-callback:replay", "/webhooks/pay", "PUT")])).toEqual([]);
    const elsewhere: Placed = { id: "b", rules: ["payment-whose:other-cancel"], location: { kind: "url", value: "http://other:8080/api/orders/1/cancel", method: "POST" }, lastSeenScanId: "scan-1" };
    expect(pairs([finding("a", "payment-whose:other-read", "/api/orders/1", "GET"), elsewhere])).toEqual([]);
    expect(pairs([finding("a", "payment-callback:signature", "/webhooks/pay"), { id: "b", rules: ["payment-callback:replay"], location: { kind: "file", value: "app/webhooks.ts" }, lastSeenScanId: "scan-1" }])).toEqual([]);
  });

  it("does not join a finding that the last scan did not see again: it may be repaired", () => {
    expect(pairs([finding("a", "payment-callback:signature", "/webhooks/pay"), finding("b", "payment-callback:replay", "/webhooks/pay", "POST", { lastSeenScanId: "scan-0" })])).toEqual([]);
  });

  it("joins nothing by a rule that is not in the table, and no finding to itself", () => {
    expect(pairs([finding("a", "zap:40018", "/webhooks/pay"), finding("b", "payment-callback:replay", "/webhooks/pay")])).toEqual([]);
    expect(pairs([{ ...finding("a", "payment-callback:signature", "/webhooks/pay"), rules: ["payment-callback:signature", "payment-callback:replay"] }])).toEqual([]);
  });

  it("the table names only rules of the payment checks, and none that is also one weakness of two tools", () => {
    const sameWeakness = LINES.flatMap((line) => line.rules);
    for (const line of TOGETHER) {
      expect(line.rules.length).toBeGreaterThan(1);
      for (const rule of line.rules) {
        expect(PAYMENT_RULES).toContain(rule);
        expect(sameWeakness).not.toContain(rule);
      }
    }
  });
});
