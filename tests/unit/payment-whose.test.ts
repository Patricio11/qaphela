import { createHmac } from "node:crypto";
import type http from "node:http";
import { freePort } from "./free-port";
import { afterEach, describe, expect, it } from "vitest";
import type { ReceivedResponse, SentRequest } from "@/scanner-images/egress-proxy/identity";
import { type CallbackSend, checkPayment, type PaymentTools, type StandInRecord } from "@/scanner-images/egress-proxy/payment-check";
import type { PaymentFlowConfig, WhoseCheck } from "@/scanner-images/egress-proxy/payment-rules";
import { amountDrafts } from "@/lib/engine/payment-amount";
import { callbackDrafts } from "@/lib/engine/payment-callbacks";
import { raceDrafts } from "@/lib/engine/payment-race";
import { returnDrafts } from "@/lib/engine/payment-return";
import { whoseDrafts } from "@/lib/engine/payment-whose";
import { CONTROL_HEADER, createStandIn, type StandIn } from "@/scanner-images/pay-standin/standin";
import { createPayApp, PAY_USERS, PAY_WEAK } from "../fixtures/pay-app.mjs";

/**
 * The "whose payment" check (scanner-images/egress-proxy/payment-check.ts), against the stand-in and both copies
 * of the known-answer shop, over HTTP. A second identity (bob) asks for the buyer's (alice's) own order: to read
 * it, to cancel a fresh one of hers, and to refund the one the honest payment paid. On the copy that does not
 * check ownership each of these takes effect, and alice reads the change back; on the careful copy none does.
 *
 * The refund race runs first and uses the order the honest payment paid. So where a refund is configured the
 * stranger's refund is tried on an order from a second honest payment, with the same test card at the stand-in.
 */

const KEY = "key-of-the-merchant-0011";
const SECRET = "secret-for-messages-0011";
const CONTROL = "control-token-qaphela-11";
const AT_MS = 1_767_312_000_000;
const AT_SECONDS = Math.floor(AT_MS / 1000);

const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

const sign = (secret: string, timestamp: number, body: string): string => `t=${timestamp},v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;

async function pair(options: { fixed?: boolean; weak?: string[] } = {}) {
  const [shopPort, providerPort] = [await freePort(), await freePort()];
  const [shopUrl, providerUrl] = [`http://127.0.0.1:${shopPort}`, `http://127.0.0.1:${providerPort}`];
  const standIn: StandIn = createStandIn({ apiKey: KEY, webhookSecret: SECRET, controlToken: CONTROL, publicUrl: providerUrl, now: () => new Date(AT_MS) });
  const shop = createPayApp(shopPort, { ...options, publicUrl: shopUrl, delay: 15, now: () => AT_MS, provider: { url: providerUrl, key: KEY, secret: SECRET } });
  await listen(standIn.server, providerPort);
  await listen(shop, shopPort);
  open.push(standIn.server, shop);
  const loginAs = async (email: "alice" | "bob") => ((await (await fetch(`${shopUrl}/api/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email, password: PAY_USERS[email].password }) })).json()) as { token: string }).token;
  const [alice, bob] = [await loginAs("alice"), await loginAs("bob")];
  let changes = 0;
  const sendWith = (token: string) => async (request: SentRequest): Promise<ReceivedResponse> => {
    const answer = await fetch(shopUrl + request.path, { method: request.method, headers: { ...request.headers, authorization: `Bearer ${token}` }, ...(request.body === undefined ? {} : { body: request.body }) });
    return { status: answer.status, headers: {}, body: await answer.text(), ...(request.method === "GET" ? {} : { change: `change-${++changes}` }) };
  };
  const tools: PaymentTools = {
    send: sendWith(alice),
    sendAsOther: sendWith(bob),
    record: async () => {
      const answer = await fetch(`${providerUrl}/_standin/record`, { headers: { [CONTROL_HEADER]: CONTROL } });
      if (answer.status !== 200) throw new Error(`it answered ${answer.status}`);
      return (await answer.json()) as StandInRecord;
    },
    pay: async (payment, card) => {
      const answer = await fetch(`${providerUrl}/pay/${payment}`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `card=${card}`, redirect: "manual" });
      return { status: answer.status, location: answer.headers.get("location"), change: `change-${++changes}` };
    },
    callback: async (message: CallbackSend) => {
      const headers: Record<string, string> = { "content-type": "application/json" };
      if (message.sign) {
        const timestamp = AT_SECONDS - (message.sign.age === "old" ? 3600 : 0);
        const secret = message.sign.secret === "wrong" ? `${SECRET}~qaphela~not-the-secret` : SECRET;
        headers["x-standin-signature"] = sign(secret, timestamp, message.sign.over);
      }
      const answer = await fetch(shopUrl + message.path, { method: "POST", headers, body: message.body });
      return { status: answer.status, change: `change-${++changes}` };
    },
    seen: () => {},
    wait: () => new Promise((resolve) => setTimeout(resolve, 10)),
  };
  const config = (over: Partial<PaymentFlowConfig> = {}): PaymentFlowConfig & { origin: string } => ({
    provider: providerUrl,
    card: "4242424242424242",
    owner: "alice",
    other: "bob",
    currency: "ZAR",
    order: { path: "/api/orders", type: "json", fields: { sku: "basic" }, idField: "id" },
    pay: { path: "/api/orders/{order}/pay", urlField: "pay_url" },
    read: { path: "/api/orders/{order}", statusField: "status", paid: "paid" },
    webhook: "/webhooks/provider",
    wallet: { path: "/api/wallet", field: "balance" },
    refundPath: "/api/orders/{order}/refund",
    cancelPath: "/api/orders/{order}/cancel",
    origin: shopUrl,
    ...over,
  });
  return { shop, standIn, shopUrl, providerUrl, tools, config };
}

const outcomes = (facts: { whose: { check: WhoseCheck; outcome: string }[] }) => Object.fromEntries(facts.whose.map((one) => [one.check, one.outcome]));

describe("the whose-payment check", () => {
  it("finds the read, cancel and refund of another's order on the copy that does not check ownership, and builds three findings", async () => {
    const { shop, tools, config, shopUrl } = await pair({ weak: ["other-read", "other-cancel", "other-refund"] });
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcomes(facts)).toEqual({ "other-read": "weak", "other-cancel": "weak", "other-refund": "weak" });
    expect(shop.planted.strangers.length).toBeGreaterThanOrEqual(3);

    const drafts = whoseDrafts(facts, { origin: shopUrl, readPath: "/api/orders/{order}", cancelPath: "/api/orders/{order}/cancel", refundPath: "/api/orders/{order}/refund" });
    expect(drafts.map((one) => one.ruleId).sort()).toEqual(["payment-whose:other-cancel", "payment-whose:other-read", "payment-whose:other-refund"]);
    expect(drafts.find((one) => one.ruleId === "payment-whose:other-read")?.location.value).toBe(`${shopUrl}/api/orders/1`);
    expect(drafts.find((one) => one.ruleId === "payment-whose:other-refund")?.location.value).toBe(`${shopUrl}/api/orders/1/refund`);
    expect(drafts.find((one) => one.ruleId === "payment-whose:other-refund")?.severity).toBe("critical");
    expect(drafts.find((one) => one.ruleId === "payment-whose:other-read")?.severity).toBe("high");
    for (const draft of drafts) expect(draft.verification).toBe("verified");
  });

  it("finds nothing on the copy that checks ownership, builds no finding, and pays a second test payment for the refund only", async () => {
    const { standIn, tools, config, shopUrl } = await pair({ fixed: true });
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcomes(facts)).toEqual({ "other-read": "sound", "other-cancel": "sound", "other-refund": "sound" });
    expect(whoseDrafts(facts, { origin: shopUrl, readPath: "/api/orders/{order}", cancelPath: "/api/orders/{order}/cancel", refundPath: "/api/orders/{order}/refund" })).toEqual([]);
    // The refund race refunded the first order, so the stranger's refund was tried on a second one, which stays paid.
    expect([...standIn.payments.values()].filter((one) => one.status === "paid")).toHaveLength(2);
    // Without a refund to try there is no second payment.
    const alone = await pair({ fixed: true });
    await checkPayment(alone.config({ refundPath: undefined }), alone.tools);
    expect([...alone.standIn.payments.values()].filter((one) => one.status === "paid")).toHaveLength(1);
  });

  it("finds every planted case at once on the copy with all of them, and none on the fixed copy", async () => {
    const everything = { amountField: "amount", currencyField: "currency", returnPath: "/orders/{order}/return", topup: { path: "/api/orders", type: "json" as const, fields: { sku: "topup" }, idField: "id" }, voucher: { issuePath: "/api/vouchers/issue", codeField: "code", redeem: { path: "/api/vouchers/redeem", type: "json" as const, fields: { code: "{code}" } } } };
    const all = (facts: Awaited<ReturnType<typeof checkPayment>>) => Object.fromEntries([...facts.callbacks, ...facts.amounts, ...facts.returns, ...facts.races, ...facts.whose].map((one) => [one.check, one.outcome]));
    const CASES = ["unsigned", "mismatched", "tampered", "old", "twice", "client-amount", "free-order", "client-currency", "unchecked", "marks-paid", "voucher", "refund", "other-read", "other-cancel", "other-refund"];
    const draftsOf = (facts: Awaited<ReturnType<typeof checkPayment>>, origin: string) => [
      ...callbackDrafts(facts, { origin, webhook: "/webhooks/provider" }),
      ...amountDrafts(facts, { origin, orderPath: "/api/orders", webhook: "/webhooks/provider" }),
      ...returnDrafts(facts, { origin, returnPath: everything.returnPath }),
      ...raceDrafts(facts, { origin, refundPath: "/api/orders/{order}/refund", voucher: everything.voucher }),
      ...whoseDrafts(facts, { origin, readPath: "/api/orders/{order}", cancelPath: "/api/orders/{order}/cancel", refundPath: "/api/orders/{order}/refund" }),
    ];

    // All eleven of PAY_WEAK together: no case hides another.
    const weak = await pair({ weak: PAY_WEAK });
    const found = await checkPayment(weak.config(everything), weak.tools);
    expect(found.worked).toBe(true);
    expect(found.notes).toEqual([]);
    expect(all(found)).toEqual(Object.fromEntries(CASES.map((name) => [name, "weak"])));
    expect(draftsOf(found, weak.shopUrl).map((one) => one.ruleId).sort()).toEqual(["payment-amount:client", "payment-amount:unchecked", "payment-callback:idempotency", "payment-callback:replay", "payment-callback:signature", "payment-race:refund", "payment-race:voucher", "payment-return:marks-paid", "payment-whose:other-cancel", "payment-whose:other-read", "payment-whose:other-refund"]);
    // The shop's own count says the same of each kind.
    expect(weak.shop.planted.believed).toEqual(expect.arrayContaining(["missing", "wrong", "old", "twice"]));
    expect(weak.shop.planted.strangers.map((one) => one.split(" ")[0]).sort()).toEqual(["cancel", "read", "refund"]);
    expect(weak.shop.planted.creditedTooMuch).toBeGreaterThan(0);
    // Two test payments at the stand-in, and no more: the honest one, and the one for the stranger's refund.
    expect([...weak.standIn.payments.values()].filter((one) => one.status === "paid")).toHaveLength(2);

    const fixed = await pair({ fixed: true });
    const held = await checkPayment(fixed.config(everything), fixed.tools);
    expect(held.worked).toBe(true);
    expect(all(held)).toEqual(Object.fromEntries(CASES.map((name) => [name, "sound"])));
    expect(draftsOf(held, fixed.shopUrl)).toEqual([]);
    expect(fixed.shop.planted).toEqual({ paidWithoutPayment: [], believed: [], creditedTooMuch: 0, strangers: [] });
  });

  it("leaves out only this check where the second identity is not signed in, and says so", async () => {
    const { tools, config } = await pair({ weak: ["other-read"] });
    const without = { ...tools };
    delete without.sendAsOther;
    const facts = await checkPayment(config(), without);
    expect(facts.worked).toBe(true);
    expect(facts.whose).toEqual([]);
    expect(facts.callbacks.length).toBeGreaterThan(0);
    expect(facts.notes.join(" ")).toContain("The second identity is not signed in");
  });

  it("does not run where no second identity is named, and keeps the secret out of the facts", async () => {
    const { tools, config } = await pair({ weak: ["other-read", "other-cancel", "other-refund"] });
    const facts = await checkPayment(config({ other: undefined }), tools);
    expect(facts.whose).toEqual([]);
    for (const secret of [SECRET, CONTROL, "4242424242424242"]) expect(JSON.stringify(facts)).not.toContain(secret);
  });

  it("names cancel and refund only where the settings name their paths", async () => {
    const { tools, config } = await pair({ weak: ["other-read", "other-cancel", "other-refund"] });
    const facts = await checkPayment(config({ cancelPath: undefined, refundPath: undefined }), tools);
    expect(outcomes(facts)).toEqual({ "other-read": "weak" });
  });
});
