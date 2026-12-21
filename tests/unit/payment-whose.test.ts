import { createHmac } from "node:crypto";
import type http from "node:http";
import { freePort } from "./free-port";
import { afterEach, describe, expect, it } from "vitest";
import type { ReceivedResponse, SentRequest } from "@/scanner-images/egress-proxy/identity";
import { type CallbackSend, checkPayment, type PaymentTools, type StandInRecord } from "@/scanner-images/egress-proxy/payment-check";
import type { PaymentFlowConfig, WhoseCheck } from "@/scanner-images/egress-proxy/payment-rules";
import { whoseDrafts } from "@/lib/engine/payment-whose";
import { CONTROL_HEADER, createStandIn, type StandIn } from "@/scanner-images/pay-standin/standin";
import { createPayApp, PAY_USERS } from "../fixtures/pay-app.mjs";

/**
 * The "whose payment" check (scanner-images/egress-proxy/payment-check.ts), against the stand-in and both copies
 * of the known-answer shop, over HTTP. A second identity (bob) asks for the buyer's (alice's) own order: to read
 * it, to cancel a fresh one of hers, and to refund the one the honest payment paid. On the copy that does not
 * check ownership each of these takes effect, and alice reads the change back; on the careful copy none does.
 *
 * It reuses the one order the honest payment paid for the read and the refund, so the whole suite pays one card.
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

  it("finds nothing on the copy that checks ownership, builds no finding, and leaves the paid order paid", async () => {
    const { standIn, tools, config, shopUrl } = await pair({ fixed: true });
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcomes(facts)).toEqual({ "other-read": "sound", "other-cancel": "sound", "other-refund": "sound" });
    expect(whoseDrafts(facts, { origin: shopUrl, readPath: "/api/orders/{order}", cancelPath: "/api/orders/{order}/cancel", refundPath: "/api/orders/{order}/refund" })).toEqual([]);
    // The stranger's refund was refused, so the one paid order stays paid for the refund race, and one card was paid.
    expect([...standIn.payments.values()].filter((one) => one.status === "paid")).toHaveLength(1);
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
