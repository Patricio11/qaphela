import { createHmac } from "node:crypto";
import type http from "node:http";
import { freePort } from "./free-port";
import { afterEach, describe, expect, it } from "vitest";
import type { ReceivedResponse, SentRequest } from "@/scanner-images/egress-proxy/identity";
import { type CallbackSend, checkPayment, type PaymentTools, type StandInRecord } from "@/scanner-images/egress-proxy/payment-check";
import type { AmountCheck, PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import { amountDrafts } from "@/lib/engine/payment-amount";
import { CONTROL_HEADER, createStandIn, type StandIn } from "@/scanner-images/pay-standin/standin";
import { createPayApp, PAY_USERS, PRICES } from "../fixtures/pay-app.mjs";

/**
 * The amount check (scanner-images/egress-proxy/payment-check.ts), against the stand-in and both copies of the
 * known-answer shop, over HTTP. On the copy with the checks missing a buyer can set the price, pay nothing, pay
 * in another currency, and have a message naming a wrong amount believed; on the copy with the checks in place
 * none of that is possible. No secret appears in the facts, and the card is never paid.
 */

const KEY = "key-of-the-merchant-0007";
const SECRET = "secret-for-messages-0007";
const CONTROL = "control-token-qaphela-07";
/** One fixed clock for the shop and the stand-in, so a message's timestamp can be judged without reading the time. */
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
  const shop = createPayApp(shopPort, { ...options, publicUrl: shopUrl, delay: 5, now: () => AT_MS, provider: { url: providerUrl, key: KEY, secret: SECRET } });
  await listen(standIn.server, providerPort);
  await listen(shop, shopPort);
  open.push(standIn.server, shop);
  const login = (await (await fetch(`${shopUrl}/api/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "alice", password: PAY_USERS.alice.password }) })).json()) as { token: string };
  let changes = 0;
  const tools: PaymentTools = {
    send: async (request: SentRequest): Promise<ReceivedResponse> => {
      const answer = await fetch(shopUrl + request.path, { method: request.method, headers: { ...request.headers, authorization: `Bearer ${login.token}` }, ...(request.body === undefined ? {} : { body: request.body }) });
      return { status: answer.status, headers: {}, body: await answer.text(), ...(request.method === "GET" ? {} : { change: `change-${++changes}` }) };
    },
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
    currency: "ZAR",
    order: { path: "/api/orders", type: "json", fields: { sku: "basic" }, idField: "id" },
    amountField: "amount",
    currencyField: "currency",
    pay: { path: "/api/orders/{order}/pay", urlField: "pay_url" },
    read: { path: "/api/orders/{order}", statusField: "status", paid: "paid" },
    webhook: "/webhooks/provider",
    wallet: { path: "/api/wallet", field: "balance" },
    origin: shopUrl,
    ...over,
  });
  return { shop, standIn, shopUrl, providerUrl, tools, config };
}

const outcomes = (facts: { amounts: { check: AmountCheck; outcome: string }[] }) => Object.fromEntries(facts.amounts.map((one) => [one.check, one.outcome]));

describe("the amount check", () => {
  it("finds every case on the copy with the checks missing, and builds two findings", async () => {
    const { shop, tools, config, shopUrl } = await pair({});
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcomes(facts)).toEqual({ "client-amount": "weak", "client-currency": "weak", "free-order": "weak", unchecked: "weak" });

    // The provider was asked to charge the browser's amount, an order with no price was marked paid, and a
    // message naming a wrong amount was believed: all without a real payment at the stand-in.
    expect(shop.planted.paidWithoutPayment.length).toBeGreaterThan(0);

    const drafts = amountDrafts(facts, { origin: shopUrl, orderPath: "/api/orders", webhook: "/webhooks/provider" });
    expect(drafts.map((one) => one.ruleId).sort()).toEqual(["payment-amount:client", "payment-amount:unchecked"]);
    expect(drafts.map((one) => one.severity).sort()).toEqual(["critical", "high"]);
    expect(drafts.find((one) => one.ruleId === "payment-amount:client")?.location.value).toBe(`${shopUrl}/api/orders`);
    expect(drafts.find((one) => one.ruleId === "payment-amount:unchecked")?.location.value).toBe(`${shopUrl}/webhooks/provider`);
    for (const draft of drafts) expect(draft.verification).toBe("verified");
  });

  it("finds nothing on the copy with every check in place, and builds no finding", async () => {
    const { shop, tools, config, shopUrl } = await pair({ fixed: true });
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcomes(facts)).toEqual({ "client-amount": "sound", "client-currency": "sound", "free-order": "sound", unchecked: "sound" });
    expect(shop.planted).toEqual({ paidWithoutPayment: [], believed: [], creditedTooMuch: 0, strangers: [] });
    expect(amountDrafts(facts, { origin: shopUrl, orderPath: "/api/orders", webhook: "/webhooks/provider" })).toEqual([]);
  });

  it("keeps the secret and the card out of the facts, whichever copy it ran against", async () => {
    for (const options of [{}, { fixed: true }]) {
      const { tools, config } = await pair(options);
      const facts = await checkPayment(config(), tools);
      const text = JSON.stringify(facts);
      for (const secret of [SECRET, CONTROL, "4242424242424242"]) expect(text, JSON.stringify(options)).not.toContain(secret);
    }
  });

  it("tries only what was paid against what was owed when the request cannot name an amount or currency", async () => {
    const { tools, config } = await pair({});
    const facts = await checkPayment(config({ amountField: undefined, currencyField: undefined }), tools);
    // The order-request cases need the field that carries the amount or the currency; the webhook case does not.
    expect(outcomes(facts)).toEqual({ unchecked: "weak" });
    expect(facts.baseline?.amount).toBe(PRICES.basic);
  });
});
