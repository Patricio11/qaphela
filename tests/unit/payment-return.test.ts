import { createHmac } from "node:crypto";
import type http from "node:http";
import { freePort } from "./free-port";
import { afterEach, describe, expect, it } from "vitest";
import type { ReceivedResponse, SentRequest } from "@/scanner-images/egress-proxy/identity";
import { type CallbackSend, checkPayment, type PaymentTools, type StandInRecord } from "@/scanner-images/egress-proxy/payment-check";
import type { PaymentFlowConfig, ReturnCheck } from "@/scanner-images/egress-proxy/payment-rules";
import { returnDrafts } from "@/lib/engine/payment-return";
import { CONTROL_HEADER, createStandIn, type StandIn } from "@/scanner-images/pay-standin/standin";
import { createPayApp, PAY_USERS } from "../fixtures/pay-app.mjs";

/**
 * The return page check (scanner-images/egress-proxy/payment-check.ts), against the stand-in and both copies of
 * the known-answer shop, over HTTP. On a copy that believes its return page, opening it with a success status
 * marks a pending order paid though no payment arrived; on the copy that only shows the state, it does not.
 */

const KEY = "key-of-the-merchant-0008";
const SECRET = "secret-for-messages-0008";
const CONTROL = "control-token-qaphela-08";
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
    pay: { path: "/api/orders/{order}/pay", urlField: "pay_url" },
    read: { path: "/api/orders/{order}", statusField: "status", paid: "paid" },
    webhook: "/webhooks/provider",
    returnPath: "/orders/{order}/return",
    wallet: { path: "/api/wallet", field: "balance" },
    origin: shopUrl,
    ...over,
  });
  return { shop, standIn, shopUrl, providerUrl, tools, config };
}

const outcome = (facts: { returns: { check: ReturnCheck; outcome: string }[] }) => facts.returns[0]?.outcome;

describe("the return page check", () => {
  it("finds that opening the return page marks an order paid, on a copy that believes it", async () => {
    const { shop, tools, config, shopUrl } = await pair({ weak: ["return-marks-paid"] });
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcome(facts)).toBe("weak");
    // One order was marked paid though the stand-in took no payment for it.
    expect(shop.planted.paidWithoutPayment.length).toBeGreaterThan(0);

    const drafts = returnDrafts(facts, { origin: shopUrl, returnPath: "/orders/{order}/return" });
    expect(drafts.map((one) => one.ruleId)).toEqual(["payment-return:marks-paid"]);
    expect(drafts[0]?.severity).toBe("high");
    expect(drafts[0]?.location).toMatchObject({ value: `${shopUrl}/orders/1/return`, method: "GET" });
    expect(drafts[0]?.verification).toBe("verified");
  });

  it("finds nothing on the copy that only shows the state, and builds no finding", async () => {
    const { tools, config, shopUrl } = await pair({ fixed: true });
    const facts = await checkPayment(config(), tools);
    expect(facts.worked).toBe(true);
    expect(outcome(facts)).toBe("sound");
    expect(returnDrafts(facts, { origin: shopUrl, returnPath: "/orders/{order}/return" })).toEqual([]);
  });

  it("does not check the return page when the settings name none", async () => {
    const { tools, config } = await pair({ weak: ["return-marks-paid"] });
    const facts = await checkPayment(config({ returnPath: undefined }), tools);
    expect(facts.returns).toEqual([]);
  });

  it("keeps the secret and the card out of the facts", async () => {
    const { tools, config } = await pair({ weak: ["return-marks-paid"] });
    const facts = await checkPayment(config(), tools);
    const text = JSON.stringify(facts);
    for (const secret of [SECRET, CONTROL, "4242424242424242"]) expect(text).not.toContain(secret);
  });
});
