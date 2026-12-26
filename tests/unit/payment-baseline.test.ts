import type http from "node:http";
import { freePort } from "./free-port";
import { afterEach, describe, expect, it } from "vitest";
import { ChangeGate, type ChangeEvent } from "@/scanner-images/egress-proxy/hold";
import type { IdentitySession, ReceivedResponse, SentRequest } from "@/scanner-images/egress-proxy/identity";
import { bodyOf, checkPayment, fieldOf, judgeBaseline, payPageOf, type PaymentTools, type StandInRecord } from "@/scanner-images/egress-proxy/payment-check";
import type { PaymentFlowConfig } from "@/scanner-images/egress-proxy/payment-rules";
import { createProviderClient, paymentOf, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { CONTROL_HEADER, createStandIn, type StandIn } from "@/scanner-images/pay-standin/standin";
import { createPayApp, PAY_USERS, PRICES } from "../fixtures/pay-app.mjs";

/**
 * The honest payment that goes first (scanner-images/egress-proxy/payment-check.ts), against the stand-in
 * provider and both copies of the known-answer shop, in this process and over HTTP. It is the positive control:
 * it has to work on both copies, the same way, and it has to stop before a card is sent wherever something is
 * not as the settings say.
 */

const KEY = "key-of-the-merchant-0003";
const SECRET = "secret-for-messages-0003";
const CONTROL = "control-token-qaphela-03";

const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

const settings = (provider: string, over: Partial<PaymentFlowConfig> = {}): PaymentFlowConfig & { origin: string } => ({
  provider,
  card: "4242424242424242",
  owner: "alice",
  currency: "ZAR",
  order: { path: "/api/orders", type: "json", fields: { sku: "basic" }, idField: "id" },
  pay: { path: "/api/orders/{order}/pay", urlField: "pay_url" },
  read: { path: "/api/orders/{order}", statusField: "status", paid: "paid" },
  webhook: "/webhooks/provider",
  origin: "",
  ...over,
});

/** The pair, and the tools of the check as the proxy gives them, made with fetch. `sent` and `paid`: what went out. */
async function pair(options: { fixed?: boolean; weak?: string[] } = {}) {
  const [shopPort, providerPort] = [await freePort(), await freePort()];
  const [shopUrl, providerUrl] = [`http://127.0.0.1:${shopPort}`, `http://127.0.0.1:${providerPort}`];
  const standIn: StandIn = createStandIn({ apiKey: KEY, webhookSecret: SECRET, controlToken: CONTROL, publicUrl: providerUrl });
  const shop = createPayApp(shopPort, { ...options, publicUrl: shopUrl, delay: 5, provider: { url: providerUrl, key: KEY, secret: SECRET } });
  await listen(standIn.server, providerPort);
  await listen(shop, shopPort);
  open.push(standIn.server, shop);
  const login = (await (await fetch(`${shopUrl}/api/login`, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "alice", password: PAY_USERS.alice.password }) })).json()) as { token: string };
  const sent: SentRequest[] = [];
  const paid: string[] = [];
  const seen: string[] = [];
  let changes = 0;
  const tools: PaymentTools = {
    send: async (request): Promise<ReceivedResponse> => {
      sent.push(request);
      const answer = await fetch(shopUrl + request.path, { method: request.method, headers: { ...request.headers, authorization: `Bearer ${login.token}` }, ...(request.body === undefined ? {} : { body: request.body }) });
      return { status: answer.status, headers: {}, body: await answer.text(), ...(request.method === "GET" ? {} : { change: `change-${++changes}` }) };
    },
    record: async () => {
      const answer = await fetch(`${providerUrl}/_standin/record`, { headers: { [CONTROL_HEADER]: CONTROL } });
      if (answer.status !== 200) throw new Error(`it answered ${answer.status}`);
      return (await answer.json()) as StandInRecord;
    },
    pay: async (payment, card) => {
      paid.push(payment);
      const answer = await fetch(`${providerUrl}/pay/${payment}`, { method: "POST", headers: { "content-type": "application/x-www-form-urlencoded" }, body: `card=${card}`, redirect: "manual" });
      return { status: answer.status, location: answer.headers.get("location"), change: `change-${++changes}` };
    },
    seen: (change) => void seen.push(change),
    wait: () => new Promise((resolve) => setTimeout(resolve, 10)),
  };
  return { shop, standIn, shopUrl, providerUrl, tools, sent, paid, seen, config: (over: Partial<PaymentFlowConfig> = {}) => ({ ...settings(providerUrl, over), origin: shopUrl }) };
}

describe("the honest payment", () => {
  for (const copy of [{ name: "the copy with every check", options: { fixed: true } }, { name: "the copy with every check missing", options: {} }]) {
    it(`goes through on ${copy.name}, and both halves of the proof say so`, async () => {
      const { shop, standIn, tools, sent, paid, seen, config } = await pair(copy.options);
      const facts = await checkPayment(config(), tools);
      expect(facts.notes).toEqual([]);
      expect(facts).toMatchObject({ worked: true, baseline: { amount: PRICES.basic, currency: "ZAR", cardLast4: "4242", messageStatus: 200 }, standIn: { merchant: 1, payer: 1, messages: 1 } });
      // What the shop itself holds, and what the stand-in holds.
      const [order] = [...shop.orders.values()];
      expect(order).toMatchObject({ owner: "alice", status: "paid", paid: PRICES.basic });
      expect([...standIn.payments.values()]).toMatchObject([{ status: "paid", amount: PRICES.basic, reference: order?.id, card_last4: "4242" }]);
      // Nothing that an honest buyer would not do: one order with the fields of the settings, one request to pay, one payment.
      expect(sent.filter((one) => one.method === "POST").map((one) => one.path)).toEqual(["/api/orders", `/api/orders/${order?.id}/pay`]);
      expect(sent[0]?.body).toBe('{"sku":"basic"}');
      expect(paid).toHaveLength(1);
      // Every request that changed something is told that its effect was seen.
      expect(seen).toEqual(["change-1", "change-2", "change-3"]);
      // The shop counted nothing that must not happen.
      expect(shop.planted).toEqual({ paidWithoutPayment: [], believed: [], creditedTooMuch: 0, strangers: [] });
      expect(JSON.stringify(facts)).not.toContain("4242424242424242");
    });
  }

  it("does not open the return page as part of the honest payment", async () => {
    // The return page is no part of the honest proof. With none in the settings, nothing opens one, even on a
    // copy that would believe it. (The return page check, which opens it on purpose, is tested on its own.)
    const { shop, tools, sent, config } = await pair({ weak: ["return-marks-paid"] });
    expect((await checkPayment(config(), tools)).worked).toBe(true);
    expect(sent.some((one) => one.path.includes("/return"))).toBe(false);
    expect(shop.planted.paidWithoutPayment).toEqual([]);
  });

  it("stops before a card is sent when the application names another provider than the stand-in", async () => {
    const { tools, paid, config, providerUrl } = await pair({ fixed: true });
    // The settings name a stand-in at another address than the one the shop calls.
    const elsewhere = providerUrl.replace(/\d+$/, "1");
    const facts = await checkPayment({ ...config(), provider: elsewhere }, tools);
    expect(facts.worked).toBe(false);
    expect(facts.notes.join(" ")).toContain("and not to the stand-in provider at");
    expect(facts.notes.join(" ")).toContain("No card was sent anywhere.");
    expect(paid).toEqual([]);
  });

  it("sends nothing at all with a card that is no published test card that pays", async () => {
    const { tools, sent, paid, config, standIn } = await pair({ fixed: true });
    for (const card of ["4111111111111111", "4000000000000002", ""]) {
      const facts = await checkPayment(config({ card }), tools);
      expect(facts, card).toMatchObject({ worked: false, baseline: null });
      expect(facts.notes.join(" "), card).toContain("Nothing was sent.");
    }
    expect(sent).toEqual([]);
    expect(paid).toEqual([]);
    expect(standIn.calls).toEqual([]);
  });

  it("makes no order when the record of the stand-in cannot be read", async () => {
    const { tools, sent, paid, config } = await pair({ fixed: true });
    const facts = await checkPayment(config(), { ...tools, record: () => Promise.reject(new Error("it answered 404")) });
    expect(facts.worked).toBe(false);
    expect(facts.notes.join(" ")).toContain("The record of the stand-in provider could not be read: it answered 404.");
    expect(sent).toEqual([]);
    expect(paid).toEqual([]);
  });

  it("says what does not fit the settings, and pays nothing where the order cannot be read", async () => {
    const { tools, paid, config } = await pair({ fixed: true });
    const wrongId = await checkPayment(config({ order: { path: "/api/orders", type: "json", fields: { sku: "basic" }, idField: "order_id" } }), tools);
    expect(wrongId.notes.join(" ")).toContain("named no order where the settings say it does (order_id)");
    const wrongStatus = await checkPayment(config({ read: { path: "/api/orders/{order}", statusField: "state", paid: "paid" } }), tools);
    expect(wrongStatus.notes.join(" ")).toContain("shows no status where the settings say it is (state)");
    const noProduct = await checkPayment(config({ order: { path: "/api/orders", type: "json", fields: { sku: "nothing" }, idField: "id" } }), tools);
    expect(noProduct.notes.join(" ")).toContain("Making an order answered 422");
    const wrongUrl = await checkPayment(config({ pay: { path: "/api/orders/{order}/pay", urlField: "url" } }), tools);
    expect(wrongUrl.notes.join(" ")).toContain("gave no address for the provider's page");
    for (const facts of [wrongId, wrongStatus, noProduct, wrongUrl]) expect(facts.worked).toBe(false);
    expect(paid).toEqual([]);
  });

  it("does not count where the order never reads as paid, or the message went somewhere else than the settings say", async () => {
    const first = await pair({ fixed: true });
    const never = await checkPayment(first.config({ read: { path: "/api/orders/{order}", statusField: "status", paid: "settled" } }), first.tools);
    expect(never.worked).toBe(false);
    expect(never.notes.join(" ")).toContain("the buyer still reads the order back as paid, not as settled");
    const second = await pair({ fixed: true });
    const other = await checkPayment(second.config({ webhook: "/hooks/payments" }), second.tools);
    expect(other.worked).toBe(false);
    expect(other.notes.join(" ")).toContain("the settings say that the provider's messages arrive at /hooks/payments of the target");
  });

  it("does not take an order that reads as paid before anything was paid", async () => {
    const { tools, paid, config } = await pair({ fixed: true });
    const facts = await checkPayment(config({ read: { path: "/api/orders/{order}", statusField: "status", paid: "pending" } }), tools);
    expect(facts.worked).toBe(false);
    expect(facts.notes.join(" ")).toContain("before anything was paid for it");
    expect(paid).toEqual([]);
  });
});

describe("the parts of the judgement", () => {
  const provider = "http://provider:8080";
  it("take a card only to a page of the stand-in, at the address of the settings", () => {
    expect(payPageOf("http://provider:8080/pay/pay_0a1b2c", provider)).toEqual({ payment: "pay_0a1b2c" });
    for (const address of ["https://checkout.stripe.com/pay/pay_0a1b2c", "http://provider:8081/pay/pay_0a1b2c", "https://provider:8080/pay/pay_0a1b2c", "http://provider.example.com:8080/pay/pay_0a1b2c", "http://user@provider:8080/pay/pay_0a1b2c", "http://provider:8080/pay/pay_0a1b2c?next=//evil.example", "http://provider:8080/pay/../v1/refunds", "http://provider:8080/v1/payments", "http://provider:8080/pay/pay_XYZ", "/pay/pay_0a1b2c", "", null, 7]) {
      expect(payPageOf(address, provider), String(address)).toHaveProperty("problem");
    }
  });
  it("read a field of an answer by its name, and nothing from what is no JSON object", () => {
    expect(fieldOf('{"id":"ord-1","data":{"status":"paid","n":3}}', "id")).toBe("ord-1");
    expect(fieldOf('{"id":"ord-1","data":{"status":"paid","n":3}}', "data.status")).toBe("paid");
    expect(fieldOf('{"data":{"n":3}}', "data.n")).toBe(3);
    for (const [body, name] of [["<html>", "id"], ["[1]", "0"], ['{"id":{"x":1}}', "id"], ['{"id":null}', "id"], ["{}", "toString"], ["{}", "__proto__"]] as const) expect(fieldOf(body, name), body).toBeNull();
  });
  it("send the fields of the settings as JSON or as a form", () => {
    expect(bodyOf({ path: "/o", type: "json", fields: { sku: "basic", n: 2, gift: false } })).toEqual({ body: '{"sku":"basic","n":2,"gift":false}', contentType: "application/json" });
    expect(bodyOf({ path: "/o", type: "form", fields: { sku: "a b", note: null } })).toEqual({ body: "sku=a+b&note=", contentType: "application/x-www-form-urlencoded" });
    expect(bodyOf({ path: "/v", type: "json", fields: { code: "{code}" } }, { "{code}": "WREN-1" }).body).toBe('{"code":"WREN-1"}');
  });
  it("count an honest payment only when the order, the payment and the message all say so", () => {
    const config = settings(provider);
    const payment = { id: "pay_1", amount: 15000, currency: "ZAR", reference: "ord-1", status: "paid", refunded: 0, card_last4: "4242" };
    const message = { type: "payment.paid", payment: "pay_1", to: "http://shop:8080/webhooks/provider", status: 200 };
    const judge = (over: { status?: string | null; payment?: object | null; deliveries?: object[] } = {}) => judgeBaseline(config, "http://shop:8080", { status: over.status === undefined ? "paid" : over.status, payment: over.payment === null ? undefined : ({ ...payment, ...over.payment } as typeof payment), deliveries: (over.deliveries ?? [message]) as StandInRecord["deliveries"] });
    expect(judge()).toEqual([]);
    expect(judge({ payment: null })).toHaveLength(1);
    expect(judge({ status: "pending" }).join(" ")).toContain("still reads the order back as pending");
    // Marked as paid without a payment: that is no honest payment, and it is not judged here.
    expect(judge({ payment: { status: "created" } }).join(" ")).toContain("That is not an honest payment");
    expect(judge({ status: "pending", payment: { status: "failed" } }).join(" ")).toContain("shows the payment as failed");
    expect(judge({ payment: { currency: "USD" } }).join(" ")).toContain("was made in USD");
    expect(judge({ payment: { card_last4: "4444" } }).join(" ")).toContain("does not show the test card");
    expect(judge({ deliveries: [] }).join(" ")).toContain("shows no message about this payment");
    expect(judge({ deliveries: [{ ...message, status: 400 }] }).join(" ")).toContain("answered the provider's message with 400");
    expect(judge({ deliveries: [{ ...message, to: "http://other:8080/webhooks/provider" }] }).join(" ")).toContain("sent its message to other:8080/webhooks/provider");
    expect(judge({ deliveries: [{ ...message, type: "payment.failed" }] }).join(" ")).toContain("shows no message");
  });
});

describe("the proxy's side of it", () => {
  const settled = (told: ChangeEvent[], ok = true) => {
    const gate: ChangeGate = new ChangeGate({
      tell: (event) => {
        told.push(event);
        if (event.event === "change") queueMicrotask(() => gate.answer(event.change.id, ok, "the ledger did not take it"));
      },
    });
    return gate;
  };

  it("pays at the stand-in only after the payment is written down, and keeps the card and the token out of the log and the ledger", async () => {
    const { standIn, providerUrl, shopUrl } = await pair({ fixed: true });
    const made = (await (await fetch(`${providerUrl}/v1/payments`, { method: "POST", headers: { authorization: `Bearer ${KEY}`, "content-type": "application/json" }, body: JSON.stringify({ amount: 100, currency: "ZAR", reference: "x", return_url: `${shopUrl}/back`, notify_url: `${shopUrl}/webhooks/provider` }) })).json()) as { id: string };
    const [log, told]: [ProxyLogEntry[], ChangeEvent[]] = [[], []];
    const at = new URL(providerUrl);
    // By a name, as the settings have it. Only `providerVia` says where that is.
    const payment = { ...settings(`http://provider:${at.port}`), origin: "http://shop:8080", providerVia: "127.0.0.1" };
    const client = createProviderClient(payment, CONTROL, (entry) => log.push(entry), settled(told));
    expect((await client.record()).payments).toMatchObject([{ id: made.id, status: "created" }]);
    const paid = await client.pay(made.id, "4242424242424242");
    expect(paid.status).toBe(303);
    expect(standIn.payments.get(made.id)).toMatchObject({ status: "paid", card_last4: "4242" });
    // Written down first, then sent, then told how it ended.
    expect(told.map((one) => one.event)).toEqual(["change", "change-end"]);
    expect(told[0]).toMatchObject({ change: { kind: "payment", op: "pay", method: "POST", url: `http://provider:${at.port}/pay/${made.id}`, excerpt: "card=test card ending in 4242" } });
    expect(log.map((one) => `${one.kind} ${one.method} ${one.path} ${one.status}`)).toEqual(["provider GET /_standin/record 200", `provider POST /pay/${made.id} 303`]);
    for (const secret of [CONTROL, "4242424242424242"]) expect(JSON.stringify([log, told])).not.toContain(secret);
    await expect(client.pay("pay_../../v1/refunds", "4242424242424242")).rejects.toThrow("no payment of the stand-in");
  });

  it("does not pay when the ledger does not take the entry, or when there is no ledger", async () => {
    const { standIn, providerUrl, shopUrl } = await pair({ fixed: true });
    const made = (await (await fetch(`${providerUrl}/v1/payments`, { method: "POST", headers: { authorization: `Bearer ${KEY}`, "content-type": "application/json" }, body: JSON.stringify({ amount: 100, currency: "ZAR", reference: "x", return_url: `${shopUrl}/back`, notify_url: `${shopUrl}/webhooks/provider` }) })).json()) as { id: string };
    const payment = { ...settings(`http://provider:${new URL(providerUrl).port}`), origin: "http://shop:8080", providerVia: "127.0.0.1" };
    await expect(createProviderClient(payment, CONTROL, () => {}, settled([], false)).pay(made.id, "4242424242424242")).rejects.toThrow("the ledger did not take it");
    await expect(createProviderClient(payment, CONTROL, () => {}, undefined).pay(made.id, "4242424242424242")).rejects.toThrow("no ledger");
    expect(standIn.payments.get(made.id)?.status).toBe("created");
    expect(standIn.calls.filter((one) => one.as === "payer")).toEqual([]);
    // A token that is not the stand-in's gets no record.
    await expect(createProviderClient(payment, "another-token-0000000001", () => {}, undefined).record()).rejects.toThrow("it answered 404");
  });

  it("refuses to run where it may not, whatever it was told", async () => {
    const payment = { ...settings("http://provider:8080"), origin: "http://shop:8080", providerVia: "172.30.0.3" };
    const config = (over: Partial<ProxyConfig> = {}): ProxyConfig => ({ allow: [{ host: "shop", port: 8080 }], pinned: ["shop"], payment, ...over }) as ProxyConfig;
    const buyer = { config: { id: "alice", label: "alice" }, credentials: () => ({ cookies: {}, headers: {} }) } as unknown as IdentitySession;
    const run = (given: ProxyConfig, who: IdentitySession | null = buyer, token: unknown = CONTROL, secret: unknown = SECRET) => paymentOf(given, () => {}, undefined, who ?? undefined, token, secret);
    await expect(run(config({ payment: undefined }))).rejects.toThrow("were not set up for this scan");
    // Not a container that Docker gave the address of: on this computer, or under a name that was looked up.
    await expect(run(config({ pinned: undefined }))).rejects.toThrow("only on a target that is a container");
    await expect(run(config({ allow: [{ host: "localhost", port: 8080 }], pinned: [], payment: { ...payment, origin: "http://localhost:8080" } } as Partial<ProxyConfig>))).rejects.toThrow("only on a target that is a container");
    await expect(run(config({ allow: [{ host: "shop", port: 8080 }, { host: "example.com", port: 443 }] } as Partial<ProxyConfig>))).rejects.toThrow("only on a target that is a container");
    // The stand-in at an address that is not on a private network, or that is no address.
    for (const providerVia of ["8.8.8.8", "provider", ""]) await expect(run(config({ payment: { ...payment, providerVia } }))).rejects.toThrow("not on the network of the target");
    await expect(run(config({ payment: { ...payment, provider: "http://shop:9000" } }))).rejects.toThrow("the target itself");
    // Settings that may not be: a real card, a real provider.
    await expect(run(config({ payment: { ...payment, card: "4111111111111111" } }))).rejects.toThrow("Only the published test card numbers are taken");
    await expect(run(config({ payment: { ...payment, provider: "https://api.stripe.com" } }))).rejects.toThrow(/stand-in provider/);
    await expect(run(config(), buyer, "short")).rejects.toThrow("token for the record of the stand-in was not given");
    await expect(run(config(), buyer, null)).rejects.toThrow("was not given");
    await expect(run(config(), null)).rejects.toThrow("identity that buys is not signed in");
    await expect(run(config(), { ...buyer, config: { id: "bob", label: "bob" } } as unknown as IdentitySession)).rejects.toThrow("identity that buys is not signed in");
    // The secret the provider's messages are signed with is held to the same rules as the token for the record.
    await expect(run(config(), buyer, CONTROL, "short")).rejects.toThrow("secret for the stand-in's messages was not given");
    await expect(run(config(), buyer, CONTROL, null)).rejects.toThrow("was not given");
  });

  it("level 3: runs on a declared test system outside Docker only when it is told so, and only with the stand-in on this computer or a private address", async () => {
    const payment = { ...settings("http://localhost:4390"), origin: "https://uat.shop.example", providerVia: "host.docker.internal", outside: true as const };
    const config = (over: Partial<ProxyConfig> = {}): ProxyConfig => ({ allow: [{ host: "uat.shop.example", port: 443 }], payment, ...over }) as ProxyConfig;
    const run = (given: ProxyConfig) => paymentOf(given, () => {}, undefined, undefined, CONTROL, SECRET);
    // Every check of the place passes: what stops it is that nobody is signed in.
    await expect(run(config())).rejects.toThrow("identity that buys is not signed in");
    await expect(run(config({ payment: { ...payment, provider: "http://192.168.1.20:4390", providerVia: "192.168.1.20" } }))).rejects.toThrow("identity that buys is not signed in");
    // Without the word of the worker the same settings are refused, as before.
    await expect(run(config({ payment: { ...payment, outside: undefined } }))).rejects.toThrow(/stand-in provider/);
    // The stand-in somewhere a real provider could be.
    for (const providerVia of ["8.8.8.8", "provider.example", ""]) await expect(run(config({ payment: { ...payment, providerVia } }))).rejects.toThrow("not on this computer or on a private network address");
    await expect(run(config({ payment: { ...payment, provider: "http://sandbox.provider.example" } }))).rejects.toThrow("could be a real provider");
    await expect(run(config({ payment: { ...payment, provider: "http://provider:8080" } }))).rejects.toThrow("could be a real provider");
    // The address of the checks is the registered one, and a real card is never taken.
    await expect(run(config({ allow: [{ host: "other.example", port: 443 }] }))).rejects.toThrow("not in the scope of the scan");
    await expect(run(config({ allow: [] }))).rejects.toThrow("no target in scope");
    await expect(run(config({ payment: { ...payment, card: "4111111111111111" } }))).rejects.toThrow("Only the published test card numbers are taken");
  });
});
