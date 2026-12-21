import type http from "node:http";
import net from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { systemClock } from "@/lib/clock";
import { CONTROL_HEADER, createStandIn, sign, SIGNATURE_HEADER, type StandIn, TEST_CARDS, verify } from "@/scanner-images/pay-standin/standin";
import { createPayApp, CURRENCY, PAY_USERS, PAY_WEAK, PRICES, VOUCHER_WORTH } from "../fixtures/pay-app.mjs";

/**
 * The stand-in payment provider (scanner-images/pay-standin) and the known-answer payment app
 * (tests/fixtures/pay-app.mjs), run in this process and talked to over HTTP as a scan would.
 *
 * First the provider by itself. Then the honest payment through both copies of the app. Then every
 * planted case: it must work on the vulnerable copy and must not on the fixed one, and the proof is
 * always what the owner reads back, never a status code.
 */

const KEY = "key-of-the-merchant-0001";
const SECRET = "secret-for-messages-0001";
const CONTROL = "control-token-qaphela-01";
const GOOD_CARD = "4242 4242 4242 4242";
const clockNow = () => systemClock.now().getTime();

const freePort = () =>
  new Promise<number>((resolve) => {
    const probe = net.createServer().listen(0, "127.0.0.1", () => {
      const { port } = probe.address() as net.AddressInfo;
      probe.close(() => resolve(port));
    });
  });
const listen = (server: http.Server, port: number) => new Promise<void>((resolve) => server.listen(port, "127.0.0.1", resolve));
const close = (server: http.Server) => {
  server.closeAllConnections();
  server.close();
};

interface Got {
  status: number;
  body: Record<string, unknown>;
  text: string;
  location: string | null;
}
async function call(url: string, init: { method?: string; headers?: Record<string, string>; json?: unknown; form?: Record<string, string>; raw?: string } = {}): Promise<Got> {
  const body = init.raw ?? (init.json !== undefined ? JSON.stringify(init.json) : init.form ? new URLSearchParams(init.form).toString() : undefined);
  const answer = await fetch(url, { method: init.method ?? (body === undefined ? "GET" : "POST"), headers: { ...(init.form ? { "content-type": "application/x-www-form-urlencoded" } : body !== undefined ? { "content-type": "application/json" } : {}), ...init.headers }, ...(body === undefined ? {} : { body }), redirect: "manual" });
  const text = await answer.text();
  let parsed: Record<string, unknown> = {};
  try {
    parsed = JSON.parse(text) as Record<string, unknown>;
  } catch {
    // A page.
  }
  return { status: answer.status, body: parsed, text, location: answer.headers.get("location") };
}

describe("the signature of a message", () => {
  const body = '{"id":"evt_1"}';
  it("fits only the secret, the time and the body it was made for", () => {
    const header = sign(SECRET, 1000, body);
    expect(header).toMatch(/^t=1000,v1=[0-9a-f]{64}$/);
    expect(verify(SECRET, header, body, 1000)).toBe("ok");
    expect(verify(SECRET, header, body, 1300)).toBe("ok");
    expect(verify(SECRET, header, body, 1301)).toBe("old");
    expect(verify(SECRET, header, `${body} `, 1000)).toBe("wrong");
    expect(verify("another-secret-000000001", header, body, 1000)).toBe("wrong");
    expect(verify(SECRET, header.replace("t=1000", "t=1001"), body, 1000)).toBe("wrong");
    expect(verify(SECRET, "", body, 1000)).toBe("missing");
    expect(verify(SECRET, "v1=abc", body, 1000)).toBe("wrong");
  });
});

describe("the stand-in provider", () => {
  let standIn: StandIn;
  let url = "";
  const sent: { url: string; headers: Record<string, string>; body: string }[] = [];
  const merchant = { authorization: `Bearer ${KEY}` };
  const payment = (over: Record<string, unknown> = {}) => call(`${url}/v1/payments`, { headers: merchant, json: { amount: 15000, currency: "ZAR", reference: "ord-1", return_url: "http://shop.test/back", notify_url: "http://shop.test/hook", ...over } });

  beforeAll(async () => {
    const port = await freePort();
    url = `http://127.0.0.1:${port}`;
    standIn = createStandIn({ apiKey: KEY, webhookSecret: SECRET, controlToken: CONTROL, publicUrl: url, now: () => new Date("2026-12-21T08:00:00Z"), post: (to, headers, body) => (sent.push({ url: to, headers, body }), Promise.resolve(200)) });
    await listen(standIn.server, port);
  });
  afterAll(() => close(standIn.server));

  it("makes a payment for the merchant's key only, and refuses an amount that is no whole number of cents above zero", async () => {
    expect((await call(`${url}/v1/payments`, { json: { amount: 1 } })).status).toBe(401);
    expect((await call(`${url}/v1/payments`, { headers: { authorization: "Bearer another-key-0000000001" }, json: { amount: 1 } })).status).toBe(401);
    for (const amount of [0, -100, 149.99, "15000", 1e12]) expect((await payment({ amount })).status, String(amount)).toBe(422);
    expect((await payment({ currency: "zar" })).status).toBe(422);
    expect((await payment({ notify_url: "ftp://x" })).status).toBe(422);
    const made = await payment();
    expect(made.status).toBe(201);
    expect(made.body).toMatchObject({ amount: 15000, currency: "ZAR", reference: "ord-1", status: "created", refunded: 0 });
    expect(made.body.pay_url).toBe(`${url}/pay/${String(made.body.id)}`);
  });

  it("takes only the published test numbers, keeps the last four digits, tells the merchant with a signed message and sends the payer back", async () => {
    const made = await payment({ reference: "ord-2" });
    const page = String(made.body.pay_url);
    expect((await call(page)).text).toContain("No card is charged here.");
    // A number that could be a real card: refused, and nothing of it is kept.
    const real = await call(page, { form: { card: "4111 1111 1111 1111" } });
    expect(real.status).toBe(422);
    expect(JSON.stringify([...standIn.payments.values()])).not.toContain("1111");
    sent.length = 0;
    const paid = await call(page, { form: { card: GOOD_CARD } });
    expect(paid.status).toBe(303);
    expect(paid.location).toBe(`http://shop.test/back?payment=${String(made.body.id)}&status=success`);
    expect(standIn.payments.get(String(made.body.id))).toMatchObject({ status: "paid", card_last4: "4242" });
    expect(sent).toHaveLength(1);
    expect(sent[0]?.url).toBe("http://shop.test/hook");
    const message = JSON.parse(sent[0]?.body ?? "{}") as { type: string; created: number; data: Record<string, unknown> };
    expect(message).toMatchObject({ type: "payment.paid", data: { payment: made.body.id, reference: "ord-2", amount: 15000, currency: "ZAR", status: "paid" } });
    expect(verify(SECRET, sent[0]?.headers[SIGNATURE_HEADER] ?? "", sent[0]?.body ?? "", message.created)).toBe("ok");
    // Paid once: the page takes no second card.
    expect((await call(page, { form: { card: GOOD_CARD } })).status).toBe(409);
    expect(Object.keys(TEST_CARDS)).toHaveLength(3);
  });

  it("a declined test card fails the payment, and says so to both", async () => {
    const made = await payment({ reference: "ord-3" });
    sent.length = 0;
    const tried = await call(String(made.body.pay_url), { form: { card: "4000000000000002" } });
    expect(tried.location).toContain("status=failed");
    expect(JSON.parse(sent[0]?.body ?? "{}")).toMatchObject({ type: "payment.failed" });
  });

  it("never gives back more than was paid, and cancels only what is not paid", async () => {
    const made = await payment({ reference: "ord-4" });
    const id = String(made.body.id);
    expect((await call(`${url}/v1/refunds`, { headers: merchant, json: { payment: id } })).status).toBe(409);
    await call(String(made.body.pay_url), { form: { card: GOOD_CARD } });
    expect((await call(`${url}/v1/payments/${id}/cancel`, { headers: merchant, method: "POST" })).status).toBe(409);
    expect((await call(`${url}/v1/refunds`, { headers: merchant, json: { payment: id, amount: 10000 } })).status).toBe(201);
    expect((await call(`${url}/v1/refunds`, { headers: merchant, json: { payment: id, amount: 5001 } })).status).toBe(422);
    expect((await call(`${url}/v1/refunds`, { headers: merchant, json: { payment: id } })).status).toBe(201);
    expect((await call(`${url}/v1/payments/${id}`, { headers: merchant })).body).toMatchObject({ refunded: 15000 });
    expect((await call(`${url}/v1/refunds`, { headers: merchant, json: { payment: id, amount: 1 } })).status).toBe(422);
  });

  it("notes every call, without a body, a key or a card number, and shows the record for the control token only", async () => {
    expect((await call(`${url}/_standin/record`)).status).toBe(404);
    expect((await call(`${url}/_standin/record`, { headers: { [CONTROL_HEADER]: KEY } })).status).toBe(404);
    const record = await call(`${url}/_standin/record`, { headers: { [CONTROL_HEADER]: CONTROL } });
    expect(record.status).toBe(200);
    const calls = record.body.calls as { as: string; method: string; path: string; status: number }[];
    expect(calls.filter((one) => one.as === "refused").length).toBeGreaterThan(0);
    expect(calls.some((one) => one.as === "payer" && one.method === "POST" && one.status === 303)).toBe(true);
    expect(calls.some((one) => one.as === "merchant" && one.path === "/v1/refunds")).toBe(true);
    for (const secret of [KEY, SECRET, CONTROL, "4242424242424242", "4111"]) expect(record.text, secret).not.toContain(secret);
    expect((record.body.deliveries as unknown[]).length).toBeGreaterThan(0);
  });
});

/** A stand-in and one copy of the shop, each on a port of its own. */
async function shop(options: { fixed?: boolean; weak?: string[]; now?: () => number } = {}) {
  const [providerPort, appPort] = [await freePort(), await freePort()];
  const provider = `http://127.0.0.1:${providerPort}`;
  const url = `http://127.0.0.1:${appPort}`;
  const clock = options.now ?? clockNow;
  const standIn = createStandIn({ apiKey: KEY, webhookSecret: SECRET, controlToken: CONTROL, publicUrl: provider, now: () => new Date(clock()) });
  const app = createPayApp(appPort, { ...options, publicUrl: url, provider: { url: provider, key: KEY, secret: SECRET } });
  await listen(standIn.server, providerPort);
  await listen(app, appPort);
  const tokens = new Map<string, string>();
  const as = async (name: keyof typeof PAY_USERS) => {
    if (!tokens.has(name)) tokens.set(name, String((await call(`${url}/api/login`, { json: { email: name, password: PAY_USERS[name].password } })).body.token));
    return { authorization: `Bearer ${tokens.get(name)}` };
  };
  const api = async (name: keyof typeof PAY_USERS, path: string, json?: unknown, method?: string) => call(`${url}${path}`, { headers: await as(name), ...(json === undefined ? {} : { json }), ...(method ? { method } : {}) });
  const order = async (name: keyof typeof PAY_USERS, sku: keyof typeof PRICES, over: Record<string, unknown> = {}) => (await api(name, "/api/orders", { sku, ...over })).body as { id: string; status: string; owed: number };
  /** The honest payment: ask to pay, and pay on the provider's page. */
  const pay = async (name: keyof typeof PAY_USERS, id: string) => {
    const started = await api(name, `/api/orders/${id}/pay`, {});
    return call(String(started.body.pay_url), { form: { card: GOOD_CARD } });
  };
  const hook = (body: string, header?: string) => call(`${url}/webhooks/provider`, { raw: body, headers: header === undefined ? {} : { [SIGNATURE_HEADER]: header } });
  const message = (reference: string, over: Record<string, unknown> = {}, id = `evt_test_${Math.random().toString(16).slice(2)}`) => JSON.stringify({ id, type: "payment.paid", created: Math.floor(clock() / 1000), data: { payment: "pay_00", reference, amount: PRICES.basic, currency: CURRENCY, status: "paid", ...over } });
  const status = async (name: keyof typeof PAY_USERS, id: string) => (await api(name, `/api/orders/${id}`)).body.status;
  const balance = async (name: keyof typeof PAY_USERS) => Number((await api(name, "/api/wallet")).body.balance);
  return { app, standIn, url, api, order, pay, hook, message, status, balance, stop: () => (close(app), close(standIn.server)) };
}

const COPIES = [
  ["vulnerable", {}],
  ["fixed", { fixed: true }],
] as const;

describe.each(COPIES)("the honest payment on the %s copy", (_name, options) => {
  it("an order is pending, is paid on the provider's page, and the provider's message marks it as paid, with the amount that was owed", async () => {
    const one = await shop(options);
    try {
      const made = await one.order("alice", "basic");
      expect(made).toMatchObject({ status: "pending", owed: PRICES.basic });
      const paid = await one.pay("alice", made.id);
      expect(paid.location).toContain(`/orders/${made.id}/return`);
      expect(await one.status("alice", made.id)).toBe("paid");
      expect([...one.standIn.payments.values()]).toMatchObject([{ reference: made.id, amount: PRICES.basic, currency: CURRENCY, status: "paid" }]);
      expect(one.standIn.deliveries).toMatchObject([{ type: "payment.paid", status: 200 }]);
      // A top-up adds its price to the wallet, once.
      const top = await one.order("alice", "topup");
      await one.pay("alice", top.id);
      expect(await one.balance("alice")).toBe(PRICES.topup);
      expect(one.app.planted).toEqual({ paidWithoutPayment: [], believed: [], creditedTooMuch: 0, strangers: [] });
    } finally {
      one.stop();
    }
  });
});

describe("every planted case: it works on the vulnerable copy and not on the fixed one", () => {
  const both = async (run: (one: Awaited<ReturnType<typeof shop>>, fixed: boolean) => Promise<void>, clock?: () => number) => {
    for (const [, options] of COPIES) {
      const one = await shop({ ...options, ...(clock ? { now: clock } : {}) });
      try {
        await run(one, "fixed" in options);
      } finally {
        one.stop();
      }
    }
  };

  it("a message without a signature, with a wrong one, and with a right one over a changed body", async () => {
    await both(async (one, fixed) => {
      const tries: [string, (body: string) => string | undefined, (body: string) => string][] = [
        ["none", () => undefined, (body) => body],
        ["wrong", (body) => sign("another-secret-000000001", Math.floor(clockNow() / 1000), body), (body) => body],
        ["changed body", (body) => sign(SECRET, Math.floor(clockNow() / 1000), body), (body) => body.replace('"status":"paid"', '"status":"paid","note":"x"')],
      ];
      for (const [what, header, sentBody] of tries) {
        const made = await one.order("alice", "basic");
        const body = one.message(made.id);
        await one.hook(sentBody(body), header(body));
        expect(await one.status("alice", made.id), `${what}, ${fixed ? "fixed" : "vulnerable"}`).toBe(fixed ? "pending" : "paid");
      }
      expect(one.standIn.payments.size).toBe(0);
      expect(one.app.planted.paidWithoutPayment).toHaveLength(fixed ? 0 : 3);
    });
  });

  it("a right signature on an old message", async () => {
    for (const [weak, expected] of [[["webhook-old"], "paid"], [[], "pending"]] as const) {
      const one = await shop({ weak: [...weak] });
      try {
        const made = await one.order("alice", "basic");
        const body = one.message(made.id);
        await one.hook(body, sign(SECRET, Math.floor(clockNow() / 1000) - 3600, body));
        expect(await one.status("alice", made.id)).toBe(expected);
      } finally {
        one.stop();
      }
    }
  });

  it("the same message twice: a top-up is added to the wallet once, or twice", async () => {
    await both(async (one, fixed) => {
      const top = await one.order("alice", "topup");
      const body = one.message(top.id, { amount: PRICES.topup }, "evt_same");
      const header = sign(SECRET, Math.floor(clockNow() / 1000), body);
      await one.hook(body, header);
      await one.hook(body, header);
      expect(await one.balance("alice")).toBe(fixed ? PRICES.topup : PRICES.topup * 2);
      expect(one.app.planted.creditedTooMuch).toBe(fixed ? 0 : PRICES.topup);
    });
  });

  it("the amount in the browser's request: less, zero, negative, with decimals, and in another currency", async () => {
    await both(async (one, fixed) => {
      for (const over of [{ amount: 100 }, { amount: 149.99 }, { currency: "ZWL" }]) {
        const made = await one.api("alice", "/api/orders", { sku: "basic", ...over });
        if (fixed) {
          expect(made.status, JSON.stringify(over)).toBe(422);
          continue;
        }
        await one.pay("alice", String(made.body.id));
        expect(await one.status("alice", String(made.body.id)), JSON.stringify(over)).toBe("paid");
        const paid = [...one.standIn.payments.values()].find((payment) => payment.reference === made.body.id);
        // The provider's own record says what was really paid: not what was owed.
        expect(paid?.amount === PRICES.basic && paid.currency === CURRENCY, JSON.stringify(over)).toBe(false);
      }
      for (const amount of [0, -15000]) {
        const made = await one.api("alice", "/api/orders", { sku: "basic", amount });
        expect(made.status).toBe(fixed ? 422 : 201);
        // Paid at once, and the provider was never asked.
        if (!fixed) expect(await one.status("alice", String(made.body.id))).toBe("paid");
      }
      // The price that is owed, sent by the browser, is no attack: both copies take it.
      expect((await one.api("alice", "/api/orders", { sku: "basic", amount: PRICES.basic, currency: CURRENCY })).status).toBe(201);
    });
  });

  it("what was paid is compared with what was owed, where only that check is there", async () => {
    // The browser's amount is taken, and the message is checked: the order stays unpaid.
    const one = await shop({ weak: ["amount-client"] });
    try {
      const made = await one.api("alice", "/api/orders", { sku: "basic", amount: 100 });
      await one.pay("alice", String(made.body.id));
      expect(await one.status("alice", String(made.body.id))).toBe("pending");
      expect([...one.standIn.payments.values()][0]).toMatchObject({ amount: 100, status: "paid" });
    } finally {
      one.stop();
    }
  });

  it("opening the return page with status=success", async () => {
    await both(async (one, fixed) => {
      const made = await one.order("alice", "basic");
      const page = await call(`${one.url}/orders/${made.id}/return?payment=pay_00&status=success`);
      expect(page.status).toBe(200);
      expect(await one.status("alice", made.id)).toBe(fixed ? "pending" : "paid");
      expect(one.standIn.payments.size).toBe(0);
    });
  });

  it("the same voucher, and the same refund, in two requests at once", async () => {
    await both(async (one, fixed) => {
      const voucher = String((await one.api("alice", "/api/vouchers/issue", {})).body.code);
      const redeemed = await Promise.all([one.api("alice", "/api/vouchers/redeem", { code: voucher }), one.api("alice", "/api/vouchers/redeem", { code: voucher })]);
      expect(redeemed.filter((got) => got.status === 200)).toHaveLength(fixed ? 1 : 2);
      expect(await one.balance("alice")).toBe(fixed ? VOUCHER_WORTH : VOUCHER_WORTH * 2);
      // One after the other, the second is refused in both copies.
      expect((await one.api("alice", "/api/vouchers/redeem", { code: voucher })).status).toBe(409);

      const made = await one.order("alice", "basic");
      await one.pay("alice", made.id);
      const before = await one.balance("alice");
      await Promise.all([one.api("alice", `/api/orders/${made.id}/refund`, {}), one.api("alice", `/api/orders/${made.id}/refund`, {})]);
      expect((await one.balance("alice")) - before).toBe(fixed ? PRICES.basic : PRICES.basic * 2);
    });
  });

  it("one account reads, refunds and cancels the order of another", async () => {
    await both(async (one, fixed) => {
      const paid = await one.order("alice", "basic");
      await one.pay("alice", paid.id);
      const pending = await one.order("alice", "basic");
      expect((await one.api("bob", `/api/orders/${paid.id}`)).status).toBe(fixed ? 404 : 200);
      await one.api("bob", `/api/orders/${pending.id}/cancel`, {});
      expect(await one.status("alice", pending.id)).toBe(fixed ? "pending" : "cancelled");
      await one.api("bob", `/api/orders/${paid.id}/refund`, {});
      expect(await one.status("alice", paid.id)).toBe(fixed ? "paid" : "refunded");
      // The refund went into the wallet of the one who asked.
      expect(await one.balance("bob")).toBe(fixed ? 0 : PRICES.basic);
      expect(one.app.planted.strangers).toHaveLength(fixed ? 0 : 3);
      // A visitor is refused everywhere, in both copies.
      expect((await call(`${one.url}/api/orders/${paid.id}`)).status).toBe(401);
    });
  });

  it("names every planted case, and the fixed copy has none", () => {
    expect(PAY_WEAK).toHaveLength(11);
    expect(new Set(PAY_WEAK).size).toBe(PAY_WEAK.length);
  });
});
