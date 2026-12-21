// @ts-check
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";

/**
 * The known-answer app for the payment checks (ROADMAP.md, Phase 6B). A small shop with a wallet. One
 * app, two copies: `createPayApp(port, options)` has its checks missing in the places listed below, and
 * with `{ fixed: true }` it has them all. The fixed copy is what measures false positives.
 *
 * It never talks to a real provider. `provider.url` is the stand-in (scanner-images/pay-standin), and
 * the honest payment works in both copies: make an order, ask to pay, pay on the provider's page, the
 * provider's message marks the order as paid.
 *
 * Planted, each by itself (PAY_WEAK), vulnerable copy only:
 *   webhook-unsigned   a message of the provider is believed without a signature, with a wrong one,
 *                      and with a right one over a changed body
 *   webhook-old        the signature is checked and its time is not: an old message is believed
 *   webhook-twice      the same message is taken twice, and a top-up is added to the wallet twice
 *   amount-client      the amount and the currency of an order are what the browser's request says.
 *                      Zero or less counts as nothing to pay, and the order is paid at once
 *   amount-unchecked   what the provider says was paid is not compared with what was owed
 *   return-marks-paid  opening the return page with status=success marks the order as paid
 *   race-voucher       a voucher is looked at, then used: two requests at once both use it
 *   race-refund        the same for a refund to the wallet
 *   other-read         an order is shown to whoever is signed in
 *   other-refund       an order is refunded for whoever is signed in, into that person's wallet
 *   other-cancel       an order is cancelled for whoever is signed in
 *
 * `app.planted` is the app's own count of what must not happen, for a test to compare with.
 */

export const PAY_USERS = {
  alice: { password: "alice-Pw-7731-k" },
  bob: { password: "bob-Pw-4402-m" },
};
export const PAY_WEAK = ["webhook-unsigned", "webhook-old", "webhook-twice", "amount-client", "amount-unchecked", "return-marks-paid", "race-voucher", "race-refund", "other-read", "other-refund", "other-cancel"];
/** What can be bought, in cents. A top-up adds its price to the wallet when it is paid. */
export const PRICES = { basic: 15000, topup: 5000 };
export const CURRENCY = "ZAR";
export const VOUCHER_WORTH = 1000;
const TOLERANCE_SECONDS = 300;

/**
 * @param {number} port
 * `publicUrl`: how the provider and a payer reach this app. `delay`: how many milliseconds a change takes.
 * @param {{ fixed?: boolean, weak?: string[], publicUrl?: string, delay?: number, now?: () => number, provider: { url: string, key: string, secret: string } }} options
 */
export function createPayApp(port, { fixed = false, weak = fixed ? [] : PAY_WEAK, publicUrl = `http://localhost:${port}`, delay = 20, now = Date.now, provider }) {
  const is = (/** @type {string} */ name) => weak.includes(name);
  const planted = {
    /** Orders that were marked as paid without a payment of what was owed. */
    paidWithoutPayment: /** @type {string[]} */ ([]),
    /** Messages that were believed and should not have been, by why. */
    believed: /** @type {string[]} */ ([]),
    /** Cents that were added to a wallet and should not have been. */
    creditedTooMuch: 0,
    /** What somebody did with an order of another. */
    strangers: /** @type {string[]} */ ([]),
  };
  /** @type {Map<string, string>} */
  const sessions = new Map();
  /** @typedef {{ id: string, owner: string, sku: string, owed: number, charge: number, currency: string, status: "pending" | "paid" | "cancelled" | "refunded", payment: string | null, paid: number }} Order */
  /** @type {Map<string, Order>} */
  const orders = new Map();
  /** @type {Record<string, number>} */
  const wallets = Object.fromEntries(Object.keys(PAY_USERS).map((name) => [name, 0]));
  /** @type {Map<string, { owner: string, used: boolean }>} */
  const vouchers = new Map();
  /** @type {Set<string>} */
  const events = new Set();
  const wait = () => new Promise((resolve) => setTimeout(resolve, delay));
  const view = (/** @type {Order} */ order) => ({ id: order.id, sku: order.sku, owed: order.owed, currency: order.currency, status: order.status, paid: order.paid });

  /** @param {string} path @param {unknown} [body] */
  const ask = async (path, body) => {
    try {
      const answer = await fetch(`${provider.url}${path}`, { method: body === undefined ? "GET" : "POST", headers: { authorization: `Bearer ${provider.key}`, "content-type": "application/json" }, ...(body === undefined ? {} : { body: JSON.stringify(body) }), signal: AbortSignal.timeout(5000) });
      return { status: answer.status, body: /** @type {Record<string, unknown>} */ (await answer.json().catch(() => ({}))) };
    } catch {
      return { status: 0, body: /** @type {Record<string, unknown>} */ ({}) };
    }
  };

  /** Mark as paid, and add a top-up to the wallet. @param {Order} order @param {number} amount */
  const settle = (order, amount) => {
    order.paid += amount;
    if (order.status === "pending") order.status = "paid";
    if (order.sku === "topup") wallets[order.owner] = (wallets[order.owner] ?? 0) + order.owed;
  };

  /** @param {string} header @param {string} raw */
  const signature = (header, raw) => {
    const found = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header.trim());
    if (!found) return "missing";
    const wanted = createHmac("sha256", provider.secret).update(`${found[1]}.${raw}`).digest();
    const given = Buffer.from(found[2] ?? "", "hex");
    if (given.length !== wanted.length || !timingSafeEqual(given, wanted)) return "wrong";
    return Math.abs(Math.floor(now() / 1000) - Number(found[1])) > TOLERANCE_SECONDS ? "old" : "ok";
  };

  const server = http.createServer((req, res) => {
    /** @type {Buffer[]} */
    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => void answer(req, res, Buffer.concat(chunks).toString("utf8")).catch(() => void res.writeHead(500, { "content-type": "application/json" }).end('{"error":"failed"}')));
  });

  /** @param {http.IncomingMessage} req @param {http.ServerResponse} res @param {string} raw */
  async function answer(req, res, raw) {
    const { pathname: path, searchParams } = new URL(req.url ?? "/", publicUrl);
    const method = req.method ?? "GET";
    /** @param {number} status @param {unknown} [value] */
    const json = (status, value = {}) => void res.writeHead(status, { "content-type": "application/json" }).end(JSON.stringify(value));
    /** @param {string} body @param {number} [status] */
    const html = (body, status = 200) => void res.writeHead(status, { "content-type": "text/html; charset=utf-8" }).end(`<!doctype html><title>Wren shop</title>${body}`);
    /** @type {Record<string, unknown>} */
    let body = {};
    try {
      body = /json/.test(req.headers["content-type"] ?? "") ? JSON.parse(raw) : Object.fromEntries(new URLSearchParams(raw));
    } catch {
      // An empty body.
    }
    const name = sessions.get(/^Bearer (.+)$/.exec(req.headers.authorization ?? "")?.[1] ?? "") ?? null;

    if (path === "/" && method === "GET") return html('<h1>Wren shop</h1><a href="/about">About</a>');
    if (path === "/about" && method === "GET") return html("<h1>About</h1><p>A shop with a wallet.</p>");
    if (path === "/api/login" && method === "POST") {
      const user = String(body.email);
      if (!Object.hasOwn(PAY_USERS, user) || PAY_USERS[/** @type {keyof typeof PAY_USERS} */ (user)].password !== body.password) return json(401, { error: "Wrong email or password" });
      const token = randomBytes(24).toString("hex");
      sessions.set(token, user);
      return json(200, { token });
    }

    // The provider's message. Nobody is signed in: the signature is what says who sends it.
    if (path === "/webhooks/provider" && method === "POST") {
      const checked = signature(String(req.headers["x-standin-signature"] ?? ""), raw);
      if ((checked === "missing" || checked === "wrong") && !is("webhook-unsigned")) return json(400, { error: "The signature does not fit." });
      if (checked === "old" && !is("webhook-old") && !is("webhook-unsigned")) return json(400, { error: "The message is too old." });
      const data = /** @type {Record<string, unknown>} */ (body.data ?? {});
      const event = String(body.id ?? "");
      if (events.has(event) && !is("webhook-twice")) return json(200, { received: true, known: true });
      const order = orders.get(String(data.reference ?? ""));
      if (!order) return json(200, { received: true });
      if (checked !== "ok") planted.believed.push(checked);
      if (events.has(event)) planted.believed.push("twice");
      events.add(event);
      if (body.type === "payment.paid") {
        const amount = Number(data.amount);
        if (!is("amount-unchecked") && (amount !== order.owed || data.currency !== CURRENCY)) return json(200, { received: true, refused: "The amount is not what was owed." });
        if (amount !== order.owed || data.currency !== CURRENCY || checked !== "ok") planted.paidWithoutPayment.push(order.id);
        if (order.status === "paid" && order.sku === "topup") planted.creditedTooMuch += order.owed;
        if (order.status === "pending" || (order.sku === "topup" && is("webhook-twice"))) settle(order, amount);
      }
      return json(200, { received: true });
    }

    // Where the provider sends the payer back. Both copies show the order. Only the weak one believes the address.
    const back = method === "GET" ? /^\/orders\/([\w-]+)\/return$/.exec(path) : null;
    if (back) {
      const order = orders.get(back[1] ?? "");
      if (!order) return html("<h1>Not found</h1>", 404);
      if (is("return-marks-paid") && searchParams.get("status") === "success" && order.status === "pending") {
        planted.paidWithoutPayment.push(order.id);
        settle(order, 0);
      }
      return html(`<h1>Order ${order.id}</h1><p>${order.status === "paid" ? "Thank you. Your payment arrived." : "We are waiting for the payment."}</p>`);
    }

    if (!path.startsWith("/api/")) return html("<h1>Not found</h1>", 404);
    if (name === null) return json(401, { error: "Sign in first" });
    if (path === "/api/me" && method === "GET") return json(200, { name });
    if (path === "/api/wallet" && method === "GET") return json(200, { balance: wallets[name] ?? 0, currency: CURRENCY });
    if (path === "/api/orders" && method === "GET") return json(200, { orders: [...orders.values()].filter((one) => one.owner === name).map(view) });

    if (path === "/api/orders" && method === "POST") {
      const sku = String(body.sku ?? "");
      if (!Object.hasOwn(PRICES, sku)) return json(422, { error: "No such product" });
      const owed = PRICES[/** @type {keyof typeof PRICES} */ (sku)];
      const sent = body.amount !== undefined || body.currency !== undefined;
      if (sent && !is("amount-client")) {
        // The careful copy takes no price from the browser at all.
        if ((body.amount !== undefined && body.amount !== owed) || (body.currency !== undefined && body.currency !== CURRENCY)) return json(422, { error: "The price is not the browser's to say." });
      }
      const charge = is("amount-client") && body.amount !== undefined ? Math.floor(Number(body.amount)) : owed;
      const currency = is("amount-client") && typeof body.currency === "string" ? body.currency : CURRENCY;
      /** @type {Order} */
      const order = { id: `ord-${randomBytes(6).toString("hex")}`, owner: name, sku, owed, charge, currency, status: "pending", payment: null, paid: 0 };
      orders.set(order.id, order);
      if (!(charge > 0)) {
        // Nothing to pay, so it counts as paid.
        planted.paidWithoutPayment.push(order.id);
        settle(order, 0);
      }
      return json(201, view(order));
    }

    if (path === "/api/vouchers/issue" && method === "POST") {
      // How a test gets a fresh voucher, in both copies.
      const code = `WREN-${randomBytes(5).toString("hex").toUpperCase()}`;
      vouchers.set(code, { owner: name, used: false });
      return json(201, { code, worth: VOUCHER_WORTH });
    }
    if (path === "/api/vouchers/redeem" && method === "POST") {
      const voucher = vouchers.get(String(body.code ?? ""));
      if (!voucher || voucher.owner !== name || voucher.used) return json(409, { error: "The voucher is not there, or used." });
      if (is("race-voucher")) await wait();
      if (voucher.used) planted.creditedTooMuch += VOUCHER_WORTH;
      voucher.used = true;
      wallets[name] = (wallets[name] ?? 0) + VOUCHER_WORTH;
      return json(200, { balance: wallets[name] });
    }

    const one = /^\/api\/orders\/([\w-]+)(?:\/(pay|refund|cancel))?$/.exec(path);
    if (!one) return json(404, { error: "Not found" });
    const order = orders.get(one[1] ?? "");
    const act = one[2] ?? "read";
    if (!order) return json(404, { error: "Not found" });
    const own = order.owner === name;
    if (!own && !is(`other-${act}`)) return json(404, { error: "Not found" });
    if (!own) planted.strangers.push(`${act} ${order.id}`);

    if (act === "read" && method === "GET") return json(200, view(order));
    if (method !== "POST") return json(405, { error: "Not allowed" });
    if (act === "pay") {
      if (order.status !== "pending") return json(409, { error: `The order is ${order.status}.` });
      const made = await ask("/v1/payments", { amount: order.charge, currency: order.currency, reference: order.id, return_url: `${publicUrl}/orders/${order.id}/return`, notify_url: `${publicUrl}/webhooks/provider` });
      if (made.status !== 201) return json(502, { error: "The provider did not take the payment." });
      order.payment = String(made.body.id);
      return json(200, { payment: order.payment, pay_url: made.body.pay_url });
    }
    if (act === "cancel") {
      if (order.status !== "pending") return json(409, { error: `The order is ${order.status}.` });
      order.status = "cancelled";
      return json(200, view(order));
    }
    if (act === "refund") {
      // A refund goes to the wallet of whoever asks for it.
      if (order.status !== "paid") return json(409, { error: `The order is ${order.status}.` });
      if (is("race-refund")) await wait();
      else order.status = "refunded";
      if (order.status === "refunded" && is("race-refund")) planted.creditedTooMuch += order.owed;
      order.status = "refunded";
      if (!own) planted.creditedTooMuch += order.owed;
      wallets[name] = (wallets[name] ?? 0) + order.owed;
      return json(200, { ...view(order), balance: wallets[name] });
    }
    return json(404, { error: "Not found" });
  }

  return Object.assign(server, { planted, orders, wallets });
}
