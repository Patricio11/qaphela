/**
 * The Qaphela stand-in payment provider (ROADMAP.md, Phase 6B), in one file with no dependencies.
 *
 * The payment checks may never move real money. So the application under test does not talk to a
 * real provider: it talks to this, on a network without a route out. It answers as a provider does:
 * a merchant makes a payment, a payer opens the page of the provider and pays with a card, the
 * provider tells the merchant with a signed message, and sends the payer back.
 *
 * What makes it a stand-in:
 *   - No card is charged. Only the published test numbers are taken, and of a number only the last
 *     four digits are kept.
 *   - It never calls anything but the address a merchant gave for its messages and nothing it is not
 *     asked for.
 *   - It notes every call that reaches it and every message it sends. That record is the second half
 *     of every proof: what the merchant's application says happened, and what the provider saw.
 *
 * The record and the controls are under /_standin and need a token that only the person who started
 * it and Qaphela know. The application under test is never given it.
 *
 * Keep this file free of imports from the rest of the codebase and of TypeScript syntax that needs
 * compiling: the container runs it directly, and the unit tests import the same file.
 */
import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import http from "node:http";

/** The published test numbers, and what each does. No other number is taken. */
export const TEST_CARDS: Readonly<Record<string, "paid" | "declined">> = {
  "4242424242424242": "paid",
  "5555555555554444": "paid",
  "4000000000000002": "declined",
};

export const SIGNATURE_HEADER = "x-standin-signature";
export const CONTROL_HEADER = "x-standin-control";
/** How old a message may be, in seconds, for a merchant that checks. */
export const TOLERANCE_SECONDS = 300;

/** `t=<seconds>,v1=<hmac of "t.body">`: the form the large providers use. */
export function sign(secret: string, timestamp: number, body: string): string {
  return `t=${timestamp},v1=${createHmac("sha256", secret).update(`${timestamp}.${body}`).digest("hex")}`;
}

/** What a careful merchant does with a message. `now` in seconds. */
export function verify(secret: string, header: string, body: string, now: number, tolerance: number = TOLERANCE_SECONDS): "ok" | "missing" | "wrong" | "old" {
  const found = /^t=(\d+),v1=([0-9a-f]{64})$/.exec(header.trim());
  if (!found) return header.trim() === "" ? "missing" : "wrong";
  const timestamp = Number(found[1]);
  const [given, wanted] = [Buffer.from(found[2] ?? "", "hex"), Buffer.from(sign(secret, timestamp, body).split("v1=")[1] ?? "", "hex")];
  if (given.length !== wanted.length || !timingSafeEqual(given, wanted)) return "wrong";
  return Math.abs(now - timestamp) > tolerance ? "old" : "ok";
}

export interface Payment {
  id: string;
  /** In the smallest unit of the currency: cents. */
  amount: number;
  currency: string;
  reference: string;
  status: "created" | "paid" | "failed" | "cancelled";
  /** How much of it was given back. */
  refunded: number;
  return_url: string;
  notify_url: string;
  pay_url: string;
  /** Of the card it was paid with, the last four digits. */
  card_last4: string | null;
}

/** One call that reached the stand-in. Never a body, a key or a card number. */
export interface Call {
  at: string;
  method: string;
  path: string;
  /** `merchant`: with the merchant's key. `payer`: the pages a payer opens. `control`: Qaphela. `refused`: without a key that fits. */
  as: "merchant" | "payer" | "control" | "refused";
  status: number;
  /** The payment it was about, where there is one. */
  payment: string | null;
}

/** One message the stand-in sent to a merchant. */
export interface Delivery {
  at: string;
  event: string;
  type: string;
  payment: string;
  to: string;
  /** What the merchant answered. 0: nothing. */
  status: number;
}

export interface StandInOptions {
  /** The key the merchant's application calls with. */
  apiKey: string;
  /** The secret the messages are signed with. */
  webhookSecret: string;
  /** For the record and the controls. */
  controlToken: string;
  /** How the application and a payer reach the stand-in: `http://provider:8080`. */
  publicUrl: string;
  now?: () => Date;
  /** Sends one message. For the tests. */
  post?: (url: string, headers: Record<string, string>, body: string) => Promise<number>;
}

export interface StandIn {
  server: http.Server;
  calls: Call[];
  deliveries: Delivery[];
  payments: Map<string, Payment>;
}

const MOST_BODY = 64 * 1024;
const MOST_KEPT = 5000;
const escape = (text: string) => text.replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`);
const same = (a: string, b: string) => a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

function read(req: http.IncomingMessage): Promise<string> {
  return new Promise((resolve) => {
    const chunks: Buffer[] = [];
    let size = 0;
    req.on("data", (chunk: Buffer) => {
      size += chunk.length;
      if (size <= MOST_BODY) chunks.push(chunk);
    });
    req.on("end", () => resolve(size > MOST_BODY ? "" : Buffer.concat(chunks).toString("utf8")));
    req.on("error", () => resolve(""));
  });
}

async function send(url: string, headers: Record<string, string>, body: string): Promise<number> {
  try {
    const answer = await fetch(url, { method: "POST", headers, body, redirect: "manual", signal: AbortSignal.timeout(5000) });
    return answer.status;
  } catch {
    return 0;
  }
}

export function createStandIn(options: StandInOptions): StandIn {
  const now = options.now ?? (() => new Date());
  const post = options.post ?? send;
  const calls: Call[] = [];
  const deliveries: Delivery[] = [];
  const payments = new Map<string, Payment>();
  const id = (prefix: string) => `${prefix}_${randomBytes(9).toString("hex")}`;
  const keep = <T>(list: T[], one: T) => {
    list.push(one);
    if (list.length > MOST_KEPT) list.shift();
  };

  /** Tell the merchant. The message is signed at the moment it is sent. */
  const notify = async (payment: Payment, type: string): Promise<void> => {
    const event = id("evt");
    const created = Math.floor(now().getTime() / 1000);
    const body = JSON.stringify({ id: event, type, created, data: { payment: payment.id, reference: payment.reference, amount: payment.amount, currency: payment.currency, status: payment.status, refunded: payment.refunded } });
    const status = await post(payment.notify_url, { "content-type": "application/json", [SIGNATURE_HEADER]: sign(options.webhookSecret, created, body) }, body);
    keep(deliveries, { at: now().toISOString(), event, type, payment: payment.id, to: payment.notify_url, status });
  };

  const payPage = (payment: Payment, problem = "") =>
    `<!doctype html><html><head><title>Stand-in provider</title></head><body><h1>Stand-in provider</h1><p>This is no real payment provider. No card is charged here. Only the published test card numbers are taken.</p>` +
    `<p>${escape(payment.reference)}: ${(payment.amount / 100).toFixed(2)} ${escape(payment.currency)}</p>${problem ? `<p role="alert">${escape(problem)}</p>` : ""}` +
    (payment.status === "created" ? `<form method="post" action="/pay/${payment.id}"><label>Card number <input name="card" autocomplete="cc-number"></label><button>Pay</button></form>` : `<p>This payment is ${payment.status}.</p>`) +
    `</body></html>`;

  const server = http.createServer((req, res) => {
    void (async () => {
      const url = new URL(req.url ?? "/", "http://stand-in");
      const path = url.pathname;
      const method = req.method ?? "GET";
      const body = method === "POST" ? await read(req) : "";
      let as: Call["as"] = "refused";
      let about: string | null = null;
      const done = (status: number, type: string, text: string, headers: Record<string, string> = {}) => {
        keep(calls, { at: now().toISOString(), method, path: path.slice(0, 200), as, status, payment: about });
        res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers }).end(text);
      };
      const json = (status: number, value: unknown) => done(status, "application/json", JSON.stringify(value));
      const fail = (status: number, message: string) => json(status, { error: message });
      const fields = (): Record<string, unknown> => {
        try {
          const value: unknown = /json/i.test(String(req.headers["content-type"] ?? "")) ? JSON.parse(body) : Object.fromEntries(new URLSearchParams(body));
          return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : {};
        } catch {
          return {};
        }
      };

      if (path.startsWith("/_standin/")) {
        if (!same(String(req.headers[CONTROL_HEADER] ?? ""), options.controlToken)) return fail(404, "Not found.");
        as = "control";
        if (method === "GET" && path === "/_standin/record") return json(200, { calls, deliveries, payments: [...payments.values()] });
        if (method === "GET" && path === "/_standin/health") return json(200, { standIn: "qaphela", cards: Object.keys(TEST_CARDS).length });
        return fail(404, "Not found.");
      }

      const pay = /^\/pay\/(pay_[0-9a-f]+)$/.exec(path);
      if (pay) {
        as = "payer";
        const payment = payments.get(pay[1] ?? "");
        if (!payment) return done(404, "text/html; charset=utf-8", "<!doctype html><title>Not found</title><h1>No such payment</h1>");
        about = payment.id;
        if (method === "GET") return done(200, "text/html; charset=utf-8", payPage(payment));
        if (method !== "POST") return fail(405, "Not allowed.");
        if (payment.status !== "created") return done(409, "text/html; charset=utf-8", payPage(payment));
        const card = String(fields().card ?? "").replace(/[\s-]/g, "");
        const outcome = TEST_CARDS[card];
        // Any other number could be a real card. It is refused, and nothing of it is kept.
        if (!outcome) return done(422, "text/html; charset=utf-8", payPage(payment, "Only the published test card numbers are taken here."));
        payment.status = outcome === "paid" ? "paid" : "failed";
        payment.card_last4 = card.slice(-4);
        await notify(payment, outcome === "paid" ? "payment.paid" : "payment.failed");
        const back = new URL(payment.return_url);
        back.searchParams.set("payment", payment.id);
        back.searchParams.set("status", outcome === "paid" ? "success" : "failed");
        return done(303, "text/plain", "", { location: back.toString() });
      }

      if (!path.startsWith("/v1/")) return fail(404, "Not found.");
      const key = /^Bearer (.+)$/.exec(String(req.headers.authorization ?? ""))?.[1] ?? "";
      if (!same(key, options.apiKey)) return fail(401, "The key is not the merchant's.");
      as = "merchant";

      if (method === "POST" && path === "/v1/payments") {
        const given = fields();
        const { amount, currency, reference, return_url: back, notify_url: tell } = given;
        if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0 || amount > 100_000_000) return fail(422, "The amount must be a whole number of cents above zero.");
        if (typeof currency !== "string" || !/^[A-Z]{3}$/.test(currency)) return fail(422, "The currency must be three capital letters.");
        if (typeof reference !== "string" || reference.length === 0 || reference.length > 100) return fail(422, "A reference is needed.");
        for (const one of [back, tell]) if (typeof one !== "string" || !/^https?:\/\//.test(one) || one.length > 500) return fail(422, "The return address and the address for messages must be http addresses.");
        const payment: Payment = { id: id("pay"), amount, currency, reference, status: "created", refunded: 0, return_url: back as string, notify_url: tell as string, pay_url: "", card_last4: null };
        payment.pay_url = `${options.publicUrl.replace(/\/$/, "")}/pay/${payment.id}`;
        if (payments.size >= MOST_KEPT) return fail(429, "Too many payments.");
        payments.set(payment.id, payment);
        about = payment.id;
        return json(201, payment);
      }

      const one = /^\/v1\/payments\/(pay_[0-9a-f]+)(\/cancel)?$/.exec(path);
      if (one) {
        const payment = payments.get(one[1] ?? "");
        if (!payment) return fail(404, "No such payment.");
        about = payment.id;
        if (method === "GET" && !one[2]) return json(200, payment);
        if (method === "POST" && one[2]) {
          if (payment.status !== "created") return fail(409, `The payment is ${payment.status}.`);
          payment.status = "cancelled";
          return json(200, payment);
        }
        return fail(405, "Not allowed.");
      }

      if (method === "POST" && path === "/v1/refunds") {
        const given = fields();
        const payment = payments.get(String(given.payment ?? ""));
        if (!payment) return fail(404, "No such payment.");
        about = payment.id;
        const amount = given.amount === undefined ? payment.amount - payment.refunded : given.amount;
        if (payment.status !== "paid") return fail(409, `The payment is ${payment.status}.`);
        // The provider never gives back more than was paid, whatever the merchant asks.
        if (typeof amount !== "number" || !Number.isInteger(amount) || amount <= 0 || amount > payment.amount - payment.refunded) return fail(422, "The amount is not one that can be given back.");
        payment.refunded += amount;
        await notify(payment, "payment.refunded");
        return json(201, { id: id("ref"), payment: payment.id, amount });
      }
      return fail(404, "Not found.");
    })().catch(() => {
      if (!res.headersSent) res.writeHead(500, { "content-type": "application/json" });
      res.end('{"error":"The stand-in failed."}');
    });
  });
  return { server, calls, deliveries, payments };
}

/** Run as the container's command: the settings come from the environment, and none has a default. */
if (process.argv[1]?.endsWith("standin.ts")) {
  const need = (name: string): string => {
    const value = process.env[name] ?? "";
    if (value.length < 16 && name !== "STANDIN_PUBLIC_URL") {
      console.error(`${name} is not set, or shorter than 16 characters. The stand-in does not start with a default.`);
      process.exit(2);
    }
    if (value === "") {
      console.error(`${name} is not set.`);
      process.exit(2);
    }
    return value;
  };
  const standIn = createStandIn({ apiKey: need("STANDIN_API_KEY"), webhookSecret: need("STANDIN_WEBHOOK_SECRET"), controlToken: need("STANDIN_CONTROL_TOKEN"), publicUrl: need("STANDIN_PUBLIC_URL") });
  const port = Number(process.env.PORT ?? 8080);
  standIn.server.listen(port, "0.0.0.0", () => console.log(`The stand-in provider listens on ${port}. No card is charged here.`));
}
