/**
 * The payment checks (ROADMAP.md, Phase 6B). What is built of them is the honest payment that has to go first:
 * the buyer makes an order, asks to pay, pays on the page of the stand-in provider with a published test card,
 * and reads the order back. It is the positive control. A check that later says "the order was marked as paid
 * without a payment" means something only where an honest payment is seen to work, and to work the usual way.
 *
 * The proof is never a status code. It has two halves: what the buyer reads back of the order, and what the
 * stand-in's own record says of the payment and of the message it sent.
 *
 * It runs inside the proxy from beginning to end. No real card can be used: the only page a card number is sent
 * to is the stand-in's, at the address the settings name, and an application that answers with another address
 * for its provider ends the check before anything is paid.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import type { ReceivedResponse, SentRequest } from "./identity.ts";
import { cardDigits, type PaymentFacts, type PaymentFlowConfig, type PaymentSend, PUBLISHED_TEST_CARDS } from "./payment-rules.ts";

/** What the stand-in's record holds, as far as this reads it (scanner-images/pay-standin/standin.ts). */
export interface StandInRecord {
  calls: { method: string; path: string; as: string; status: number; payment: string | null }[];
  deliveries: { type: string; payment: string; to: string; status: number }[];
  payments: { id: string; amount: number; currency: string; reference: string; status: string; refunded: number; card_last4: string | null }[];
}

export interface PaymentTools {
  /** To the target, as the buyer. */
  send: (request: SentRequest) => Promise<ReceivedResponse>;
  /** The stand-in's record. Throws when it does not answer, or does not take the token. */
  record: () => Promise<StandInRecord>;
  /** Pay on the stand-in's page with a published test card. The redirect is not followed. */
  pay: (payment: string, card: string) => Promise<{ status: number; location: string | null; change?: string }>;
  /** A request of this check did what it was sent for, as something else than its own answer showed. */
  seen?: (change: string, detail: string) => void;
  wait: (ms: number) => Promise<void>;
}

/** Nothing can be said: the target or the stand-in did not answer, or answered what the settings do not describe. */
class Unclear extends Error {}

/** How long the order may take to show what the provider's message said. */
const SETTLE_TRIES = 20;
const SETTLE_MS = 500;

/** A value of a JSON answer, by its name, with dots for one inside another. Null where there is none. */
export function fieldOf(body: string, dotted: string): string | number | boolean | null {
  let at: unknown;
  try {
    at = JSON.parse(body);
  } catch {
    return null;
  }
  for (const key of dotted.split(".")) {
    if (at === null || typeof at !== "object" || Array.isArray(at) || !Object.hasOwn(at, key)) return null;
    at = (at as Record<string, unknown>)[key];
  }
  return typeof at === "string" || typeof at === "number" || typeof at === "boolean" ? at : null;
}

/**
 * The payment that an address of the provider's page is for, or why no card is sent there. Only the stand-in's
 * own page is taken, at exactly the address of the settings: whatever else an application names as its provider
 * could be a real one.
 */
export function payPageOf(address: unknown, provider: string): { payment: string } | { problem: string } {
  if (typeof address !== "string" || !URL.canParse(address)) return { problem: "The application gave no address for the provider's page where the settings say it is." };
  const [at, own] = [new URL(address), new URL(provider)];
  if (at.origin !== own.origin || at.username !== "" || at.password !== "") return { problem: `The application sends its payers to ${at.host}, and not to the stand-in provider at ${own.host}. No card was sent anywhere.` };
  const found = /^\/pay\/(pay_[0-9a-f]{1,64})$/.exec(at.pathname);
  if (!found || at.search !== "" || at.hash !== "") return { problem: "The address for the provider's page is not a page of the stand-in. No card was sent anywhere." };
  return { payment: found[1] ?? "" };
}

/** The body of one request of the settings. `values`: what stands in for a holder such as `{code}`. */
export function bodyOf(send: PaymentSend, values: Record<string, string> = {}): { body: string; contentType: string } {
  const filled = Object.entries(send.fields).map(([name, value]) => [name, typeof value === "string" && Object.hasOwn(values, value) ? (values[value] ?? "") : value] as const);
  if (send.type === "json") return { body: JSON.stringify(Object.fromEntries(filled)), contentType: "application/json" };
  return { body: new URLSearchParams(filled.map(([name, value]) => [name, value === null ? "" : String(value)])).toString(), contentType: "application/x-www-form-urlencoded" };
}

type Payment = StandInRecord["payments"][number];

/**
 * What the two halves of the proof say together, after the payer paid. Pure. `status`: what the buyer read back.
 * Returns the notes that keep the honest payment from counting, which is none when it went the usual way.
 */
export function judgeBaseline(config: Pick<PaymentFlowConfig, "read" | "currency" | "webhook" | "card">, origin: string, seen: { status: string | number | boolean | null; payment: Payment | undefined; deliveries: StandInRecord["deliveries"] }): string[] {
  const notes: string[] = [];
  const { payment, status } = seen;
  const paid = String(status) === config.read.paid;
  if (!payment) return ["The stand-in no longer knows the payment, so nothing can be said."];
  if (payment.status !== "paid") notes.push(paid ? `The buyer reads the order back as ${config.read.paid}, and the stand-in's record shows the payment as ${payment.status}. That is not an honest payment, and it is not judged here.` : `The stand-in's record shows the payment as ${payment.status} after the test card was sent.`);
  else if (!paid) notes.push(`The stand-in's record shows the payment as paid, and the buyer still reads the order back as ${status === null ? "nothing where the settings say the status is" : String(status)}, not as ${config.read.paid}.`);
  if (payment.currency !== config.currency) notes.push(`The payment was made in ${payment.currency}, and the settings say that the shop charges in ${config.currency}.`);
  if (payment.card_last4 !== cardDigits(config.card).slice(-4)) notes.push("The stand-in's record does not show the test card of the settings on this payment.");
  const message = seen.deliveries.find((one) => one.payment === payment.id && one.type === "payment.paid");
  if (!message) notes.push("The stand-in's record shows no message about this payment.");
  else {
    const to = URL.canParse(message.to) ? new URL(message.to) : null;
    if (!to || to.origin !== origin || to.pathname !== config.webhook) notes.push(`The stand-in sent its message to ${to ? to.host + to.pathname : "an address that cannot be read"}, and the settings say that the provider's messages arrive at ${config.webhook} of the target.`);
    else if (message.status < 200 || message.status >= 300) notes.push(`The target answered the provider's message with ${message.status || "nothing"}.`);
  }
  return notes;
}

const counts = (record: StandInRecord, before: StandInRecord): PaymentFacts["standIn"] => {
  const more = record.calls.slice(Math.min(before.calls.length, record.calls.length));
  return { merchant: more.filter((one) => one.as === "merchant").length, payer: more.filter((one) => one.as === "payer").length, messages: Math.max(0, record.deliveries.length - before.deliveries.length) };
};

export async function checkPayment(config: PaymentFlowConfig & { origin: string }, tools: PaymentTools): Promise<PaymentFacts> {
  const notes: string[] = [];
  const none: PaymentFacts["standIn"] = { merchant: 0, payer: 0, messages: 0 };
  // Asked again here, at the last moment before a card number is used.
  if (PUBLISHED_TEST_CARDS[cardDigits(config.card)] !== "paid") return { worked: false, baseline: null, notes: ["The card of the settings is not a published test card that pays. Nothing was sent."], standIn: none };

  const send = async (request: SentRequest): Promise<ReceivedResponse> => {
    try {
      return await tools.send(request);
    } catch (error) {
      throw new Unclear(error instanceof Error ? error.message : "The target did not answer.");
    }
  };
  const record = async (): Promise<StandInRecord> => {
    try {
      return await tools.record();
    } catch (error) {
      throw new Unclear(`The record of the stand-in provider could not be read: ${error instanceof Error ? error.message : "no answer"}. Check that it runs, and the token for its record.`);
    }
  };
  const json = { accept: "application/json", origin: config.origin };
  const at = (path: string, order: string) => path.replace("{order}", encodeURIComponent(order));

  let before: StandInRecord | null = null;
  let last: StandInRecord | null = null;
  const done = (worked: boolean, baseline: PaymentFacts["baseline"] = null): PaymentFacts => ({ worked, baseline, notes, standIn: before && last ? counts(last, before) : none });
  try {
    before = last = await record();

    // The order, as an honest buyer makes it: the fields of the settings and nothing else.
    const made = bodyOf(config.order);
    const ordered = await send({ method: "POST", path: config.order.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
    const order = fieldOf(ordered.body, config.order.idField);
    if (ordered.status >= 400 || order === null || typeof order === "boolean" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(String(order))) throw new Unclear(`Making an order answered ${ordered.status}, and named no order where the settings say it does (${config.order.idField}).`);
    const id = String(order);

    const status = async () => {
      const read = await send({ method: "GET", path: at(config.read.path, id), headers: json });
      if (read.status !== 200) throw new Unclear(`Reading the order answered ${read.status}.`);
      return fieldOf(read.body, config.read.statusField);
    };
    const first = await status();
    if (first === null) throw new Unclear(`The order shows no status where the settings say it is (${config.read.statusField}).`);
    if (String(first) === config.read.paid) {
      notes.push(`The order reads as ${config.read.paid} before anything was paid for it. So an honest payment cannot be told from none here, and nothing else is judged.`);
      return done(false);
    }

    const asked = await send({ method: "POST", path: at(config.pay.path, id), headers: { ...json, "content-type": "application/json" }, body: "{}" });
    if (asked.status >= 400) throw new Unclear(`Asking to pay answered ${asked.status}.`);
    const page = payPageOf(fieldOf(asked.body, config.pay.urlField), config.provider);
    if ("problem" in page) {
      notes.push(page.problem);
      return done(false);
    }
    last = await record();
    const known = last.payments.find((one) => one.id === page.payment);
    if (!known) {
      notes.push("The application named a payment that the stand-in provider does not know. No card was sent.");
      return done(false);
    }
    if (known.status !== "created") throw new Unclear(`The stand-in shows the new payment as ${known.status} before anybody paid.`);
    if (!last.calls.some((one) => one.as === "merchant" && one.method === "POST" && one.path === "/v1/payments" && one.payment === known.id && one.status === 201)) throw new Unclear("The stand-in's record does not show the call that made this payment.");

    const paid = await tools.pay(known.id, cardDigits(config.card)).catch((error: unknown) => {
      throw new Unclear(error instanceof Error ? error.message : "The stand-in's page did not answer.");
    });
    if (paid.status !== 303) throw new Unclear(`The stand-in's page answered ${paid.status} to the test card.`);

    // The provider tells the merchant with a message. The return page is not opened: it is no part of an honest proof.
    let now = await status();
    for (let tried = 1; tried < SETTLE_TRIES && String(now) !== config.read.paid; tried++) {
      await tools.wait(SETTLE_MS);
      now = await status();
    }
    last = await record();
    const after = last.payments.find((one) => one.id === known.id);
    const wrong = judgeBaseline(config, config.origin, { status: now, payment: after, deliveries: last.deliveries });
    if (wrong.length > 0 || !after) {
      notes.push(...wrong, "So the honest payment did not go through the usual way, and nothing else is judged.");
      return done(false);
    }
    const message = last.deliveries.find((one) => one.payment === after.id && one.type === "payment.paid");
    const proof = `The buyer read the order back as ${config.read.paid}, and the stand-in's record shows the payment of ${(after.amount / 100).toFixed(2)} ${after.currency} as paid.`;
    for (const change of [ordered.change, asked.change, paid.change]) if (change !== undefined) tools.seen?.(change, proof);
    return done(true, { amount: after.amount, currency: after.currency, cardLast4: after.card_last4 ?? "", messageStatus: message?.status ?? 0 });
  } catch (error) {
    if (!(error instanceof Unclear)) throw error;
    notes.push(`${error.message} So the payment checks could not be run.`);
    return done(false);
  }
}
