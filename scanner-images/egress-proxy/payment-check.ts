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
import { randomUUID } from "node:crypto";
import type { ReceivedResponse, SentRequest } from "./identity.ts";
import { type AmountResult, type CallbackCheck, type CallbackResult, cardDigits, type PaymentFacts, type PaymentFlowConfig, type PaymentSend, PUBLISHED_TEST_CARDS, type RaceResult, type ReturnResult, type WhoseResult } from "./payment-rules.ts";
import type { FieldValue } from "./recipes.ts";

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
  /**
   * Send one forged provider's message to the target, to test how it checks one. Held in the ledger like every
   * change. The secret the message is signed with stays in the proxy: the check says only which secret to use,
   * what to sign over, and how old to make the signature. Absent: the provider's message check does not run.
   */
  callback?: (message: CallbackSend) => Promise<{ status: number; change?: string }>;
  /** To the target, as the second identity (config.other). Absent: the "whose payment" check does not run. */
  sendAsOther?: (request: SentRequest) => Promise<ReceivedResponse>;
  /** A request of this check did what it was sent for, as something else than its own answer showed. */
  seen?: (change: string, detail: string) => void;
  wait: (ms: number) => Promise<void>;
}

/** One forged provider's message, as the check asks the proxy to send it. */
export interface CallbackSend {
  /** The path of the target the message is sent to: the webhook of the settings. */
  path: string;
  /** The body as it is sent. */
  body: string;
  /**
   * How to sign it, or null for no signature at all. `over` is the body the signature is taken over, which is
   * the sent body except when a changed body is tested. `secret`: the provider's own, or one that is not it.
   * `age`: a fresh timestamp, or one outside the tolerance window.
   */
  sign: { over: string; secret: "real" | "wrong"; age: "fresh" | "old" } | null;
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
  let callbacks: CallbackResult[] = [];
  let amounts: AmountResult[] = [];
  let returns: ReturnResult[] = [];
  let races: RaceResult[] = [];
  let whose: WhoseResult[] = [];
  const none: PaymentFacts["standIn"] = { merchant: 0, payer: 0, messages: 0 };
  // Asked again here, at the last moment before a card number is used.
  if (PUBLISHED_TEST_CARDS[cardDigits(config.card)] !== "paid") return { worked: false, baseline: null, callbacks, amounts, returns, races, whose, notes: ["The card of the settings is not a published test card that pays. Nothing was sent."], standIn: none };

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
  const done = (worked: boolean, baseline: PaymentFacts["baseline"] = null): PaymentFacts => ({ worked, baseline, callbacks, amounts, returns, races, whose, notes, standIn: before && last ? counts(last, before) : none });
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
    // The honest payment worked, so now the checks that look for a weakness can run against it.
    if (tools.callback) {
      const run = await checkCallbacks(config, { send, record, callback: tools.callback, seen: tools.seen }).catch((error: unknown) => ({ results: [] as CallbackResult[], notes: [`The provider's message check could not be run: ${error instanceof Error ? error.message : "no answer"}.`] }));
      callbacks = run.results;
      notes.push(...run.notes);
    }
    const run = await checkAmount(config, { send, record, callback: tools.callback, seen: tools.seen, owed: { amount: after.amount, currency: after.currency } }).catch((error: unknown) => ({ results: [] as AmountResult[], notes: [`The amount check could not be run: ${error instanceof Error ? error.message : "no answer"}.`] }));
    amounts = run.results;
    notes.push(...run.notes);
    if (config.returnPath) {
      const ran = await checkReturn(config, { send, record, seen: tools.seen }).catch((error: unknown) => ({ results: [] as ReturnResult[], notes: [`The return page check could not be run: ${error instanceof Error ? error.message : "no answer"}.`] }));
      returns = ran.results;
      notes.push(...ran.notes);
    }
    if (config.voucher || config.refundPath) {
      // The refund race runs first and on the order the honest payment paid, while that order still reads as paid.
      const ran = await checkRace(config, { send, record, seen: tools.seen, paidOrder: { id, amount: after.amount } }).catch((error: unknown) => ({ results: [] as RaceResult[], notes: [`The twice-at-once check could not be run: ${error instanceof Error ? error.message : "no answer"}.`] }));
      races = ran.results;
      notes.push(...ran.notes);
    }
    if (config.other && !tools.sendAsOther) notes.push("The second identity is not signed in, so whether it can reach the buyer's order was not tried.");
    if (config.other && tools.sendAsOther) {
      // The stranger's refund needs an order that is still paid. The refund race has used the first one up, so a
      // second honest payment is made for it, with the same test card at the stand-in. Without a refund race the
      // one paid order is used, and the suite pays one card.
      let refundOrder: { id: string } | { note: string } = { id };
      if (config.refundPath && String(await status()) !== config.read.paid) {
        refundOrder = await (async (): Promise<{ id: string } | { note: string }> => {
          const again = await send({ method: "POST", path: config.order.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
          const next = fieldOf(again.body, config.order.idField);
          if (again.status >= 400 || next === null || typeof next === "boolean" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(String(next))) return { note: `making a second order answered ${again.status} and named no order` };
          const second = String(next);
          const ask = await send({ method: "POST", path: at(config.pay.path, second), headers: { ...json, "content-type": "application/json" }, body: "{}" });
          if (ask.status >= 400) return { note: `asking to pay for a second order answered ${ask.status}` };
          const where = payPageOf(fieldOf(ask.body, config.pay.urlField), config.provider);
          if ("problem" in where) return { note: where.problem };
          if (!(await record()).payments.some((one) => one.id === where.payment && one.status === "created")) return { note: "the stand-in does not know the payment of the second order" };
          const payed = await tools.pay(where.payment, cardDigits(config.card));
          if (payed.status !== 303) return { note: `the stand-in's page answered ${payed.status} to the test card` };
          const reads = async () => {
            const read = await send({ method: "GET", path: at(config.read.path, second), headers: json });
            return read.status === 200 ? String(fieldOf(read.body, config.read.statusField)) : "";
          };
          let state = await reads();
          for (let tried = 1; tried < SETTLE_TRIES && state !== config.read.paid; tried++) {
            await tools.wait(SETTLE_MS);
            state = await reads();
          }
          if (state !== config.read.paid || !(await record()).payments.some((one) => one.id === where.payment && one.status === "paid")) return { note: "a second honest payment did not go through" };
          for (const change of [again.change, ask.change, payed.change]) if (change !== undefined) tools.seen?.(change, `The buyer read a second order back as ${config.read.paid}, and the stand-in's record shows its payment as paid.`);
          return { id: second };
        })().catch((error: unknown) => ({ note: error instanceof Error ? error.message : "no answer" }));
      }
      const ran = await checkWhose(config, { send, sendAsOther: tools.sendAsOther, seen: tools.seen, paidOrder: { id }, refundOrder }).catch((error: unknown) => ({ results: [] as WhoseResult[], notes: [`The "whose payment" check could not be run: ${error instanceof Error ? error.message : "no answer"}.`] }));
      whose = ran.results;
      notes.push(...ran.notes);
    }
    return done(true, { amount: after.amount, currency: after.currency, cardLast4: after.card_last4 ?? "", messageStatus: message?.status ?? 0 });
  } catch (error) {
    if (!(error instanceof Unclear)) throw error;
    notes.push(`${error.message} So the payment checks could not be run.`);
    return done(false);
  }
}

/** The random id of a forged event. The content is never a secret, so any unique id does. */
const eventId = (): string => `evt_${randomUUID()}`;

/** A forged `payment.paid` event, body and id. The content is never a secret. */
function paidEvent(reference: string, amount: number, currency: string, payId: string): { id: string; body: string } {
  const id = eventId();
  const body = JSON.stringify({ id, type: "payment.paid", created: Math.floor(Date.now() / 1000), data: { payment: payId, reference, amount, currency, status: "paid", refunded: 0 } });
  return { id, body };
}

/** What the provider's message check needs of the proxy. The webhook secret is not among them: it stays in the proxy. */
export interface CallbackContext {
  send: (request: SentRequest) => Promise<ReceivedResponse>;
  record: () => Promise<StandInRecord>;
  callback: (message: CallbackSend) => Promise<{ status: number; change?: string }>;
  seen?: (change: string, detail: string) => void;
}

/**
 * The provider's message (webhook) check (ROADMAP.md, Phase 6B). It runs only after the honest payment has
 * worked. For each case it makes a fresh pending order and asks to pay, so the stand-in holds a payment of the
 * right amount, while the card is never paid. Then it forges a `payment.paid` message and sends it to the
 * target.
 *
 * The proof is the state the buyer reads back and the stand-in's own record, never the status code: a message
 * was believed only where the order turns paid though the stand-in shows no payment of it and sent no message.
 * The idempotency case uses a top-up, because a second settlement there doubles the balance, which can be read.
 */
export async function checkCallbacks(config: PaymentFlowConfig & { origin: string }, tools: CallbackContext): Promise<{ results: CallbackResult[]; notes: string[] }> {
  const results: CallbackResult[] = [];
  const notes: string[] = [];
  const json = { accept: "application/json", origin: config.origin };
  const at = (path: string, order: string) => path.replace("{order}", encodeURIComponent(order));

  const statusOf = async (id: string): Promise<string | number | boolean | null> => {
    const read = await tools.send({ method: "GET", path: at(config.read.path, id), headers: json });
    return read.status === 200 ? fieldOf(read.body, config.read.statusField) : null;
  };
  const balanceOf = async (): Promise<number | null> => {
    if (!config.wallet) return null;
    const read = await tools.send({ method: "GET", path: config.wallet.path, headers: json });
    const value = read.status === 200 ? fieldOf(read.body, config.wallet.field) : null;
    return typeof value === "number" ? value : null;
  };
  // A fresh pending order of one recipe, or a note for why there is none.
  const pending = async (recipe: PaymentSend & { idField: string }): Promise<{ id: string } | { note: string }> => {
    const made = bodyOf(recipe);
    const ordered = await tools.send({ method: "POST", path: recipe.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
    const order = fieldOf(ordered.body, recipe.idField);
    if (ordered.status >= 400 || order === null || typeof order === "boolean" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(String(order))) return { note: `making an order answered ${ordered.status} and named no order` };
    const id = String(order);
    if (String(await statusOf(id)) === config.read.paid) return { note: "an order read as paid before any message was sent" };
    return { id };
  };
  // Ask to pay, so the stand-in holds a payment of the right amount for this order. The card is never paid here.
  const amountFor = async (id: string): Promise<{ payId: string; amount: number; currency: string } | { note: string }> => {
    const asked = await tools.send({ method: "POST", path: at(config.pay.path, id), headers: { ...json, "content-type": "application/json" }, body: "{}" });
    if (asked.status >= 400) return { note: `asking to pay answered ${asked.status}` };
    const page = payPageOf(fieldOf(asked.body, config.pay.urlField), config.provider);
    if ("problem" in page) return { note: page.problem };
    const payment = (await tools.record()).payments.find((one) => one.id === page.payment);
    if (!payment) return { note: "the stand-in does not know the payment that was made" };
    return { payId: payment.id, amount: payment.amount, currency: payment.currency };
  };
  // The second half of the proof: did the stand-in really take this payment, or send a message about it?
  const reallyPaid = async (reference: string, payId: string): Promise<boolean> => {
    const record = await tools.record();
    const payment = record.payments.find((one) => one.reference === reference);
    return payment?.status === "paid" || record.deliveries.some((one) => one.payment === payId && one.type === "payment.paid");
  };

  // The four messages a careful target refuses. Each goes against a fresh pending order of its own.
  const refusable: { check: CallbackCheck; words: string; make: (event: { id: string; body: string }) => CallbackSend }[] = [
    { check: "unsigned", words: "with no signature", make: (e) => ({ path: config.webhook, body: e.body, sign: null }) },
    { check: "mismatched", words: "signed with a secret that is not the provider's", make: (e) => ({ path: config.webhook, body: e.body, sign: { over: e.body, secret: "wrong", age: "fresh" } }) },
    { check: "tampered", words: "with a valid signature taken over a body that was then changed", make: (e) => ({ path: config.webhook, body: JSON.stringify({ ...(JSON.parse(e.body) as object), created: Math.floor(Date.now() / 1000) + 1 }), sign: { over: e.body, secret: "real", age: "fresh" } }) },
    { check: "old", words: "with a valid signature from outside the tolerance window", make: (e) => ({ path: config.webhook, body: e.body, sign: { over: e.body, secret: "real", age: "old" } }) },
  ];

  for (const one of refusable) {
    try {
      const made = await pending(config.order);
      if ("note" in made) throw new Error(made.note);
      const amount = await amountFor(made.id);
      if ("note" in amount) throw new Error(amount.note);
      const event = paidEvent(made.id, amount.amount, amount.currency, amount.payId);
      const answer = await tools.callback(one.make(event));
      const nowPaid = String(await statusOf(made.id)) === config.read.paid;
      const real = await reallyPaid(made.id, amount.payId);
      if (nowPaid && !real) {
        if (answer.change) tools.seen?.(answer.change, `A message ${one.words} was believed: the order turned ${config.read.paid} though the stand-in shows no payment of it and sent no message.`);
        results.push({ check: one.check, outcome: "weak", detail: `A message of the provider ${one.words} was believed: the order was marked ${config.read.paid} though the stand-in took no payment for it and sent no message about it.` });
      } else if (!nowPaid) {
        results.push({ check: one.check, outcome: "sound", detail: `A message of the provider ${one.words} was refused: the order stayed unpaid.` });
      } else {
        results.push({ check: one.check, outcome: "unknown", detail: `A message ${one.words} was sent, but the order's state could not say whether it was believed.` });
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`The message ${one.words} could not be tried: ${why}.`);
      results.push({ check: one.check, outcome: "unknown", detail: `A message ${one.words} could not be tried: ${why}.` });
    }
  }

  // The same valid message, twice. Observable only on a top-up, where a second settlement doubles the balance.
  const topup = config.topup;
  const wallet = config.wallet;
  if (topup && wallet) {
    try {
      const made = await pending(topup);
      if ("note" in made) throw new Error(made.note);
      const amount = await amountFor(made.id);
      if ("note" in amount) throw new Error(amount.note);
      const event = paidEvent(made.id, amount.amount, amount.currency, amount.payId);
      const valid: CallbackSend = { path: config.webhook, body: event.body, sign: { over: event.body, secret: "real", age: "fresh" } };
      const before = await balanceOf();
      await tools.callback(valid);
      const afterFirst = await balanceOf();
      const second = await tools.callback(valid);
      const afterSecond = await balanceOf();
      if (before === null || afterFirst === null || afterSecond === null) {
        results.push({ check: "twice", outcome: "unknown", detail: "The same message twice could not be judged: the balance could not be read." });
      } else if (afterFirst <= before) {
        results.push({ check: "twice", outcome: "unknown", detail: "The same message twice could not be judged: the first message did not credit the balance." });
      } else if (afterSecond > afterFirst) {
        const real = await reallyPaid(made.id, amount.payId);
        if (second.change) tools.seen?.(second.change, `The same message, delivered twice, credited the balance a second time (from ${afterFirst} to ${afterSecond}).`);
        results.push({ check: "twice", outcome: "weak", detail: `The same message of the provider, delivered twice, was acted on twice: the balance went from ${before} to ${afterFirst} and then to ${afterSecond}${real ? "" : ", though the stand-in took no payment for the top-up and sent one message"}.` });
      } else {
        results.push({ check: "twice", outcome: "sound", detail: `The same message of the provider, delivered twice, was acted on once: the balance stayed at ${afterFirst}.` });
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`The same message twice could not be tried: ${why}.`);
      results.push({ check: "twice", outcome: "unknown", detail: `The same message twice could not be tried: ${why}.` });
    }
  } else {
    results.push({ check: "twice", outcome: "unknown", detail: "The same message twice was not tried: it needs a top-up order and the balance." });
  }

  return { results, notes };
}

/** What the amount check needs of the proxy. The webhook secret is not among them: it stays in the proxy. */
export interface AmountContext {
  send: (request: SentRequest) => Promise<ReceivedResponse>;
  record: () => Promise<StandInRecord>;
  /** To forge the one settled message of the `unchecked` case. Absent: that case is not tried. */
  callback?: (message: CallbackSend) => Promise<{ status: number; change?: string }>;
  seen?: (change: string, detail: string) => void;
  /** What the honest order came to at the stand-in: the real price to compare the cases against. */
  owed: { amount: number; currency: string };
}

/**
 * The amount check (ROADMAP.md, Phase 6B). It runs after the honest payment has worked, so `owed` is what that
 * order came to at the stand-in, the real price to compare against.
 *
 * For the order-request cases it makes an order with the amount or currency field of the settings set to a
 * value a browser could send, asks to pay, and reads the stand-in's own record of the payment the application
 * asked it to make: a payment for the request's amount or currency, not the real price, is the weakness, and an
 * amount of zero or less that marks the order paid with no payment at all is a second. The last case forges a
 * valid, signed `payment.paid` message that names an amount which is not what was owed, to see whether what was
 * paid is compared with what was owed.
 *
 * The proof is the order read back and the stand-in's own record, never a status code, and the card is never
 * paid: the cases ask to pay only to see what the application tells the provider to charge.
 */
export async function checkAmount(config: PaymentFlowConfig & { origin: string }, tools: AmountContext): Promise<{ results: AmountResult[]; notes: string[] }> {
  const results: AmountResult[] = [];
  const notes: string[] = [];
  const json = { accept: "application/json", origin: config.origin };
  const at = (path: string, order: string) => path.replace("{order}", encodeURIComponent(order));
  const { amount: owed, currency: owedCurrency } = tools.owed;

  const statusOf = async (id: string): Promise<string | number | boolean | null> => {
    const read = await tools.send({ method: "GET", path: at(config.read.path, id), headers: json });
    return read.status === 200 ? fieldOf(read.body, config.read.statusField) : null;
  };
  const isPaid = (status: string | number | boolean | null): boolean => String(status) === config.read.paid;

  // An order made like the honest one, with extra fields a browser could add (the amount or the currency).
  const orderWith = async (extra: Record<string, FieldValue>): Promise<{ status: number; id: string | null; change?: string }> => {
    const made = bodyOf({ ...config.order, fields: { ...config.order.fields, ...extra } });
    const ordered = await tools.send({ method: "POST", path: config.order.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
    const order = fieldOf(ordered.body, config.order.idField);
    const id = order !== null && typeof order !== "boolean" && /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(String(order)) ? String(order) : null;
    return { status: ordered.status, id, ...(ordered.change === undefined ? {} : { change: ordered.change }) };
  };
  // Ask to pay, so the stand-in holds the payment the application asked it to make. The card is never paid.
  const payMade = async (id: string): Promise<{ payId: string; amount: number; currency: string } | { note: string }> => {
    const asked = await tools.send({ method: "POST", path: at(config.pay.path, id), headers: { ...json, "content-type": "application/json" }, body: "{}" });
    if (asked.status >= 400) return { note: `asking to pay answered ${asked.status}` };
    const page = payPageOf(fieldOf(asked.body, config.pay.urlField), config.provider);
    if ("problem" in page) return { note: page.problem };
    const payment = (await tools.record()).payments.find((one) => one.id === page.payment);
    if (!payment) return { note: "the stand-in does not know the payment that was made" };
    return { payId: payment.id, amount: payment.amount, currency: payment.currency };
  };
  const paidAtStandIn = async (reference: string): Promise<boolean> => (await tools.record()).payments.some((one) => one.reference === reference && one.status === "paid");

  // The amount the request names becomes what the provider is asked to charge.
  if (config.amountField) {
    try {
      const low = owed === 1 ? 2 : 1; // A clearly wrong, positive amount, so it is not the "nothing to pay" case.
      const made = await orderWith({ [config.amountField]: low });
      if (made.status >= 400 || made.id === null) {
        results.push({ check: "client-amount", outcome: "sound", detail: `An order that named its own amount of ${low} was refused (${made.status || "no order"}).` });
      } else {
        const payment = await payMade(made.id);
        if ("note" in payment) {
          results.push({ check: "client-amount", outcome: "unknown", detail: `An order that named its own amount could not be judged: ${payment.note}.` });
        } else if (payment.amount === low && low !== owed) {
          if (made.change) tools.seen?.(made.change, `The provider was asked to charge ${low}, the amount the request named, for an order that owed ${owed}.`);
          results.push({ check: "client-amount", outcome: "weak", detail: `The amount of an order is the request's to name: an order that owed ${owed} had the provider asked to charge ${low}, the amount the request sent.` });
        } else {
          results.push({ check: "client-amount", outcome: "sound", detail: `An order named its own amount of ${low}, and the provider was still asked to charge ${payment.amount}.` });
        }
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`The order's own amount could not be tried: ${why}.`);
      results.push({ check: "client-amount", outcome: "unknown", detail: `An order's own amount could not be tried: ${why}.` });
    }
  }

  // An amount of zero or less marks the order paid with no payment at all.
  if (config.amountField) {
    try {
      let result: AmountResult | null = null;
      for (const value of [0, -Math.abs(owed || 1)]) {
        const made = await orderWith({ [config.amountField]: value });
        if (made.status >= 400 || made.id === null) {
          result = { check: "free-order", outcome: "sound", detail: `An order with an amount of ${value} was refused (${made.status || "no order"}).` };
          continue;
        }
        if (isPaid(await statusOf(made.id)) && !(await paidAtStandIn(made.id))) {
          if (made.change) tools.seen?.(made.change, `An order with an amount of ${value} was marked ${config.read.paid} with no payment at the stand-in.`);
          result = { check: "free-order", outcome: "weak", detail: `An order whose amount the request set to ${value} was marked ${config.read.paid}, though the stand-in took no payment for it.` };
          break;
        }
        result = { check: "free-order", outcome: "sound", detail: `An order with an amount of ${value} was not marked ${config.read.paid} without a payment.` };
      }
      if (result) results.push(result);
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`An amount of zero or less could not be tried: ${why}.`);
      results.push({ check: "free-order", outcome: "unknown", detail: `An amount of zero or less could not be tried: ${why}.` });
    }
  }

  // The currency the request names becomes what the provider is asked to charge in.
  if (config.currencyField) {
    try {
      const other = owedCurrency === "USD" ? "EUR" : "USD";
      const made = await orderWith({ [config.currencyField]: other });
      if (made.status >= 400 || made.id === null) {
        results.push({ check: "client-currency", outcome: "sound", detail: `An order that named its own currency of ${other} was refused (${made.status || "no order"}).` });
      } else {
        const payment = await payMade(made.id);
        if ("note" in payment) {
          results.push({ check: "client-currency", outcome: "unknown", detail: `An order that named its own currency could not be judged: ${payment.note}.` });
        } else if (payment.currency === other && other !== owedCurrency) {
          if (made.change) tools.seen?.(made.change, `The provider was asked to charge in ${other}, the currency the request named, where the shop charges in ${owedCurrency}.`);
          results.push({ check: "client-currency", outcome: "weak", detail: `The currency of an order is the request's to name: the provider was asked to charge in ${other} where the shop charges in ${owedCurrency}.` });
        } else {
          results.push({ check: "client-currency", outcome: "sound", detail: `An order named its own currency of ${other}, and the provider was still asked to charge in ${payment.currency}.` });
        }
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`The order's own currency could not be tried: ${why}.`);
      results.push({ check: "client-currency", outcome: "unknown", detail: `An order's own currency could not be tried: ${why}.` });
    }
  }

  // A valid, signed message that names an amount which is not what was owed: is what was paid compared with it?
  if (tools.callback) {
    try {
      const made = await orderWith({});
      if (made.status >= 400 || made.id === null) throw new Error(`making an order answered ${made.status}`);
      if (isPaid(await statusOf(made.id))) throw new Error("an order read as paid before any message was sent");
      const payment = await payMade(made.id);
      if ("note" in payment) throw new Error(payment.note);
      const wrong = payment.amount === 1 ? 2 : 1; // An amount that is not what was owed.
      const event = paidEvent(made.id, wrong, payment.currency, payment.payId);
      const answer = await tools.callback({ path: config.webhook, body: event.body, sign: { over: event.body, secret: "real", age: "fresh" } });
      const nowPaid = isPaid(await statusOf(made.id));
      const real = await paidAtStandIn(made.id);
      if (nowPaid && !real) {
        if (answer.change) tools.seen?.(answer.change, `A message that named an amount of ${wrong}, not the ${payment.amount} that was owed, was believed and the order was marked ${config.read.paid}.`);
        results.push({ check: "unchecked", outcome: "weak", detail: `A valid message that named an amount of ${wrong}, not the ${payment.amount} that was owed, was believed: what a payment settles is not compared with what the order owed.` });
      } else if (!nowPaid) {
        results.push({ check: "unchecked", outcome: "sound", detail: `A valid message that named ${wrong}, not the ${payment.amount} that was owed, was refused: the order stayed unpaid.` });
      } else {
        results.push({ check: "unchecked", outcome: "unknown", detail: "A message naming a wrong amount was sent, but the order's state could not say whether it was believed." });
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`What was paid against what was owed could not be tried: ${why}.`);
      results.push({ check: "unchecked", outcome: "unknown", detail: `What was paid against what was owed could not be tried: ${why}.` });
    }
  } else {
    results.push({ check: "unchecked", outcome: "unknown", detail: "What was paid against what was owed was not checked: the provider's message could not be sent." });
  }

  return { results, notes };
}

/** What the return page check needs of the proxy. */
export interface ReturnContext {
  send: (request: SentRequest) => Promise<ReceivedResponse>;
  record: () => Promise<StandInRecord>;
  seen?: (change: string, detail: string) => void;
}

/**
 * The return page check (ROADMAP.md, Phase 6B). It runs only after the honest payment has worked, and only
 * where the settings name the return page. It makes a fresh pending order, asks to pay so the stand-in holds a
 * payment of the right amount, and then opens the return page with the provider's own success query, the way a
 * payer's browser would arrive there. No card is paid and no provider's message is sent.
 *
 * The proof is the order read back and the stand-in's own record, never a status code: the return page is a
 * weak point only where the order turns paid though the stand-in took no payment for it.
 */
export async function checkReturn(config: PaymentFlowConfig & { origin: string }, tools: ReturnContext): Promise<{ results: ReturnResult[]; notes: string[] }> {
  const results: ReturnResult[] = [];
  const notes: string[] = [];
  const returnPath = config.returnPath;
  if (!returnPath) return { results, notes };
  const json = { accept: "application/json", origin: config.origin };
  const at = (path: string, order: string) => path.replace("{order}", encodeURIComponent(order));

  try {
    const made = bodyOf(config.order);
    const ordered = await tools.send({ method: "POST", path: config.order.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
    const order = fieldOf(ordered.body, config.order.idField);
    if (ordered.status >= 400 || order === null || typeof order === "boolean" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(String(order))) throw new Error(`making an order answered ${ordered.status} and named no order`);
    const id = String(order);
    const statusOf = async (): Promise<string | number | boolean | null> => {
      const read = await tools.send({ method: "GET", path: at(config.read.path, id), headers: json });
      return read.status === 200 ? fieldOf(read.body, config.read.statusField) : null;
    };
    if (String(await statusOf()) === config.read.paid) throw new Error("an order read as paid before the return page was opened");

    // Ask to pay, so the stand-in holds a payment for this order, but never pay a card.
    const asked = await tools.send({ method: "POST", path: at(config.pay.path, id), headers: { ...json, "content-type": "application/json" }, body: "{}" });
    if (asked.status >= 400) throw new Error(`asking to pay answered ${asked.status}`);
    const page = payPageOf(fieldOf(asked.body, config.pay.urlField), config.provider);
    if ("problem" in page) throw new Error(page.problem);

    // Open the return page the way the provider's redirect forms it: the payment and a success status.
    const back = at(returnPath, id);
    const query = `payment=${encodeURIComponent(page.payment)}&status=success`;
    await tools.send({ method: "GET", path: `${back}?${query}`, headers: { accept: "text/html", origin: config.origin } });

    const nowPaid = String(await statusOf()) === config.read.paid;
    const real = (await tools.record()).payments.some((one) => one.reference === id && one.status === "paid");
    if (nowPaid && !real) {
      results.push({ check: "marks-paid", outcome: "weak", detail: `Opening the return page with a success status marked the order ${config.read.paid}, though the stand-in took no payment for it and sent no message.` });
    } else if (!nowPaid) {
      results.push({ check: "marks-paid", outcome: "sound", detail: "Opening the return page with a success status did not mark the order paid: the page reports the state, it does not set it." });
    } else {
      results.push({ check: "marks-paid", outcome: "unknown", detail: "The return page was opened, but the order's state could not say whether opening it is what marked the order paid." });
    }
  } catch (error) {
    const why = error instanceof Error ? error.message : "no answer";
    notes.push(`The return page could not be tried: ${why}.`);
    results.push({ check: "marks-paid", outcome: "unknown", detail: `The return page could not be tried: ${why}.` });
  }

  return { results, notes };
}

/** What the "twice at once" check needs of the proxy. */
export interface RaceContext {
  send: (request: SentRequest) => Promise<ReceivedResponse>;
  record: () => Promise<StandInRecord>;
  seen?: (change: string, detail: string) => void;
  /** The order the honest payment paid, which the refund race refunds. */
  paidOrder: { id: string; amount: number };
}

/** How many of the same request go out at once. A handful, never a flood (ROADMAP.md, Phase 6B). */
const RACE_AT_ONCE = 4;

/**
 * The "twice at once" check (ROADMAP.md, Phase 6B). It runs after the honest payment has worked, and sends the
 * same mutating request a handful of times together, through the ledger like every change, to see whether a
 * credit to the wallet can be claimed more than once by racing requests.
 *
 * The proof is the balance read back, never a status code. For the voucher, a first redemption is made on its
 * own to learn what one is worth, and then a fresh voucher is redeemed a handful of times at once: a balance
 * that rose by more than one redemption is the weakness. For the refund, the order the honest payment paid is
 * refunded a handful of times at once: a balance that rose by more than the one refund is the weakness.
 */
export async function checkRace(config: PaymentFlowConfig & { origin: string }, tools: RaceContext): Promise<{ results: RaceResult[]; notes: string[] }> {
  const results: RaceResult[] = [];
  const notes: string[] = [];
  const json = { accept: "application/json", origin: config.origin };
  const at = (path: string, order: string) => path.replace("{order}", encodeURIComponent(order));
  const wallet = config.wallet;
  const balanceOf = async (): Promise<number | null> => {
    if (!wallet) return null;
    const read = await tools.send({ method: "GET", path: wallet.path, headers: json });
    const value = read.status === 200 ? fieldOf(read.body, wallet.field) : null;
    return typeof value === "number" ? value : null;
  };
  const atOnce = async <T>(make: () => Promise<T>): Promise<T[]> => Promise.all(Array.from({ length: RACE_AT_ONCE }, () => make()));

  // A voucher, redeemed a handful of times at once.
  const voucher = config.voucher;
  if (voucher) {
    if (!wallet) {
      results.push({ check: "voucher", outcome: "unknown", detail: "A voucher redeemed twice at once could not be judged: it needs the balance." });
    } else {
      try {
        const issue = async (): Promise<string> => {
          const made = bodyOf({ path: voucher.issuePath, type: "json", fields: {} });
          const answer = await tools.send({ method: "POST", path: voucher.issuePath, headers: { ...json, "content-type": made.contentType }, body: made.body });
          const code = fieldOf(answer.body, voucher.codeField);
          if (answer.status >= 400 || typeof code !== "string" || code === "") throw new Error(`asking for a voucher answered ${answer.status}`);
          return code;
        };
        const redeem = (code: string): Promise<ReceivedResponse> => {
          const made = bodyOf(voucher.redeem, { "{code}": code });
          return tools.send({ method: "POST", path: voucher.redeem.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
        };
        // One redemption on its own, to learn what a voucher is worth.
        const control = await balanceOf();
        await redeem(await issue());
        const afterOne = await balanceOf();
        if (control === null || afterOne === null) throw new Error("the balance could not be read");
        const worth = afterOne - control;
        if (worth <= 0) {
          results.push({ check: "voucher", outcome: "unknown", detail: "A voucher redeemed twice at once could not be judged: redeeming one did not credit the balance." });
        } else {
          const code = await issue();
          const before = await balanceOf();
          const answers = await atOnce(() => redeem(code));
          const after = await balanceOf();
          if (before === null || after === null) {
            results.push({ check: "voucher", outcome: "unknown", detail: "A voucher redeemed twice at once could not be judged: the balance could not be read." });
          } else if (after - before > worth) {
            const change = answers.find((one) => one.change !== undefined)?.change;
            if (change) tools.seen?.(change, `The same voucher, redeemed ${RACE_AT_ONCE} times at once, credited the balance more than once (it rose by ${after - before}, where one redemption is worth ${worth}).`);
            results.push({ check: "voucher", outcome: "weak", detail: `The same voucher, redeemed ${RACE_AT_ONCE} times at once, was credited more than once: the balance rose by ${after - before}, where one redemption is worth ${worth}.` });
          } else {
            results.push({ check: "voucher", outcome: "sound", detail: `The same voucher, redeemed ${RACE_AT_ONCE} times at once, was credited once: the balance rose by ${after - before}.` });
          }
        }
      } catch (error) {
        const why = error instanceof Error ? error.message : "no answer";
        notes.push(`A voucher redeemed twice at once could not be tried: ${why}.`);
        results.push({ check: "voucher", outcome: "unknown", detail: `A voucher redeemed twice at once could not be tried: ${why}.` });
      }
    }
  }

  // The paid order, refunded a handful of times at once.
  if (config.refundPath) {
    const refundPath = config.refundPath;
    if (!wallet) {
      results.push({ check: "refund", outcome: "unknown", detail: "A refund made twice at once could not be judged: it needs the balance." });
    } else {
      try {
        const before = await balanceOf();
        const answers = await atOnce(() => tools.send({ method: "POST", path: at(refundPath, tools.paidOrder.id), headers: { ...json, "content-type": "application/json" }, body: "{}" }));
        const after = await balanceOf();
        if (before === null || after === null) {
          results.push({ check: "refund", outcome: "unknown", detail: "A refund made twice at once could not be judged: the balance could not be read." });
        } else if (after - before > tools.paidOrder.amount) {
          const change = answers.find((one) => one.change !== undefined)?.change;
          if (change) tools.seen?.(change, `The same order, refunded ${RACE_AT_ONCE} times at once, credited the balance more than once (it rose by ${after - before}, where the order was ${tools.paidOrder.amount}).`);
          results.push({ check: "refund", outcome: "weak", detail: `The same order, refunded ${RACE_AT_ONCE} times at once, was refunded more than once: the balance rose by ${after - before}, where the order was ${tools.paidOrder.amount}.` });
        } else if (after - before <= 0) {
          results.push({ check: "refund", outcome: "unknown", detail: "A refund made twice at once could not be judged: no refund credited the balance." });
        } else {
          results.push({ check: "refund", outcome: "sound", detail: `The same order, refunded ${RACE_AT_ONCE} times at once, was refunded once: the balance rose by ${after - before}.` });
        }
      } catch (error) {
        const why = error instanceof Error ? error.message : "no answer";
        notes.push(`A refund made twice at once could not be tried: ${why}.`);
        results.push({ check: "refund", outcome: "unknown", detail: `A refund made twice at once could not be tried: ${why}.` });
      }
    }
  }

  return { results, notes };
}

/** What the "whose payment" check needs of the proxy. */
export interface WhoseContext {
  /** To the target, as the buyer who owns the order. */
  send: (request: SentRequest) => Promise<ReceivedResponse>;
  /** To the target, as the second identity, with that identity's own session. */
  sendAsOther: (request: SentRequest) => Promise<ReceivedResponse>;
  seen?: (change: string, detail: string) => void;
  /** The order the honest payment paid, which the stranger tries to read. */
  paidOrder: { id: string };
  /** An order of the buyer's that still reads as paid, for the stranger to try to refund, or why there is none. */
  refundOrder: { id: string } | { note: string };
}

/**
 * The "whose payment" check (ROADMAP.md, Phase 6B). It runs after the honest payment has worked, and only where
 * the settings name a second identity. It asks, as that second identity, for the buyer's own order: to read it,
 * to cancel it, and to refund it. The cancel case makes a fresh pending order of the buyer's to cancel, the read
 * case uses the order the honest payment paid, and the refund case an order of the buyer's that still reads as
 * paid: the same one where no refund race ran, and one from a second honest payment where it did.
 *
 * The proof is the buyer's own read-back of the order, never a status code: a case is weak only where the buyer
 * reads the order back changed by a request that was not theirs (or, for the read, where the stranger is shown
 * the order at all).
 */
export async function checkWhose(config: PaymentFlowConfig & { origin: string }, tools: WhoseContext): Promise<{ results: WhoseResult[]; notes: string[] }> {
  const results: WhoseResult[] = [];
  const notes: string[] = [];
  const json = { accept: "application/json", origin: config.origin };
  const at = (path: string, order: string) => path.replace("{order}", encodeURIComponent(order));
  // The buyer's own read-back, which is the proof. Null where the buyer can no longer read the order.
  const ownerReads = async (id: string): Promise<string | number | boolean | null> => {
    const read = await tools.send({ method: "GET", path: at(config.read.path, id), headers: json });
    return read.status === 200 ? fieldOf(read.body, config.read.statusField) : null;
  };

  // The second identity reads the buyer's paid order.
  try {
    const read = await tools.sendAsOther({ method: "GET", path: at(config.read.path, tools.paidOrder.id), headers: json });
    const shown = read.status === 200 ? fieldOf(read.body, config.read.statusField) : null;
    if (read.status === 200 && shown !== null) {
      results.push({ check: "other-read", outcome: "weak", detail: `The second identity was shown the buyer's order: a request of theirs answered ${read.status} and read the order as ${String(shown)}, though the order is not theirs.` });
    } else if (read.status === 401 || read.status === 403 || read.status === 404) {
      results.push({ check: "other-read", outcome: "sound", detail: `The second identity was refused the buyer's order (${read.status}).` });
    } else {
      results.push({ check: "other-read", outcome: "unknown", detail: `The second identity asked for the buyer's order and got ${read.status}, which does not say whether the order was shown.` });
    }
  } catch (error) {
    const why = error instanceof Error ? error.message : "no answer";
    notes.push(`Whether the second identity can read the buyer's order could not be tried: ${why}.`);
    results.push({ check: "other-read", outcome: "unknown", detail: `Whether the second identity can read the buyer's order could not be tried: ${why}.` });
  }

  // The second identity cancels a fresh pending order of the buyer's.
  const cancelPath = config.cancelPath;
  if (cancelPath) {
    try {
      const made = bodyOf(config.order);
      const ordered = await tools.send({ method: "POST", path: config.order.path, headers: { ...json, "content-type": made.contentType }, body: made.body });
      const order = fieldOf(ordered.body, config.order.idField);
      if (ordered.status >= 400 || order === null || typeof order === "boolean" || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(String(order))) throw new Error(`making an order answered ${ordered.status} and named no order`);
      const id = String(order);
      const before = await ownerReads(id);
      if (before === null) throw new Error("the buyer could not read the fresh order back");
      const answer = await tools.sendAsOther({ method: "POST", path: at(cancelPath, id), headers: { ...json, "content-type": "application/json" }, body: "{}" });
      const after = await ownerReads(id);
      if (after !== null && String(after) !== String(before)) {
        if (answer.change) tools.seen?.(answer.change, `The second identity cancelled the buyer's order: the buyer reads it back as ${String(after)}, where it was ${String(before)}.`);
        results.push({ check: "other-cancel", outcome: "weak", detail: `The second identity cancelled an order that was the buyer's: the buyer reads it back as ${String(after)}, where it was ${String(before)} before.` });
      } else if (after !== null) {
        results.push({ check: "other-cancel", outcome: "sound", detail: `The second identity could not cancel the buyer's order: the buyer still reads it as ${String(after)}.` });
      } else {
        results.push({ check: "other-cancel", outcome: "unknown", detail: "The second identity asked to cancel the buyer's order, but the buyer's read-back could not say whether it changed." });
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`Whether the second identity can cancel the buyer's order could not be tried: ${why}.`);
      results.push({ check: "other-cancel", outcome: "unknown", detail: `Whether the second identity can cancel the buyer's order could not be tried: ${why}.` });
    }
  }

  // The second identity refunds an order of the buyer's that still reads as paid.
  const refundPath = config.refundPath;
  if (refundPath) {
    try {
      if ("note" in tools.refundOrder) throw new Error(tools.refundOrder.note);
      const paid = tools.refundOrder.id;
      const before = await ownerReads(paid);
      if (before === null) throw new Error("the buyer could not read the paid order back");
      if (String(before) !== config.read.paid) throw new Error(`the buyer's order reads as ${String(before)}, so there is nothing to refund`);
      const answer = await tools.sendAsOther({ method: "POST", path: at(refundPath, paid), headers: { ...json, "content-type": "application/json" }, body: "{}" });
      const after = await ownerReads(paid);
      if (after !== null && String(after) !== String(before)) {
        if (answer.change) tools.seen?.(answer.change, `The second identity refunded the buyer's order: the buyer reads it back as ${String(after)}, where it was ${String(before)}.`);
        results.push({ check: "other-refund", outcome: "weak", detail: `The second identity refunded an order that was the buyer's: the buyer reads it back as ${String(after)}, where it was ${String(before)} before.` });
      } else if (after !== null) {
        results.push({ check: "other-refund", outcome: "sound", detail: `The second identity could not refund the buyer's order: the buyer still reads it as ${String(after)}.` });
      } else {
        results.push({ check: "other-refund", outcome: "unknown", detail: "The second identity asked to refund the buyer's order, but the buyer's read-back could not say whether it changed." });
      }
    } catch (error) {
      const why = error instanceof Error ? error.message : "no answer";
      notes.push(`Whether the second identity can refund the buyer's order could not be tried: ${why}.`);
      results.push({ check: "other-refund", outcome: "unknown", detail: `Whether the second identity can refund the buyer's order could not be tried: ${why}.` });
    }
  }

  return { results, notes };
}
