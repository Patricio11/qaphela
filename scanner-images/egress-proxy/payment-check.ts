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
import { type CallbackCheck, type CallbackResult, cardDigits, type PaymentFacts, type PaymentFlowConfig, type PaymentSend, PUBLISHED_TEST_CARDS } from "./payment-rules.ts";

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
  const none: PaymentFacts["standIn"] = { merchant: 0, payer: 0, messages: 0 };
  // Asked again here, at the last moment before a card number is used.
  if (PUBLISHED_TEST_CARDS[cardDigits(config.card)] !== "paid") return { worked: false, baseline: null, callbacks, notes: ["The card of the settings is not a published test card that pays. Nothing was sent."], standIn: none };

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
  const done = (worked: boolean, baseline: PaymentFacts["baseline"] = null): PaymentFacts => ({ worked, baseline, callbacks, notes, standIn: before && last ? counts(last, before) : none });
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
    return done(true, { amount: after.amount, currency: after.currency, cardLast4: after.card_last4 ?? "", messageStatus: message?.status ?? 0 });
  } catch (error) {
    if (!(error instanceof Unclear)) throw error;
    notes.push(`${error.message} So the payment checks could not be run.`);
    return done(false);
  }
}

/** The random id of a forged event. The content is never a secret, so any unique id does. */
const eventId = (): string => `evt_${randomUUID()}`;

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
  const paidEvent = (reference: string, amount: number, currency: string, payId: string): { id: string; body: string } => {
    const id = eventId();
    const body = JSON.stringify({ id, type: "payment.paid", created: Math.floor(Date.now() / 1000), data: { payment: payId, reference, amount, currency, status: "paid", refunded: 0 } });
    return { id, body };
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
