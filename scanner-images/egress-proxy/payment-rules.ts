/**
 * What the settings of the payment checks may look like (ROADMAP.md, Phase 6B). The form, the server and
 * the worker judge by this one file, and the proxy will too. The checks make orders and pay for them, so
 * it has to be impossible for them to move real money: the provider is our own stand-in, named as a
 * container beside the target, and the only card numbers that are taken are the published test numbers.
 *
 * This file holds no secret. The secret for the stand-in's messages and the token for its record are
 * kept apart, encrypted (lib/writes/payment-secrets.ts).
 *
 * Pure and free of Node, because the form uses it in the browser. Same rules as proxy.ts otherwise.
 */
import { type FieldValue, isContainerName, isLocalHost, neverField } from "./recipes.ts";

/**
 * The published test numbers, and what the stand-in does with each. The same list as `TEST_CARDS` in
 * scanner-images/pay-standin/standin.ts, which cannot be imported here because it needs Node. A unit test
 * compares the two.
 */
export const PUBLISHED_TEST_CARDS: Readonly<Record<string, "paid" | "declined">> = {
  "4242424242424242": "paid",
  "5555555555554444": "paid",
  "4000000000000002": "declined",
};

/** A card number as it is compared: without spaces and dashes. */
export const cardDigits = (text: string): string => text.replace(/[\s-]/g, "");
export const isPublishedTestCard = (text: string): boolean => Object.hasOwn(PUBLISHED_TEST_CARDS, cardDigits(text));
/** Could this be the number of a card? Twelve to nineteen digits, with or without spaces and dashes. */
export const looksLikeCard = (value: unknown): boolean => (typeof value === "string" || typeof value === "number") && /^\d{12,19}$/.test(cardDigits(String(value)));

/** One request with a body. `{order}` in a path stands for the order, `{code}` as the whole value of a field for the voucher. */
export interface PaymentSend {
  path: string;
  type: "json" | "form";
  fields: Record<string, FieldValue>;
}

export interface PaymentFlowConfig {
  /** The stand-in provider, as the target reaches it: `http://provider:8080`. Always the name of a container beside the target. */
  provider: string;
  /** The card the honest payment is made with. One of the published test numbers that pays. */
  card: string;
  /** The identity that buys, by id. */
  owner: string;
  /** Another identity, to see whether it can read, refund or cancel the order of the first. Absent: not tried. */
  other?: string;
  /** What the shop charges in: three capital letters. */
  currency: string;
  /** Makes an order. `idField`: where its answer names the order. */
  order: PaymentSend & { idField: string };
  /**
   * Makes a top-up order, one whose price is added to the buyer's balance when it is paid. The idempotency
   * check of the provider's message uses it, because a top-up settled twice is a doubled balance that can be
   * read back. Needs `wallet`. Absent: idempotency on a top-up is not tried.
   */
  topup?: PaymentSend & { idField: string };
  /** The fields of the order that a browser could add to say the amount and the currency. Absent: not tried. */
  amountField?: string;
  currencyField?: string;
  /** Asks to pay for the order, by POST. `urlField`: where its answer holds the address of the provider's page. */
  pay: { path: string; urlField: string };
  /** Reads the order, by GET. `statusField` holds `paid` once it is paid for. */
  read: { path: string; statusField: string; paid: string };
  /** Where the provider sends its messages. */
  webhook: string;
  /** Where the provider sends the payer back. Absent: not tried. */
  returnPath?: string;
  /** The buyer's balance, by GET. Absent: a refund or a voucher cannot be judged. */
  wallet?: { path: string; field: string };
  /** A voucher: how a fresh one is asked for, and how it is used. */
  voucher?: { issuePath: string; codeField: string; redeem: PaymentSend };
  /** Refunds and cancels an order, by POST. */
  refundPath?: string;
  cancelPath?: string;
}

/** The secrets of the stand-in, as short as it takes them (standin.ts refuses to start with less). */
export const SECRET_MIN = 16;
export const SECRET_MAX = 200;

const PLAIN = /^\/(?:[A-Za-z0-9_~.-]+|\{order\})(?:\/(?:[A-Za-z0-9_~.-]+|\{order\}))*$/;
const NAME = /^[A-Za-z0-9_.-]{1,60}$/;
const CODE = "{code}";

/** `order`: must the path name the order (true), must it not (false). */
function pathProblem(path: unknown, what: string, order: boolean): string | null {
  if (typeof path !== "string" || path.length > 300 || !PLAIN.test(path) || path.split("/").some((part) => /^\.+$/.test(part))) return `${what}: enter a plain path, without a query string or an escape.`;
  const holds = path.split("{order}").length - 1;
  if (order && holds !== 1) return `${what}: the path has to name the order once, as {order}.`;
  if (!order && holds !== 0) return `${what}: the path cannot hold {order}.`;
  return null;
}

const nameProblem = (name: unknown, what: string): string | null => (typeof name === "string" && NAME.test(name) && name !== "__proto__" ? null : `${what}: enter the name of one field, in letters, digits, dots, dashes and underscores.`);

function sendProblem(send: PaymentSend, what: string, holders: string[]): string | null {
  if (!send || typeof send !== "object") return `${what}: it is not set.`;
  if (send.type !== "json" && send.type !== "form") return `${what}: the fields are sent as JSON or as a form.`;
  if (!send.fields || typeof send.fields !== "object" || Array.isArray(send.fields)) return `${what}: the fields are one object.`;
  const entries = Object.entries(send.fields);
  if (entries.length === 0 || entries.length > 20) return `${what}: use between 1 and 20 fields.`;
  for (const [name, value] of entries) {
    if (name === "" || name.length > 80 || name === "__proto__") return `${what}: a field needs a name under 80 characters.`;
    if (value !== null && !["string", "number", "boolean"].includes(typeof value)) return `${what}: the field ${name} holds a list or an object.`;
    // No card number is a fixed value of a field, not even a published one: the card goes to the stand-in's own page and nowhere else.
    if (looksLikeCard(value)) return `${what}: the field ${name} holds what could be a card number. A card number is never sent to the target.`;
    if (typeof value === "string" && holders.includes(value)) continue;
    if (typeof value === "string" && (value.length > 200 || /\{[a-z]+\}/.test(value))) return `${what}: the field ${name} has to be ${holders.length > 0 ? `${holders.join(" or ")}, or ` : ""}a short fixed value.`;
    const why = neverField(name, value);
    // A field of an order is about a payment by its nature. Everything else that is never sent stays so.
    if (why && why !== "it is about a payment") return `${what}: the field ${name} cannot have a fixed value, because ${why}.`;
  }
  return null;
}

/** What is wrong with the settings, as a sentence, or null. */
export function paymentProblem(config: PaymentFlowConfig, where: { outside?: boolean } = {}): string | null {
  if (!config || typeof config !== "object") return "The settings of the payment checks are not set.";
  const { provider, card, owner, other, currency, order, topup, amountField, currencyField, pay, read, webhook, returnPath, wallet, voucher, refundPath, cancelPath } = config;
  if (typeof provider !== "string" || !URL.canParse(provider)) return "Enter the address of the stand-in provider, for example http://provider:8080.";
  const at = new URL(provider);
  if (at.protocol !== "http:" || at.origin !== provider.replace(/\/$/, "") || at.username !== "" || at.password !== "") return "Enter the stand-in provider as http://, the name of its container and a port, and nothing after it.";
  // A name with a dot, an address or this computer could be a real provider, or lead to one. The name of a container beside the target cannot.
  // Level 3, a test system outside Docker: this computer or a private network address, where no real provider is.
  if (where.outside) {
    if (!isLocalHost(at.hostname)) return "Outside a container the stand-in provider has to be on this computer or on a private network address, for example http://localhost:4390. A name with a dot or a public address is not taken: it could be a real provider.";
  } else if (!isContainerName(at.hostname)) return "The stand-in provider has to be named as a container beside the target. An address, a name with a dot or this computer is not taken: it could be a real provider.";
  if (typeof card !== "string" || !isPublishedTestCard(card)) return "Only the published test card numbers are taken: 4242 4242 4242 4242, 5555 5555 5555 4444 or 4000 0000 0000 0002. No other number is accepted, because it could be a real card.";
  if (PUBLISHED_TEST_CARDS[cardDigits(card)] !== "paid") return "The honest payment needs a test card that pays: 4242 4242 4242 4242 or 5555 5555 5555 4444.";
  if (typeof owner !== "string" || owner === "") return "Choose the identity that buys.";
  if (other !== undefined && (typeof other !== "string" || other === "" || other === owner)) return "The second identity has to be another one than the buyer.";
  if (typeof currency !== "string" || !/^[A-Z]{3}$/.test(currency)) return "The currency is three capital letters, such as ZAR.";
  const bad =
    sendProblem(order, "Making an order", []) ??
    pathProblem(order.path, "Making an order", false) ??
    nameProblem(order.idField, "Making an order, the field with the order") ??
    (topup === undefined ? null : (sendProblem(topup, "Making a top-up order", []) ?? pathProblem(topup.path, "Making a top-up order", false) ?? nameProblem(topup.idField, "Making a top-up order, the field with the order"))) ??
    (amountField === undefined ? null : nameProblem(amountField, "The amount field")) ??
    (currencyField === undefined ? null : nameProblem(currencyField, "The currency field")) ??
    (!pay || typeof pay !== "object" ? "Asking to pay: it is not set." : null) ??
    pathProblem(pay.path, "Asking to pay", true) ??
    nameProblem(pay.urlField, "Asking to pay, the field with the provider's page") ??
    (!read || typeof read !== "object" ? "Reading the order: it is not set." : null) ??
    pathProblem(read.path, "Reading the order", true) ??
    nameProblem(read.statusField, "Reading the order, the field with its status") ??
    (typeof read.paid === "string" && /^[A-Za-z0-9_ -]{1,40}$/.test(read.paid) ? null : "Reading the order: say what the status field holds once the order is paid for, for example paid.") ??
    pathProblem(webhook, "The provider's messages", false) ??
    (returnPath === undefined ? null : pathProblem(returnPath, "The return page", true)) ??
    (wallet === undefined ? null : (pathProblem(wallet.path, "The balance", false) ?? nameProblem(wallet.field, "The balance, its field"))) ??
    (refundPath === undefined ? null : pathProblem(refundPath, "The refund", true)) ??
    (cancelPath === undefined ? null : pathProblem(cancelPath, "The cancelling", true));
  if (bad) return bad;
  if (amountField !== undefined && amountField === currencyField) return "The amount and the currency are two fields.";
  if (voucher !== undefined) {
    const wrong = pathProblem(voucher.issuePath, "Asking for a voucher", false) ?? nameProblem(voucher.codeField, "Asking for a voucher, the field with its code") ?? sendProblem(voucher.redeem, "Using a voucher", [CODE]) ?? pathProblem(voucher.redeem.path, "Using a voucher", false);
    if (wrong) return wrong;
    if (!Object.values(voucher.redeem.fields).includes(CODE)) return "Using a voucher: one field has to be {code}.";
    if (wallet === undefined) return "A voucher cannot be judged without the balance. Say where the balance is read.";
  }
  if (refundPath !== undefined && wallet === undefined) return "A refund cannot be judged without the balance. Say where the balance is read.";
  if (topup !== undefined && wallet === undefined) return "A top-up cannot be judged without the balance. Say where the balance is read.";
  return null;
}

/** Every path of the settings, with a number in the place of the order. For the scope. */
export function paymentPaths(config: PaymentFlowConfig): string[] {
  const { order, topup, pay, read, webhook, returnPath, wallet, voucher, refundPath, cancelPath } = config;
  return [order.path, topup?.path, pay.path, read.path, webhook, returnPath, wallet?.path, voucher?.issuePath, voucher?.redeem.path, refundPath, cancelPath].flatMap((path) => (path === undefined ? [] : [path.replace("{order}", "1")]));
}

/** What is wrong with one of the two secrets of the stand-in, or null. Never says anything of the secret itself. */
export function secretProblem(secret: unknown, what: string): string | null {
  if (typeof secret !== "string" || secret.length < SECRET_MIN) return `${what}: enter at least ${SECRET_MIN} characters, the same as the stand-in was started with.`;
  if (secret.length > SECRET_MAX || /[\r\n\0]/.test(secret)) return `${what}: enter one line of at most ${SECRET_MAX} characters.`;
  return looksLikeCard(secret) ? `${what}: this could be a card number. It is not taken.` : null;
}

/** What the settings test, in words, for the person who approves it. */
export function paymentTests(config: PaymentFlowConfig): string[] {
  return [
    "an honest payment with a test card, first",
    "the provider's message: without a signature, with a wrong one, with a right one over a changed body, an old one, and the same one twice",
    ...(config.amountField || config.currencyField ? ["an order whose amount or currency the request names"] : []),
    "whether what was paid is compared with what was owed",
    ...(config.returnPath ? ["the return page, opened before the provider has confirmed anything"] : []),
    ...(config.voucher ? ["one voucher in a handful of requests at once"] : []),
    ...(config.refundPath ? ["one refund in a handful of requests at once"] : []),
    ...(config.other ? [`reading${config.refundPath ? ", refunding" : ""}${config.cancelPath ? ", cancelling" : ""} the buyer's order as the second identity`] : []),
  ];
}

/**
 * The cases of the provider's message (webhook) check, each a message forged and sent to the target:
 *   unsigned    with no signature at all
 *   mismatched  signed with a secret that is not the provider's
 *   tampered    a valid signature taken over a different body than the one sent
 *   old         a valid signature whose timestamp is outside the tolerance window
 *   twice       the same valid message delivered a second time, to see whether it is acted on again
 */
export const CALLBACK_CHECKS = ["unsigned", "mismatched", "tampered", "old", "twice"] as const;
export type CallbackCheck = (typeof CALLBACK_CHECKS)[number];

/** `weak` was shown to be so, `sound` was tried and held, `unknown` could not be judged. */
export interface CallbackResult {
  check: CallbackCheck;
  outcome: "weak" | "sound" | "unknown";
  /** One sentence. Never a secret, a signature, a card number or a body. */
  detail: string;
}

/**
 * The amount check (ROADMAP.md, Phase 6B): can a buyer pay less than was owed, nothing at all, in another
 * currency, or be marked as paid for an amount the provider never took?
 *   client-amount    the order is charged the amount the request names, not the real price of the product
 *   client-currency  the order is charged in the currency the request names
 *   free-order       an amount of zero or less in the request marks the order as paid with no payment at all
 *   unchecked        a settled message is believed though it names an amount that is not what was owed
 */
export const AMOUNT_CHECKS = ["client-amount", "client-currency", "free-order", "unchecked"] as const;
export type AmountCheck = (typeof AMOUNT_CHECKS)[number];

/** `weak` was shown to be so, `sound` was tried and held, `unknown` could not be judged. */
export interface AmountResult {
  check: AmountCheck;
  outcome: "weak" | "sound" | "unknown";
  /** One sentence. Never a secret, a signature, a card number or a body. */
  detail: string;
}

/**
 * The return page check (ROADMAP.md, Phase 6B): does opening the page the provider sends the payer back to,
 * with a "payment successful" query, mark the order as paid, though no payment arrived?
 *   marks-paid  opening the return page with the provider's success query settles a pending order
 */
export const RETURN_CHECKS = ["marks-paid"] as const;
export type ReturnCheck = (typeof RETURN_CHECKS)[number];

/** `weak` was shown to be so, `sound` was tried and held, `unknown` could not be judged. */
export interface ReturnResult {
  check: ReturnCheck;
  outcome: "weak" | "sound" | "unknown";
  /** One sentence. Never a secret, a signature, a card number or a body. */
  detail: string;
}

/**
 * The "twice at once" check (ROADMAP.md, Phase 6B): the same mutating request sent a handful of times together,
 * to see whether a credit to the wallet can be claimed more than once by racing requests.
 *   voucher  a voucher is redeemed several times at once
 *   refund   an order is refunded several times at once
 */
export const RACE_CHECKS = ["voucher", "refund"] as const;
export type RaceCheck = (typeof RACE_CHECKS)[number];

/** `weak` was shown to be so, `sound` was tried and held, `unknown` could not be judged. */
export interface RaceResult {
  check: RaceCheck;
  outcome: "weak" | "sound" | "unknown";
  /** One sentence. Never a secret, a signature, a card number or a body. */
  detail: string;
}

/**
 * The "whose payment" check (ROADMAP.md, Phase 6B): can a second identity reach the buyer's own order? Each
 * case runs only where the settings name the second identity, and the last two only where the settings also
 * name the path that refunds or cancels an order.
 *   other-read    the second identity reads the buyer's order back
 *   other-cancel  the second identity cancels an order that is the buyer's
 *   other-refund  the second identity refunds an order that is the buyer's
 */
export const WHOSE_CHECKS = ["other-read", "other-cancel", "other-refund"] as const;
export type WhoseCheck = (typeof WHOSE_CHECKS)[number];

/** `weak` was shown to be so, `sound` was tried and held, `unknown` could not be judged. */
export interface WhoseResult {
  check: WhoseCheck;
  outcome: "weak" | "sound" | "unknown";
  /** One sentence. Never a secret, a signature, a card number or a body. */
  detail: string;
}

/** What the honest payment came to, as the stand-in's own record has it. Never a card number: its last four digits. */
export interface PaymentBaseline {
  /** In the smallest unit of the currency. */
  amount: number;
  currency: string;
  cardLast4: string;
  /** What the target answered to the provider's message. */
  messageStatus: number;
}

/** What comes out of the proxy. */
export interface PaymentFacts {
  /**
   * The honest payment went through: the owner read the order back as paid, and the stand-in's record shows the
   * payment as paid and its message as taken. Without it nothing else would say much.
   */
  worked: boolean;
  baseline: PaymentBaseline | null;
  /**
   * The provider's message (webhook) check: one result for each case that was tried. Empty where the honest
   * payment did not go through, so there was nothing to build a message against.
   */
  callbacks: CallbackResult[];
  /**
   * The amount check: one result for each case that was tried. Empty where the honest payment did not go
   * through. `client-amount`, `client-currency` and `free-order` run only where the settings name the field
   * that carries the amount or the currency in the order request.
   */
  amounts: AmountResult[];
  /**
   * The return page check: one result where the settings name the return page, empty otherwise (and where the
   * honest payment did not go through).
   */
  returns: ReturnResult[];
  /**
   * The "twice at once" check: a result for the voucher where a voucher is configured, and for the refund where
   * a refund is configured. Empty where neither is, and where the honest payment did not go through.
   */
  races: RaceResult[];
  /**
   * The "whose payment" check: one result for each case that was tried. Empty where the settings name no second
   * identity, and where the honest payment did not go through. `other-cancel` and `other-refund` run only where
   * the settings also name the path that cancels or refunds an order.
   */
  whose: WhoseResult[];
  /** One sentence each. Never a secret, a card number or a body. */
  notes: string[];
  /** Calls that reached the stand-in during the check, by who made them. The second half of the proof. */
  standIn: { merchant: number; payer: number; messages: number };
}
