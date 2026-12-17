/**
 * What an account recovery check may look like (Phase 3D). The form, the server, the worker and the
 * proxy judge by this one file. The check resets the password of one throwaway account, again and
 * again, so it has to be impossible for it to reach anybody else: the account's address is at a domain
 * that can never be anybody's, and the mailbox is on this computer or a private network.
 *
 * Pure and free of Node, because the form uses it in the browser. Same rules as proxy.ts otherwise.
 */
import { type FieldValue, isContainerName, isLocalHost, neverField } from "./recipes.ts";

/** One request. `{email}`, `{token}` and `{password}` as the whole value of a field are filled in when it is sent. */
export interface RecoverySend {
  path: string;
  type: "json" | "form";
  fields: Record<string, FieldValue>;
}

export interface RecoveryConfig {
  /** The throwaway account. */
  email: string;
  /** A second throwaway account, to see whether a token of the first one works for it. */
  second?: string;
  /** After this many minutes a token is meant to be worthless. Up to an hour the check waits that long. Beyond that it leaves a token for the next scan. */
  lifetimeMinutes?: number;
  /** How many wrong codes to try, to look for a limit. Absent: ten. */
  wrongCodes?: number;
  /** Asks for a reset. */
  request: RecoverySend;
  /** Sets the new password. Its path may hold `{token}`. */
  reset: RecoverySend;
  /** Where the message carries the token: a parameter of its link, the last part of its link's path, or a number in its text. */
  token: { place: "query"; name: string } | { place: "path" } | { place: "code" };
  /** A Mailpit, as `http://localhost:8025`. Only read, and only messages to the throwaway account. */
  mailbox: string;
  /** How an account signs in here, as one of the target's identities does. */
  signIn: { kind: "json" | "form"; loginPath: string; usernameField: string; passwordField: string; tokenField?: string; checkPath: string; checkText?: string };
}

/** A scan waits this long at most, because nothing else runs meanwhile. A longer lifetime takes two scans. */
export const MOST_WAITED_MINUTES = 60;
/** A week. */
export const MOST_LIFETIME_MINUTES = 7 * 24 * 60;
/** Wrong codes in one check, when nobody says another number. */
export const WRONG_CODES = 10;
/** One in 10,000 for a code of six figures, and the right one is never among them: this looks for a limit, it does not guess. */
export const MOST_WRONG_CODES = 100;
/** How long a scan itself waits for a token to end. */
export const waitedMinutes = ({ lifetimeMinutes = 0 }: Pick<RecoveryConfig, "lifetimeMinutes">) => (lifetimeMinutes > MOST_WAITED_MINUTES ? 0 : lifetimeMinutes);

/**
 * A token that one scan asked for and did not use, for a later scan to try. The token itself is only in the test
 * mailbox. This says which message it is in, by a hash of the message's name there, and when it was asked for.
 */
export interface LeftToken {
  mail: string;
  at: string;
}

/** Reserved by RFC 2606 and RFC 6761: mail to these never reaches a person, whatever server the application uses. */
export const isNobodysAddress = (email: string) => /^[a-z0-9._+-]{1,64}@(?:[a-z0-9-]{1,63}\.){0,5}(?:test|example|invalid|localhost|example\.(?:com|net|org))$/i.test(email);

const PLAIN = /^\/(?:[A-Za-z0-9_~.-]+|\{token\})(?:\/(?:[A-Za-z0-9_~.-]+|\{token\}))*$/;
const HOLDERS = ["{email}", "{token}", "{password}"];
const holds = (send: RecoverySend, what: string) => Object.values(send.fields).includes(what);

function sendProblem(send: RecoverySend, what: string): string | null {
  if (send.path.length > 500 || !PLAIN.test(send.path) || send.path.split("/").some((part) => /^\.+$/.test(part))) return `${what}: enter a plain path, without a query string or an escape.`;
  if (send.type !== "json" && send.type !== "form") return `${what}: the fields are sent as JSON or as a form.`;
  const entries = Object.entries(send.fields);
  if (entries.length === 0 || entries.length > 20) return `${what}: use between 1 and 20 fields.`;
  for (const [name, value] of entries) {
    if (name === "" || name.length > 80 || name === "__proto__") return `${what}: a field needs a name under 80 characters.`;
    if (value !== null && !["string", "number", "boolean"].includes(typeof value)) return `${what}: the field ${name} holds a list or an object.`;
    if (typeof value === "string" && HOLDERS.includes(value)) continue;
    if (typeof value === "string" && (value.length > 500 || HOLDERS.some((one) => value.includes(one)))) return `${what}: the field ${name} has to be one of ${HOLDERS.join(", ")}, or a short fixed value.`;
    const why = neverField(name, value);
    if (why) return `${what}: the field ${name} cannot have a fixed value, because ${why}.`;
  }
  return null;
}

/** What is wrong with the settings, as a sentence, or null. */
export function recoveryProblem(config: RecoveryConfig): string | null {
  const { email, second, lifetimeMinutes, wrongCodes, request, reset, token, mailbox, signIn } = config;
  if (!isNobodysAddress(email)) return "The throwaway account needs an address that can never be a person's: one at example.com, or one that ends in .test or .example.";
  if (second !== undefined) {
    if (!isNobodysAddress(second)) return "The second throwaway account needs an address that can never be a person's, like the first.";
    if (second.toLowerCase() === email.toLowerCase()) return "The second throwaway account has to be another one than the first.";
  }
  if (lifetimeMinutes !== undefined && (!Number.isInteger(lifetimeMinutes) || lifetimeMinutes < 1 || lifetimeMinutes > MOST_LIFETIME_MINUTES)) return `The lifetime of a token is a whole number of minutes, from 1 to ${MOST_LIFETIME_MINUTES}.`;
  if (wrongCodes !== undefined && (!Number.isInteger(wrongCodes) || wrongCodes < WRONG_CODES || wrongCodes > MOST_WRONG_CODES)) return `The number of wrong codes is a whole number, from ${WRONG_CODES} to ${MOST_WRONG_CODES}.`;
  if (!URL.canParse(mailbox)) return "Enter the address of the mailbox, for example http://localhost:8025.";
  const box = new URL(mailbox);
  if (box.protocol !== "http:" || box.origin !== mailbox.replace(/\/$/, "")) return "Enter the mailbox as http://, a host and a port, and nothing after it.";
  if (!isLocalHost(box.hostname) && !isContainerName(box.hostname)) return "The mailbox has to be on this computer, on a private network address, or a container beside the target.";
  const bad = sendProblem(request, "Asking for a reset") ?? sendProblem(reset, "Setting the password");
  if (bad) return bad;
  if (!holds(request, "{email}")) return "Asking for a reset: one field has to be {email}.";
  if (request.path.includes("{token}") || holds(request, "{token}") || holds(request, "{password}")) return "Asking for a reset: it cannot hold {token} or {password}.";
  if (!holds(reset, "{password}")) return "Setting the password: one field has to be {password}.";
  if (!holds(reset, "{token}") && reset.path.split("{token}").length !== 2) return "Setting the password: the token has to go in a field or, once, in the path, as {token}.";
  if (!["query", "path", "code"].includes(token.place) || (token.place === "query" && !/^[A-Za-z0-9_.-]{1,60}$/.test(token.name))) return "Say where the message holds the token.";
  if (signIn.kind !== "json" && signIn.kind !== "form") return "The account has to sign in with a form or with JSON.";
  return null;
}

export const RECOVERY_CHECKS = ["made-up", "reuse", "older", "sessions", "link-host", "answer", "accounts", "other-account", "lifetime", "guessing"] as const;
export type RecoveryCheck = (typeof RECOVERY_CHECKS)[number];

/** `weak` was shown to be so, `sound` was tried and held, `unknown` could not be judged. */
export interface RecoveryResult {
  check: RecoveryCheck;
  outcome: "weak" | "sound" | "unknown";
  /** One sentence. Never a token, a password or a message. */
  detail: string;
}

/** What comes out of the proxy. */
export interface RecoveryFacts {
  /** A reset with a fresh token worked, and the new password signed in. Without it nothing else says much. */
  worked: boolean;
  results: RecoveryResult[];
  notes: string[];
  /** The token that waits for the next scan. Only where the lifetime is longer than a scan waits. */
  left?: LeftToken;
}
