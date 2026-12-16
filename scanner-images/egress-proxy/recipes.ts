/**
 * What a write test may look like (Phase 3D, Rule 7). The dashboard, the worker and the proxy all
 * judge by this one file: where write tests may run at all, the shape of a recipe, and what is never
 * done whatever a person confirms.
 *
 * Pure and free of Node, because the forms use it in the browser. Same rules as proxy.ts otherwise: no
 * dependencies, no syntax that needs compiling.
 */
import { decidesRoute, fieldName, METHOD_FIELD_LIKE, METHOD_FIELDS } from "./routing-names.ts";

export type FieldValue = string | number | boolean | null;

/** One request of a recipe. `{id}` in a path stands for the record. */
export interface RecipeSend {
  method: string;
  path: string;
  type: "json" | "form";
  fields: Record<string, FieldValue>;
}

/** How one kind of record is created, read back, changed and deleted. */
export interface WriteRecipe {
  id: string;
  name: string;
  create: RecipeSend;
  /** Where the answer to the create names the new record: a field, dotted, or the Location header. */
  idFrom: { place: "json"; field: string } | { place: "location" };
  /** The field the marker is written in, in the create and in the update. */
  markerField: string;
  /** Where the owner reads the record, and the field of that answer the marker is in. */
  read: { path: string; field: string };
  update: RecipeSend | null;
  remove: { method: string; path: string } | null;
}

/** The most requests that change something in one scan, whatever was asked for. */
export const MOST_WRITES = 60;

/** 96 random bits: nobody's record holds one by chance. */
export const MARKER = /^qaphela-[0-9a-f]{24}$/;
/** What an update writes: the marker, and at most a word after it that tells who tried. */
const MARKED = /^(qaphela-[0-9a-f]{24})(?: [a-z0-9-]{1,40})?$/;
/** A record's id as it may go into an address. No dot, slash, percent or question mark, so it cannot lead anywhere else. */
export const RECORD_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

export const markerIn = (value: unknown): string | null => (typeof value === "string" ? (MARKED.exec(value)?.[1] ?? null) : null);

/**
 * True for this computer and for the address ranges of private networks. A name other than localhost is
 * not local, whatever it resolves to today: it can resolve to something else tomorrow.
 */
export function isLocalHost(raw: string): boolean {
  const host = raw.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (host === "localhost" || host === "127.0.0.1" || host === "::1") return true;
  const four = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host)?.slice(1).map(Number);
  if (four) {
    const [a = 0, b = 0] = four;
    return four.every((n) => n <= 255) && (a === 10 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168));
  }
  return /^f[cd][0-9a-f]{2}:[0-9a-f:]+$/.test(host);
}

const wordsOf = (text: string) =>
  text
    .replace(/([a-z0-9])([A-Z])/g, "$1-$2")
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
    .map((word) => (word.length > 3 && /[^s]s$/.test(word) ? word.slice(0, -1) : word));

/** Anywhere in an address. */
const NEVER_PATH: [RegExp, string][] = [
  [/^(password|passwd|passcode|passphrase|pwd|credential|secret|recovery|forgot|reset|otp|mfa|2fa|totp|apikey|token|session|login|logout|signin|signout|signup|register|registration|oauth|sso|auth)$/, "it is about passwords or signing in"],
  [/^(role|permission|privilege|grant|acl|rbac|policy|impersonate|promote|demote|admin|administrator|sudo)$/, "it is about roles or permissions"],
  [/^(payment|pay|paypal|stripe|checkout|charge|refund|payout|transfer|withdraw|withdrawal|deposit|billing|invoice|subscription|purchase|card|wallet)$/, "it can be a payment"],
  [/^(message|messaging|mail|email|mailer|sms|send|notify|notification|invite|invitation|contact|newsletter|chat|dm|broadcast|webhook|callback)$/, "it can send a message to a person or another system"],
  [/^(graphql|rpc|batch)$/, "one address there does many different things"],
];
/** The kind of record an address is about: its last word that is not the record's number. */
const NEVER_KIND = /^(user|account|member|membership|me|self|profile|customer|employee|person|people|identity|team|organisation|organization|org|tenant|workspace|company|setting|config|configuration|preference)$/;
const NEVER_FIELD: [RegExp, string][] = [
  [/^(password|passwd|passcode|passphrase|pwd|credential|secret|otp|pin|token|apikey|csrf|xsrf|session|auth|authorization)$/, "it holds a secret or a form token"],
  [/^(role|permission|privilege|admin|administrator|superuser|staff|grant|acl|scope|group|access)$/, "it decides what somebody may do"],
  [/^(card|cvv|cvc|iban|bic|payment|charge|payout|billing|wallet|balance)$/, "it is about a payment"],
  [/^(email|mail|phone|mobile|recipient|cc|bcc|sms|webhook|callback|notify|invite)$/, "it can send a message to a person or another system"],
  [/^(user|owner|account|tenant|org|organisation|organization|member|author|customer|assignee)$/, "it can put the record in somebody else's account"],
];

const has = (rules: [RegExp, string][], words: string[]) => rules.find(([test]) => words.some((word) => test.test(word)) || test.test(words.join("")))?.[1] ?? null;

/** Why Qaphela never writes to this address, or null. */
export function neverPath(path: string): string | null {
  const segments = path.split(/[/?#]/).filter((part) => part !== "" && part !== "{id}");
  for (const segment of segments) {
    const why = has(NEVER_PATH, wordsOf(segment));
    if (why) return why;
  }
  const named = segments.filter((part) => !/^\d+$/.test(part) && !/^(create|new|add|update|edit|delete|remove|save)$/i.test(part)).at(-1) ?? "";
  return wordsOf(named).some((word) => NEVER_KIND.test(word)) ? "it is the record of a person, an account or the settings" : null;
}

/** Why Qaphela never writes this field, or null. */
export function neverField(name: string, value: FieldValue = null): string | null {
  const why = has(NEVER_FIELD, wordsOf(name));
  if (why) return why;
  if (METHOD_FIELDS.has(fieldName(name)) || METHOD_FIELD_LIKE.test(fieldName(name)) || decidesRoute(name)) return "it asks for another method, path or site";
  if (typeof value === "string" && /[^\s@]+@[^\s@]+\.[a-z]{2,}/i.test(value)) return "its value is an email address";
  if (typeof value === "string" && /^\s*(https?:)?\/\//i.test(value)) return "its value is an address the server could call";
  return null;
}

/** How a reason starts when the recipe is sound but is something Qaphela never does. The page files those under "needs manual testing". */
export const NEVER = "Never done by Qaphela:";

const PATH = /^\/[A-Za-z0-9_~.-]+(?:\/(?:[A-Za-z0-9_~.-]+|\{id\}))*$/;
const DOTTED = /^[A-Za-z0-9_$-]{1,80}(?:\.[A-Za-z0-9_$-]{1,80}){0,4}$/;

function pathProblem(path: string, record: boolean): string | null {
  if (path.length > 500 || !PATH.test(path) || path.split("/").some((part) => /^\.+$/.test(part))) return `"${path.slice(0, 80)}" is not a plain path. A query string, an escape or a dot segment cannot be used.`;
  const ids = path.split("{id}").length - 1;
  if (record && ids !== 1) return `"${path.slice(0, 80)}" must hold {id} once, where the record's id goes.`;
  if (!record && ids !== 0) return "The address that creates a record cannot hold {id}.";
  return null;
}

/** What is wrong with a recipe, as a sentence, or null. The same answer in the browser, on the server, in the worker and in the proxy. */
export function recipeProblem(recipe: WriteRecipe): string | null {
  const { create, read, update, remove, markerField, idFrom } = recipe;
  // First, whatever else is wrong: nobody should be asked to complete a recipe that is never used.
  for (const path of [create.path, read.path, update?.path, remove?.path]) {
    const why = path === undefined ? null : neverPath(path);
    if (why) return `${NEVER} ${path}: ${why}.`;
  }
  for (const [name, value] of [create, update].flatMap((send) => Object.entries(send?.fields ?? {}))) {
    const why = neverField(name, value);
    if (why) return `${NEVER} the field ${name.slice(0, 80)}: ${why}.`;
  }
  if (!recipe.id || !recipe.name.trim() || recipe.name.length > 120) return "Give the recipe a name under 120 characters.";
  if (create.method !== "POST") return "A record is created with POST.";
  if (update && !["PUT", "PATCH", "POST"].includes(update.method)) return "A record is changed with PUT, PATCH or POST.";
  if (remove && !["DELETE", "POST"].includes(remove.method)) return "A record is deleted with DELETE or POST.";
  if (!update && !remove) return "There is nothing to test: the recipe can neither change nor delete the record.";
  const shape = pathProblem(create.path, false) ?? pathProblem(read.path, true) ?? (update ? pathProblem(update.path, true) : null) ?? (remove ? pathProblem(remove.path, true) : null);
  if (shape) return shape;
  // The marker is looked for where the record is read. Elsewhere the same id could be another kind of record.
  for (const one of [update, remove]) if (one && one.path !== read.path && !one.path.startsWith(`${read.path}/`)) return `"${one.path}" is not under "${read.path}", so reading the record back would not prove that it is the one that is changed.`;
  if (idFrom.place === "json" && !DOTTED.test(idFrom.field)) return "Say which field of the answer holds the new record's id.";
  if (!DOTTED.test(read.field)) return "Say in which field of the record the marker is read back.";
  for (const send of [create, update]) {
    if (!send) continue;
    const entries = Object.entries(send.fields);
    if (send.type !== "json" && send.type !== "form") return "The fields are sent as JSON or as a form.";
    if (entries.length > 50) return "Use at most 50 fields.";
    if (typeof send.fields[markerField] !== "string") return `"${markerField.slice(0, 80)}" has to be a text field of the create, and of the update if there is one.`;
    for (const [name, value] of entries) {
      if (name === "" || name.length > 80 || name === "__proto__") return "A field needs a name under 80 characters.";
      if (value !== null && !["string", "number", "boolean"].includes(typeof value)) return `The field ${name} holds a list or an object. Only single values can be checked.`;
      if (typeof value === "string" && value.length > 2000) return `The value of ${name} is too long.`;
    }
  }
  return null;
}

/** The body of a create or an update, with the marker in its place. The one way it is written, so it can be compared letter by letter. */
export function recipeBody(send: RecipeSend, markerField: string, marked: string): string {
  const fields = Object.entries(send.fields).map(([name, value]): [string, FieldValue] => [name, name === markerField ? marked : value]);
  return send.type === "json" ? JSON.stringify(Object.fromEntries(fields)) : new URLSearchParams(fields.map(([name, value]) => [name, value === null ? "" : String(value)])).toString();
}

export const recipeType = (send: RecipeSend) => (send.type === "json" ? "application/json" : "application/x-www-form-urlencoded");
export const recordPath = (path: string, id: string) => path.replace("{id}", id);

/** A value in a JSON answer by its dotted name. Own properties only. */
export function valueAt(json: unknown, dotted: string): unknown {
  let at = json;
  for (const key of dotted.split(".")) {
    if (at === null || typeof at !== "object" || !Object.hasOwn(at, key)) return undefined;
    at = (at as Record<string, unknown>)[key];
  }
  return at;
}
