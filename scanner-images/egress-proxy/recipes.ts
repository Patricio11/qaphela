/**
 * What a write test may look like (Phase 3D, Rule 7). The dashboard, the worker and the proxy all
 * judge by this one file: where write tests may run at all, the shape of a recipe, and what is never
 * done whatever a person confirms.
 *
 * Pure and free of Node, because the forms use it in the browser. Same rules as proxy.ts otherwise: no
 * dependencies, no syntax that needs compiling.
 */
import { GraphqlError, graphqlRoot, nested, readGraphql, variableProblem } from "./graphql.ts";
import { decidesRoute, fieldName, METHOD_FIELD_LIKE, METHOD_FIELDS } from "./routing-names.ts";

export type FieldValue = string | number | boolean | null;
/** What a field of a JSON body can hold. A value inside it goes by its dotted name, with a number for a place in a list: `lines.0.text`. */
export type FieldTree = FieldValue | FieldTree[] | { [name: string]: FieldTree };
export type Fields = Record<string, FieldTree>;
/** `graphql`: JSON with a document and its variables. The fields are the variables, dotted for one inside another. `multipart`: a form that can carry a file, for a create only. */
export type SendType = "json" | "form" | "graphql" | "multipart";
/** The files Qaphela can send. It makes them itself, they are tiny, and nothing in them runs. */
export const FILE_KINDS = ["txt", "png", "pdf"] as const;
export type FileKind = (typeof FILE_KINDS)[number];

/** One request of a recipe. `{id}` in a path stands for the record. */
export interface RecipeSend {
  method: string;
  path: string;
  type: SendType;
  /** For `graphql`: the document. */
  query?: string;
  fields: Fields;
  /** The record is named by this field of the body, and not by `{id}` in the path. */
  idField?: string;
  /** For `multipart`: the field that carries the file. The file's name holds the marker. */
  file?: { field: string; kind: FileKind };
}

/** The body of a request that names its record there. The value given for `idField` is an example: it says whether the id is sent as a number or as text. */
export interface IdBody {
  type: SendType;
  query?: string;
  fields: Fields;
  idField: string;
}

/** One more way to read the record: a POST that only reads. Without an `idField` it is a list or a search, which may hold the record. */
export interface Lookup extends Omit<IdBody, "idField"> {
  path: string;
  idField: string | null;
}

/**
 * A form token (CSRF): the value an application wants to see again in every change. It belongs to a
 * session, so the proxy fetches a fresh one just before each request, as whoever sends it, and the value
 * never leaves the proxy.
 */
export interface FormToken {
  /** The page it is on. */
  page: string;
  from: { place: "input" | "meta" | "cookie"; name: string };
  to: { place: "field" | "header"; name: string };
}

/** How one kind of record is created, read back, changed and deleted. */
export interface WriteRecipe {
  id: string;
  name: string;
  create: RecipeSend;
  /** Where the answer to the create names the new record: a field, dotted, or the Location header. */
  idFrom: { place: "json"; field: string } | { place: "location" };
  /** The field the marker is written in, in the create and in the update. The file's field: the marker is in the file's name only. */
  markerField: string;
  /** Where the owner reads the record, and the field of that answer the marker is in. `post`: the address is read with a POST, and the body names the record. */
  read: { path: string; field: string; post?: IdBody };
  update: RecipeSend | null;
  remove: { method: string; path: string; body?: IdBody } | null;
  /** A person said that nobody but its owner may read such a record. Without it, reading one proves nothing: it may be meant for everybody. */
  ownerOnly?: boolean;
  lookups?: Lookup[];
  formToken?: FormToken;
  /**
   * A page of the application that shows the marker's field to a person, as HTML. With it, one more record is
   * made whose text holds a harmless mark for a browser (`renderText`), and its owner loads the page in a
   * browser to see whether the text is shown as text. `path`: the page, when it is not the address where the
   * record is read. It can hold `{id}`, or be a list that shows the record.
   */
  view?: { path?: string };
}

/** The page of a recipe that shows its record to a person, or null when it names none. */
export const viewPath = (recipe: Pick<WriteRecipe, "view" | "read">): string | null => (recipe.view ? (recipe.view.path ?? recipe.read.path) : null);

/** The most requests that change something for one recipe in one scan. One recipe can never use up what belongs to another. */
export const MOST_WRITES_EACH = 30;
/** The most in one scan, whatever was asked for and however many recipes there are. */
export const MOST_WRITES = 300;
export const writesFor = (recipes: number) => Math.min(MOST_WRITES, recipes * MOST_WRITES_EACH);
/** The same for POST requests that only read a record. Counted apart, so that they never take the place of a delete. */
export const MOST_READS_EACH = 60;
export const MOST_READS = 600;
export const MOST_LOOKUPS = 5;

/** 96 random bits: nobody's record holds one by chance. */
export const MARKER = /^qaphela-[0-9a-f]{24}$/;
/** What an update writes: the marker, and at most a word after it that tells who tried. */
const MARKED = /^(qaphela-[0-9a-f]{24})(?: [a-z0-9-]{1,40})?$/;
/** A record's id as it may go into an address. No dot, slash, percent or question mark, so it cannot lead anywhere else. */
export const RECORD_ID = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;

export const markerIn = (value: unknown): string | null => (typeof value === "string" ? (MARKED.exec(value)?.[1] ?? null) : null);

/** The attribute of an element that a browser built from the text of a record. It names the record and does nothing. */
export const RENDER_ATTRIBUTE = "data-qaphela-canary";
/** The attribute that the mark sets on the page when its script runs. The marker is all lower case, as the name of an attribute is. */
export const renderedAttribute = (marker: string) => `data-${marker}`;
/** Two numbers that belong to one marker. The text holds them apart, and only a script that ran can have multiplied them. */
export function renderNumbers(marker: string): [number, number] {
  const hex = marker.slice(-24);
  const part = (from: number) => 10_007 + (Number.parseInt(hex.slice(from, from + 6), 16) % 89_989);
  return [part(0), part(6)];
}
/**
 * The text of a record that is made to see how a page shows it: the marker as plain words, and one
 * element that carries a mark. Shown as text, it is text. Built into the page, its picture is empty, which a
 * browser finds out without asking anybody, and then the script sets one attribute on the page and does
 * nothing else. No dialog, no request, nothing that waits for a person.
 */
export function renderText(marker: string): string {
  const [a, b] = renderNumbers(marker);
  return `${marker} <img src="data:," alt="" ${RENDER_ATTRIBUTE}="${marker}" onerror="document.documentElement.setAttribute('${renderedAttribute(marker)}',${a}*${b})">`;
}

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

/** Can this be the name of a container? One word without a dot, so it is never an address on the internet. Whether it is one, Docker says. */
export const isContainerName = (host: string): boolean => /^(?=.*[a-z])[a-z0-9][a-z0-9_-]{0,62}$/i.test(host) && host.toLowerCase() !== "localhost";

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
const NEVER_KIND = /^(user|avatar|account|member|membership|me|self|profile|customer|employee|person|people|identity|team|organisation|organization|org|tenant|workspace|company|setting|config|configuration|preference)$/;
const NEVER_FIELD: [RegExp, string][] = [
  [/^(password|passwd|passcode|passphrase|pwd|credential|secret|otp|pin|token|apikey|csrf|xsrf|session|auth|authorization)$/, "it holds a secret or a form token"],
  [/^(role|permission|privilege|admin|administrator|superuser|staff|grant|acl|scope|group|access)$/, "it decides what somebody may do"],
  [/^(card|cvv|cvc|iban|bic|payment|charge|payout|billing|wallet|balance)$/, "it is about a payment"],
  [/^(email|mail|phone|mobile|recipient|cc|bcc|sms|webhook|callback|notify|invite)$/, "it can send a message to a person or another system"],
  [/^(user|owner|account|tenant|org|organisation|organization|member|author|customer|assignee)$/, "it can put the record in somebody else's account"],
];

const has = (rules: [RegExp, string][], words: string[]) => rules.find(([test]) => words.some((word) => test.test(word)) || test.test(words.join("")))?.[1] ?? null;

/** A change that names more than the one record. Reading a list is harmless, so this is for changes only. */
const MANY = /^(all|every|everything|bulk|many|mass|multiple|purge|truncate|clear|empty|wipe)$/;

/** A last segment that says what is done, and not with what: `/users/search` is about users. */
const VERB = /^(create|new|add|store|update|edit|delete|remove|destroy|save|get|read|show|view|find|fetch|lookup|detail|details|list|search|query|export|all)$/i;

/** Why Qaphela never writes to this address, or null. */
export function neverPath(path: string): string | null {
  const segments = path.split(/[/?#]/).filter((part) => part !== "" && part !== "{id}");
  for (const segment of segments) {
    const why = has(NEVER_PATH, wordsOf(segment));
    if (why) return why;
  }
  const last = (parts: string[]) => parts.filter((part) => part !== "{id}" && !/^\d*$/.test(part) && !VERB.test(part)).at(-1) ?? "";
  const [place = "", ...rest] = path.split(/[?#]/);
  return [last(place.split("/")), ...rest].flatMap(wordsOf).some((word) => NEVER_KIND.test(word)) ? "it is the record of a person, an account or the settings" : null;
}

/** Words that say what is done with a record or how it is found. What is left of an address without them is the kind of record. */
const ACTION = /^(create|new|add|insert|store|update|edit|modify|change|amend|rename|delete|remove|destroy|discard|save|set|put|patch|post|get|read|show|view|find|fetch|load|lookup|detail|info|list|search|query|filter|export|by|one|pk|id|uuid|my|php|html|json|do|aspx?)$/;
const GENERIC = /^(api|apis|v\d+|rest|app|web|ajax|service|public|internal|backend|index)$/;

/**
 * The kind of record an address is about, as text to compare: `/api/createNote`, `/api/notes/{id}` and
 * `/api/note/update` are all "api note". Null when the address does not name a kind.
 */
export function kindOf(path: string): string | null {
  const segments = (path.split("?")[0] ?? "").split("/").filter((part) => part !== "" && part !== "{id}");
  const words = segments.flatMap((segment, n) => {
    const all = wordsOf(segment).map((word) => word.replace(/ie$/, "y"));
    return n === segments.length - 1 ? all.filter((word) => !ACTION.test(word)) : all;
  });
  // In `/api/notes/update` the last segment is all action, and the kind is before it.
  return words.some((word) => !GENERIC.test(word)) ? words.join(" ") : null;
}

/** Why Qaphela never sends this, or null: its address, and for GraphQL what the document calls. */
function neverSend(send: { path: string; type?: SendType; query?: string }): string | null {
  if (send.type !== "graphql") return neverPath(send.path);
  const root = graphqlRoot(send.query ?? "");
  return neverPath(send.path.replace(/\/(graphql|gql|query)$/i, "")) ?? (root === null ? null : neverPath(`/${root}`));
}

const many = (send: { path: string; query?: string }) => [...send.path.split("/"), graphqlRoot(send.query ?? "") ?? ""].some((part) => wordsOf(part).some((word) => MANY.test(word)));

/** Why Qaphela never writes this field, or null. */
export function neverField(name: string, value: FieldTree = null): string | null {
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
const PARAMS = /^[A-Za-z0-9_.-]{1,80}=(?:[A-Za-z0-9_~.-]{0,100}|\{id\})(?:&[A-Za-z0-9_.-]{1,80}=(?:[A-Za-z0-9_~.-]{0,100}|\{id\})){0,5}$/;
const DOTTED = /^[A-Za-z0-9_$-]{1,80}(?:\.[A-Za-z0-9_$-]{1,80}){0,4}$/;

const paramsOf = (path: string) => (path.includes("?") ? path.slice(path.indexOf("?") + 1).split("&") : []).map((pair): [string, string] => [pair.split("=")[0] ?? "", pair.split("=").slice(1).join("=")]);
/** The parameter of the query string that names the record, or null: `id` in `/note?id={id}`. */
export const idParam = (path: string) => paramsOf(path).find(([, value]) => value === "{id}")?.[0] ?? null;
/** Names the record itself, and not what it belongs to. */
const ITSELF = /^_?(id|uuid|guid)$/i;

/** What is wrong with the query string of an address, or null. A `change` says nothing there but the id and what is done: any other value could lead to another kind of record. */
function paramProblem(path: string, change: boolean): string | null {
  const params = paramsOf(path);
  for (const [name, value] of params) {
    const why = neverNamed(name, value);
    if (why) return `${NEVER} the parameter ${name.slice(0, 80)}: ${why}.`;
    if (value === "{id}") continue;
    if (ITSELF.test(name)) return `The parameter ${name} names a record that the scan did not make. Write ${name}={id}, or leave it out.`;
    if (change && !wordsOf(value).every((word) => ACTION.test(word) && !/^\d+$/.test(word))) return `"${path.slice(0, 80)}" says more than the record and what is done with it. Leave out ${name}.`;
  }
  return new Set(params.map(([name]) => fieldName(name))).size < params.length ? `"${path.slice(0, 80)}" has a parameter twice.` : null;
}

function pathProblem(path: string, record: boolean, what = "The address that creates a record"): string | null {
  const [plain = "", query] = [path.split("?")[0], path.includes("?") ? path.slice(path.indexOf("?") + 1) : undefined];
  if (path.length > 500 || !PATH.test(plain) || plain.split("/").some((part) => /^\.+$/.test(part))) return `"${path.slice(0, 80)}" is not a plain path. An escape or a dot segment cannot be used.`;
  if (query !== undefined && (!record || !PARAMS.test(query) || idParam(path) === null)) return `"${path.slice(0, 80)}" has a query string that cannot be used. It can only name the record, such as ?id={id}, with at most five plain values beside it.`;
  const ids = path.split("{id}").length - 1;
  if (record && ids !== 1) return `"${path.slice(0, 80)}" must hold {id} once, where the record's id goes.`;
  if (!record && ids !== 0) return `${what} cannot hold {id}.`;
  return null;
}

const TOKEN_NAME = /csrf|xsrf|token|authenticity|nonce/i;

function formTokenProblem(token: FormToken, recipe: WriteRecipe): string | null {
  const { page, from, to } = token;
  if (page !== "/" && pathProblem(page, false, "The page with the form token") !== null) return "The page with the form token has to be a plain path, without {id}.";
  if (!["input", "meta", "cookie"].includes(from.place) || !/^[A-Za-z0-9_.:\-[\]]{1,80}$/.test(from.name)) return "Say under which name the page holds the form token.";
  if (!["field", "header"].includes(to.place) || !/^[A-Za-z0-9_.\-[\]]{1,80}$/.test(to.name) || !TOKEN_NAME.test(to.name)) return "The form token can only be sent in a field or a header that is named like one, such as _csrf or X-CSRF-Token.";
  if (to.place === "header" && (!/^[A-Za-z0-9-]+$/.test(to.name) || decidesRoute(to.name) || /^(authorization|cookie|proxy-)/i.test(to.name))) return `The form token cannot be sent in the header ${to.name}.`;
  const sends = [recipe.create, recipe.update, recipe.read.post, recipe.remove?.body, ...(recipe.lookups ?? [])];
  if (to.place === "field" && METHOD_FIELDS.has(fieldName(to.name))) return `The form token cannot be sent in the field ${to.name}.`;
  if (to.place === "field" && (recipe.create.file?.field === to.name || sends.some((send) => send && Object.hasOwn(send.fields, to.name)))) return `${to.name} is filled in with the form token, so it cannot be one of the fields.`;
  if (to.place === "field" && sends.some((send) => send?.type === "graphql")) return "With GraphQL the form token has to be sent in a header.";
  return null;
}

/** What is wrong with the GraphQL documents of a recipe, or null. All of it is GraphQL or none of it is: the kinds could not be compared otherwise. */
function graphqlProblem(recipe: WriteRecipe): string | null {
  const { create, read, update, remove, lookups = [] } = recipe;
  const sends = [
    { what: "The create", kind: "mutation", path: create.path, send: create },
    ...(read.post ? [{ what: "The read", kind: "query", path: read.path, send: read.post }] : []),
    ...(update ? [{ what: "The update", kind: "mutation", path: update.path, send: update }] : []),
    ...(remove?.body ? [{ what: "The delete", kind: "mutation", path: remove.path, send: remove.body }] : []),
    ...lookups.map((one) => ({ what: "A read by POST", kind: "query", path: one.path, send: one })),
  ] as { what: string; kind: string; path: string; send: { type: SendType; query?: string; fields: Fields; idField?: string | null } }[];
  if (sends.every((one) => one.send.type !== "graphql")) return null;
  if (!read.post || (remove && !remove.body) || sends.some((one) => one.send.type !== "graphql")) return "With GraphQL, the record is created, read, changed and deleted by GraphQL.";
  if (new Set(sends.map((one) => one.path)).size > 1) return "With GraphQL, every request goes to the same address.";
  if ([create.method, update?.method ?? "POST", remove?.method ?? "POST"].some((method) => method !== "POST")) return "GraphQL is sent with POST.";
  if (idFromLocation(recipe)) return "With GraphQL, the answer names the new record in a field, such as data.createNote.id.";
  let about: string | null = null;
  for (const { what, kind, send } of sends) {
    try {
      const one = readGraphql(send.query ?? "");
      if (one.kind !== kind) return `${what} has to be a ${kind}.`;
      const wrong = variableProblem(Object.keys(send.fields), one.variables);
      if (wrong) return `${what}: ${wrong}`;
      for (const name of one.args) {
        const why = neverField(name);
        if (why) return `${NEVER} the argument ${name}: ${why}.`;
      }
      const secret = one.selected.find((name) => has(NEVER_FIELD.slice(0, 1), wordsOf(name)));
      if (secret !== undefined) return `${what} asks for ${secret}, which can be a secret. Leave it out.`;
      const named = kindOf(`/${one.root}`);
      if (named === null) return `${what} calls ${one.root}, which does not say what kind of record it is.`;
      if (about !== null && named !== about) return `${what} calls ${one.root}, which does not say that it is about the same kind of record as the create.`;
      about = named;
    } catch (error) {
      if (error instanceof GraphqlError) return `${what}: ${error.message}`;
      throw error;
    }
  }
  return null;
}
const idFromLocation = (recipe: WriteRecipe) => recipe.idFrom.place === "location";

const isTree = (value: FieldTree): value is Exclude<FieldTree, FieldValue> => value !== null && typeof value === "object";
/** Everything in a body by its dotted name, the lists and objects themselves included. */
function everything(fields: Fields): [string, FieldTree][] {
  const within = (name: string, value: FieldTree): [string, FieldTree][] => [[name, value], ...(isTree(value) ? Object.entries(value).flatMap(([key, one]) => within(`${name}.${key}`, one)) : [])];
  return Object.entries(fields).flatMap(([name, value]) => within(name, value));
}
/** The single values of a body by their dotted names. */
export const valuesOf = (fields: Fields): [string, FieldValue][] => everything(fields).flatMap(([name, value]) => (isTree(value) ? [] : [[name, value] as [string, FieldValue]]));
const fieldAt = (fields: Fields, name: string) => valuesOf(fields).find(([one]) => one === name)?.[1];
/** The body again, with each single value as `put` gives it. */
export function withValues(fields: Fields, put: (name: string, value: FieldValue) => FieldValue): Fields {
  const within = (name: string, value: FieldTree): FieldTree =>
    Array.isArray(value) ? value.map((one, n) => within(`${name}.${n}`, one)) : isTree(value) ? Object.fromEntries(Object.entries(value).map(([key, one]) => [key, within(`${name}.${key}`, one)])) : put(name, value);
  return Object.fromEntries(Object.entries(fields).map(([name, value]) => [name, within(name, value)]));
}
/** Why a field is never written, by its whole name and by each part of it: `note.apiKey` is an API key wherever it is. */
function neverNamed(name: string, value: FieldTree): string | null {
  return [name, ...name.split(".")].map((part) => neverField(part, value)).find((why) => why !== null) ?? null;
}

const IDS = /^(ids|uuids?|guids?)$/;
const ALL = /^(all|every|everything|bulk|many|multiple)$/i;
/** What is wrong with the fields of one request, or null. `change`: it changes or deletes a record, so it may name that one only. */
function fieldsProblem(send: { type: SendType; fields: Fields; idField?: string | null }, kind: "create" | "change" | "read"): string | null {
  const all = everything(send.fields);
  const { idField } = send;
  if (all.length > 50) return "Use at most 50 fields, those inside others included.";
  if (new Set(all.map(([name]) => name)).size < all.length) return "Two fields have the same name. Write one inside another, or with a dot, and not both.";
  for (const [name, value] of all) {
    const key = name.split(".").at(-1) ?? "";
    if (name.split(".").some((part) => part === "" || part.length > 80 || ["__proto__", "constructor", "prototype"].includes(part))) return "A field needs a name under 80 characters.";
    if (typeof value === "string" && value.length > 2000) return `The value of ${name} is too long.`;
    if (isTree(value)) {
      if (send.type === "form" || send.type === "multipart") return `The field ${name} holds a list or an object, and a form has no such thing. Write it as the form does, such as tags[].`;
      if (name.split(".").length >= 5) return `The field ${name} is too deep. Use at most five levels.`;
      const list = Array.isArray(value) ? value : null;
      if (kind === "change" && Object.keys(value).length === 0) return `The field ${name} is empty, and to some servers that means every record. Leave it out.`;
      // Each of them could become, or be, a record of its own, and only one can hold the marker.
      if (kind !== "read" && list && list.filter(isTree).length > 1) return `The list ${name} holds more than one object. Leave one in it.`;
      if (kind === "change" && list && IDS.test(wordsOf(key).at(-1) ?? "") && !(list.length === 1 && idField === `${name}.0`)) return `The field ${name} can name more than the one record. Leave it out.`;
    } else if (value !== null && !["string", "number", "boolean"].includes(typeof value)) return `The field ${name} holds something that cannot be checked.`;
    if (kind !== "change" || name === idField) continue;
    if (ALL.test(key) && value !== false) return `The field ${name} can name more than the one record. Leave it out.`;
    if (ITSELF.test(key)) return `The field ${name} names a record that the scan did not make. Leave it out, or make it the id field.`;
  }
  if (idField === undefined || idField === null) return null;
  return ["string", "number"].includes(typeof fieldAt(send.fields, idField)) ? null : `"${idField.slice(0, 80)}" has to be one of the fields, with an example of an id as its value: a number or a text.`;
}

const FILE_FIELD = /^[A-Za-z0-9_.\-[\]]{1,80}$/;
/** What is wrong with an upload, or null. */
function uploadProblem(recipe: WriteRecipe): string | null {
  const { create, update, read, remove, lookups = [] } = recipe;
  if ([update, read.post, remove?.body, ...lookups].some((send) => send?.type === "multipart" || (send && Object.hasOwn(send, "file")))) return "Only the create can send a file.";
  if (create.type !== "multipart") return create.file === undefined ? null : "A file is sent with a form that can carry one.";
  if (Object.keys(create.fields).some((name) => !FILE_FIELD.test(name))) return "With a file, the name of a field holds only letters, digits and _ . - [ ].";
  if (create.file === undefined) return null;
  if (!FILE_FIELD.test(create.file.field) || !(FILE_KINDS as readonly string[]).includes(create.file.kind)) return "Say which field carries the file, and what kind of file it is.";
  if (Object.hasOwn(create.fields, create.file.field)) return `${create.file.field} carries the file, so it cannot be one of the fields.`;
  return markerInFile(recipe) && update ? "When the marker is in the file's name, an update cannot be tested. Choose a text field for the marker, or leave the update out." : null;
}
/** Is the marker only in the name of the file? A server may put words around it, so there it is looked for inside the text. */
const markerInFile = ({ create, markerField }: WriteRecipe) => create.file !== undefined && create.file.field === markerField;
/** Does the record, as its owner reads it, hold this marker in the place the recipe names? */
export const holdsMarker = (recipe: WriteRecipe, text: unknown, marker: string): boolean =>
  // With a page to show it, a record can hold the mark for a browser after its marker, and a server may have cleaned that. The marker itself is what says whose it is.
  markerInFile(recipe) || recipe.view !== undefined ? typeof text === "string" && MARKER.test(marker) && text.includes(marker) : markerIn(text) === marker;

/** What is wrong with the page that shows the record, or null. */
function viewProblem(recipe: WriteRecipe): string | null {
  const { view, remove } = recipe;
  if (view === undefined) return null;
  if (view === null || typeof view !== "object" || (view.path !== undefined && typeof view.path !== "string")) return "Say which page shows the record, or leave it out.";
  const path = viewPath(recipe) ?? "";
  const shape = pathProblem(path, path.includes("{id}"), "The page that shows the record") ?? paramProblem(path, false);
  if (shape) return shape;
  if (markerInFile(recipe)) return "When the marker is in the file's name, how a page shows the text cannot be tested. Choose a text field for the marker, or leave the page out.";
  // That record holds a script. It is harmless, and it still must not stay.
  return remove ? null : "To test how a page shows the text, the recipe needs a way to delete the record again.";
}

/** What is wrong with a recipe, as a sentence, or null. The same answer in the browser, on the server, in the worker and in the proxy. */
export function recipeProblem(recipe: WriteRecipe): string | null {
  const { create, read, update, remove, markerField, idFrom } = recipe;
  const lookups = recipe.lookups ?? [];
  const bodies = [create, update, read.post, remove?.body, ...lookups];
  // First, whatever else is wrong: nobody should be asked to complete a recipe that is never used.
  const graphql = create.type === "graphql";
  const changes = [create, ...(update ? [update] : []), ...(remove ? [{ path: remove.path, ...remove.body }] : [])];
  for (const send of [...changes, { path: read.path, ...read.post }, ...lookups, ...(typeof recipe.view?.path === "string" ? [{ path: recipe.view.path }] : [])]) {
    const why = neverSend(send);
    if (why) return `${NEVER} ${(send.query && graphqlRoot(send.query)) || send.path}: ${why}.`;
  }
  const wide = changes.find(many);
  if (wide) return `${NEVER} ${(wide.query && graphqlRoot(wide.query)) || wide.path}: it can reach more than one record.`;
  for (const [name, value] of [...bodies.flatMap((send) => everything(send?.fields ?? {})), ...(create.file ? [[create.file.field, null] as [string, FieldTree]] : [])]) {
    const why = neverNamed(name, value);
    if (why) return `${NEVER} the field ${name.slice(0, 80)}: ${why}.`;
  }
  if (!recipe.id || !recipe.name.trim() || recipe.name.length > 120) return "Give the recipe a name under 120 characters.";
  if (create.method !== "POST") return "A record is created with POST.";
  if (update && !["PUT", "PATCH", "POST"].includes(update.method)) return "A record is changed with PUT, PATCH or POST.";
  if (remove && !["DELETE", "POST"].includes(remove.method)) return "A record is deleted with DELETE or POST.";
  if (lookups.length > MOST_LOOKUPS) return `Use at most ${MOST_LOOKUPS} reads by POST.`;
  if (lookups.length > 0 && recipe.ownerOnly !== true) return "A read by POST is only tested when nobody but the owner may read the record. Say so, or take the reads by POST out.";
  if (!update && !remove && recipe.ownerOnly !== true) return "There is nothing to test: the recipe can neither change nor delete the record, and it does not say that only its owner may read it.";
  if (create.idField !== undefined) return "A create cannot name a record. The server gives the new one its id.";

  const asked = [
    { path: read.path, body: read.post },
    ...(update ? [{ path: update.path, body: update.idField === undefined ? undefined : update }] : []),
    ...(remove ? [{ path: remove.path, body: remove.body }] : []),
  ];
  const shape = pathProblem(create.path, false) ?? [...asked.map((one) => pathProblem(one.path, one.body === undefined, "An address whose body names the record")), ...lookups.map((one) => pathProblem(one.path, false, "A read by POST"))].find((one) => one !== null);
  if (shape) return shape;
  const params = asked.map((one, n) => paramProblem(one.path, n > 0)).find((one) => one !== null);
  if (params) return params;
  const upload = uploadProblem(recipe);
  if (upload) return upload;
  const document = graphqlProblem(recipe);
  if (document) return document;
  const page = viewProblem(recipe);
  if (page) return page;
  // The marker is looked for where the record is read. Elsewhere the same id could be another kind of record.
  const home = homeOf(create.path);
  const recordAt = read.post ? `${home}/{id}` : read.path;
  const kind = kindOf(create.path);
  const same = (path: string) => kind !== null && kindOf(path) === kind;
  /** Its path does not hold the id, so only the words in it say what kind of record it is about. */
  const loose = (one: { path: string; body?: unknown }) => Boolean(one.body) || one.path.includes("?");
  const looseRead = loose({ path: read.path, body: read.post });
  for (const one of asked.slice(1)) if (!loose(one) && one.path !== recordAt && !one.path.startsWith(`${recordAt}/`) && !(looseRead && same(one.path))) return `"${one.path}" is not under "${recordAt}", so reading the record back would not prove that it is the one that is changed.`;
  const inBody = [...asked.filter(loose), ...lookups];
  // An id in a body or a query string is the same text for every kind of record. Only the addresses say that it is this kind. With GraphQL the documents do.
  if (inBody.length > 0 && !graphql) {
    if (kind === null) return "The address that creates the record does not say what kind of record it is, so an id in a body or a query string could name another kind.";
    for (const path of [read.path, ...inBody.map((one) => one.path)]) if (!same(path)) return `"${path}" does not say that it is about the same kind of record as "${create.path}", so the id could name another kind.`;
  }
  if (recipe.formToken) {
    const bad = formTokenProblem(recipe.formToken, recipe);
    if (bad) return bad;
  }

  if (idFrom.place === "json" && !DOTTED.test(idFrom.field)) return "Say which field of the answer holds the new record's id.";
  if (idFrom.place === "location" && read.post) return "The Location header can only name the record when the record is read with GET.";
  if (!DOTTED.test(read.field)) return "Say in which field of the record the marker is read back.";
  for (const send of bodies) {
    if (!send) continue;
    if (!["json", "form", "graphql", "multipart"].includes(send.type)) return "The fields are sent as JSON, as a form or with GraphQL.";
    if ((send === create || send === update) && !(send === create && markerInFile(recipe)) && typeof fieldAt(send.fields, markerField) !== "string") return `"${markerField.slice(0, 80)}" has to be a text field of the create, and of the update if there is one.`;
    if (send === update && update?.idField === markerField) return "The id and the marker cannot be in the same field.";
    const wrong = fieldsProblem(send, send === create ? "create" : send === update || send === remove?.body ? "change" : "read");
    if (wrong) return wrong;
  }
  return null;
}

/** The address a kind of record lives under: where it is created, without a last word such as "create". */
export const homeOf = (createPath: string) => createPath.replace(/\/(create|new|add|save|store)$/i, "");

/** Not a secret, and always the same, so that a body can be compared letter by letter. No field can hold it: it is longer than any marker, and nobody else writes it. */
const BOUNDARY = "----qaphela-5f2c9b7e41d84c06a3d1";
/** Text as the bytes it is sent as, one character for each. A body with a file is kept like this, because a picture is not text. */
const asBytes = (text: string) => Array.from(new TextEncoder().encode(text), (byte) => String.fromCharCode(byte)).join("");
const part = (name: string, value: string, extra = "") => `--${BOUNDARY}\r\ncontent-disposition: form-data; name="${name}"${extra}\r\n\r\n${value}\r\n`;
const FILE_TYPES: Record<FileKind, string> = { txt: "text/plain", png: "image/png", pdf: "application/pdf" };

function pdfOf(text: string): string {
  const page = `BT /F1 12 Tf 20 100 Td (${text}) Tj ET`;
  const objects = ["<</Type/Catalog/Pages 2 0 R>>", "<</Type/Pages/Kids[3 0 R]/Count 1>>", "<</Type/Page/Parent 2 0 R/MediaBox[0 0 400 200]/Contents 4 0 R/Resources<</Font<</F1 5 0 R>>>>>>", `<</Length ${page.length}>>stream\n${page}\nendstream`, "<</Type/Font/Subtype/Type1/BaseFont/Helvetica>>"];
  let out = "%PDF-1.4\n";
  const places = objects.map((object, n) => {
    const at = String(out.length).padStart(10, "0");
    out += `${n + 1} 0 obj\n${object}\nendobj\n`;
    return `${at} 00000 n \n`;
  });
  return `${out}xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${places.join("")}trailer\n<</Size ${objects.length + 1}/Root 1 0 R>>\nstartxref\n${out.length}\n%%EOF\n`;
}
/** One white dot. */
const DOT = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4//8/AAX+Av4N70a4AAAAAElFTkSuQmCC";
const fileOf = (kind: FileKind, marker: string) => (kind === "png" ? atob(DOT) : kind === "pdf" ? pdfOf(`Test file made by Qaphela: ${marker}`) : `Test file made by Qaphela: ${marker}\n`);

/** A body with a file, with one more field in it. */
export const withPart = (body: string, name: string, value: string) => part(name, asBytes(value)) + body;
/** Is this the type of a body that can carry a file? */
export const isUpload = (contentType: string | undefined) => /^multipart\/form-data/i.test(contentType ?? "");

const plain = (value: FieldTree) => (value === null ? "" : String(value as FieldValue));
const written = ({ type, query, file }: { type: SendType; query?: string; file?: RecipeSend["file"] }, fields: Fields, marked = "") => {
  const entries = Object.entries(fields);
  if (type === "graphql") return JSON.stringify({ query, variables: nested(entries) });
  if (type === "json") return JSON.stringify(fields);
  if (type === "form") return new URLSearchParams(entries.map(([name, value]) => [name, plain(value)])).toString();
  const marker = markerIn(marked) ?? /^qaphela-[0-9a-f]{24}/.exec(marked)?.[0] ?? "qaphela";
  const upload = file ? part(file.field, fileOf(file.kind, marker), `; filename="${marker}.${file.kind}"\r\ncontent-type: ${FILE_TYPES[file.kind]}`) : "";
  return `${entries.map(([name, value]) => part(name, asBytes(plain(value)))).join("")}${upload}--${BOUNDARY}--\r\n`;
};
/** An id as the example has it: a number stays a number. */
const likeExample = (example: FieldValue | undefined, id: string): FieldValue => (typeof example === "number" && /^\d{1,15}$/.test(id) ? Number(id) : id);

/** The body of a create or an update, with the marker in its place. The one way it is written, so it can be compared letter by letter. */
export function recipeBody(send: RecipeSend, markerField: string, marked: string, id = ""): string {
  return written(send, withValues(send.fields, (name, value) => (name === markerField ? marked : name === send.idField ? likeExample(value, id) : value)), marked);
}

/** The body of a read or a delete that names its record there. */
export function idBody(body: Omit<IdBody, "idField"> & { idField: string | null }, id: string): string {
  return written(body, withValues(body.fields, (name, value) => (name === body.idField ? likeExample(value, id) : value)));
}

/** The id of a record that does not exist, as the example has it. */
export const noSuchId = (body: { fields: Fields; idField: string | null }) => (body.idField !== null && typeof fieldAt(body.fields, body.idField) === "number" ? "2147480017" : "qaphela-no-such-record");

export const recipeType = (send: { type: SendType }) => (send.type === "multipart" ? `multipart/form-data; boundary=${BOUNDARY}` : send.type === "form" ? "application/x-www-form-urlencoded" : "application/json");
/** A request of a recipe as a person reads it: the address, and for GraphQL what it calls there. */
export const requestName = (method: string, path: string, query?: string) => `${method} ${path}${query ? ` ${graphqlRoot(query) ?? ""}` : ""}`;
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

const NOT_THERE = /not.?found|no such|does(n't| not) exist|unknown id/i;
const NOT_ALLOWED = /auth|permi|forbid|denied|access|allow|sign|log.?in|session|token/i;

/**
 * Does this answer to the owner say that the record is not there? By REST that is a 404 or a 410. GraphQL
 * answers 200 for everything: there the field at the root is null, and an error, when there is one, says
 * that nothing was found and nothing about permission. The caller still has to make sure that the owner
 * is signed in, because some servers answer a stranger with a bare null.
 */
export function recordGone(recipe: WriteRecipe, answer: { status: number; body: string }): boolean {
  if (answer.status === 404 || answer.status === 410) return true;
  const root = recipe.read.post?.query === undefined ? null : graphqlRoot(recipe.read.post.query);
  if (root === null || answer.status < 200 || answer.status >= 300) return false;
  let json: unknown;
  try {
    json = JSON.parse(answer.body);
  } catch {
    return false;
  }
  const errors = valueAt(json, "errors");
  const value = valueAt(json, `data.${root}`);
  if (!Array.isArray(errors) || errors.length === 0) return value === null;
  if (value !== null && value !== undefined) return false;
  return errors.every((one) => {
    const text = `${String(valueAt(one, "message"))} ${String(valueAt(one, "extensions.code") ?? "")}`;
    return NOT_THERE.test(text) && !NOT_ALLOWED.test(text);
  });
}
