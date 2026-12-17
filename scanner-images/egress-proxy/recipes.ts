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
/** `graphql`: JSON with a document and its variables. The fields are the variables, dotted for one inside another. */
export type SendType = "json" | "form" | "graphql";

/** One request of a recipe. `{id}` in a path stands for the record. */
export interface RecipeSend {
  method: string;
  path: string;
  type: SendType;
  /** For `graphql`: the document. */
  query?: string;
  fields: Record<string, FieldValue>;
  /** The record is named by this field of the body, and not by `{id}` in the path. */
  idField?: string;
}

/** The body of a request that names its record there. The value given for `idField` is an example: it says whether the id is sent as a number or as text. */
export interface IdBody {
  type: SendType;
  query?: string;
  fields: Record<string, FieldValue>;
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
  /** The field the marker is written in, in the create and in the update. */
  markerField: string;
  /** Where the owner reads the record, and the field of that answer the marker is in. `post`: the address is read with a POST, and the body names the record. */
  read: { path: string; field: string; post?: IdBody };
  update: RecipeSend | null;
  remove: { method: string; path: string; body?: IdBody } | null;
  /** A person said that nobody but its owner may read such a record. Without it, reading one proves nothing: it may be meant for everybody. */
  ownerOnly?: boolean;
  lookups?: Lookup[];
  formToken?: FormToken;
}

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
const NEVER_KIND = /^(user|account|member|membership|me|self|profile|customer|employee|person|people|identity|team|organisation|organization|org|tenant|workspace|company|setting|config|configuration|preference)$/;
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
  const named = segments.filter((part) => !/^\d+$/.test(part) && !VERB.test(part)).at(-1) ?? "";
  return wordsOf(named).some((word) => NEVER_KIND.test(word)) ? "it is the record of a person, an account or the settings" : null;
}

/** Words that say what is done with a record or how it is found. What is left of an address without them is the kind of record. */
const ACTION = /^(create|new|add|insert|store|update|edit|modify|change|amend|rename|delete|remove|destroy|discard|save|set|put|patch|post|get|read|show|view|find|fetch|load|lookup|detail|info|list|search|query|filter|export|by|one|pk|id|uuid|my|php|html|json|do|aspx?)$/;
const GENERIC = /^(api|apis|v\d+|rest|app|web|ajax|service|public|internal|backend|index)$/;

/**
 * The kind of record an address is about, as text to compare: `/api/createNote`, `/api/notes/{id}` and
 * `/api/note/update` are all "api note". Null when the address does not name a kind.
 */
export function kindOf(path: string): string | null {
  const segments = path.split("/").filter((part) => part !== "" && part !== "{id}");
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

function pathProblem(path: string, record: boolean, what = "The address that creates a record"): string | null {
  if (path.length > 500 || !PATH.test(path) || path.split("/").some((part) => /^\.+$/.test(part))) return `"${path.slice(0, 80)}" is not a plain path. A query string, an escape or a dot segment cannot be used.`;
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
  if (to.place === "field" && sends.some((send) => send && Object.hasOwn(send.fields, to.name))) return `${to.name} is filled in with the form token, so it cannot be one of the fields.`;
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
  ] as { what: string; kind: string; path: string; send: { type: SendType; query?: string; fields: Record<string, FieldValue>; idField?: string | null } }[];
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

/** What is wrong with a recipe, as a sentence, or null. The same answer in the browser, on the server, in the worker and in the proxy. */
export function recipeProblem(recipe: WriteRecipe): string | null {
  const { create, read, update, remove, markerField, idFrom } = recipe;
  const lookups = recipe.lookups ?? [];
  const bodies = [create, update, read.post, remove?.body, ...lookups];
  // First, whatever else is wrong: nobody should be asked to complete a recipe that is never used.
  const graphql = create.type === "graphql";
  const changes = [create, ...(update ? [update] : []), ...(remove ? [{ path: remove.path, ...remove.body }] : [])];
  for (const send of [...changes, { path: read.path, ...read.post }, ...lookups]) {
    const why = neverSend(send);
    if (why) return `${NEVER} ${(send.query && graphqlRoot(send.query)) || send.path}: ${why}.`;
  }
  const wide = changes.find(many);
  if (wide) return `${NEVER} ${(wide.query && graphqlRoot(wide.query)) || wide.path}: it can reach more than one record.`;
  for (const [name, value] of bodies.flatMap((send) => Object.entries(send?.fields ?? {}))) {
    const why = neverField(name, value);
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
  const document = graphqlProblem(recipe);
  if (document) return document;
  // The marker is looked for where the record is read. Elsewhere the same id could be another kind of record.
  const home = homeOf(create.path);
  const recordAt = read.post ? `${home}/{id}` : read.path;
  const kind = kindOf(create.path);
  const same = (path: string) => kind !== null && kindOf(path) === kind;
  for (const one of asked.slice(1)) if (!one.body && one.path !== recordAt && !one.path.startsWith(`${recordAt}/`) && !(read.post && same(one.path))) return `"${one.path}" is not under "${recordAt}", so reading the record back would not prove that it is the one that is changed.`;
  const inBody = [...asked.filter((one) => one.body), ...lookups];
  // An id in a body is the same text for every kind of record. Only the addresses say that it is this kind. With GraphQL the documents do.
  if (inBody.length > 0 && !graphql) {
    if (kind === null) return "The address that creates the record does not say what kind of record it is, so an id in a body could name another kind.";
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
    const entries = Object.entries(send.fields);
    if (!["json", "form", "graphql"].includes(send.type)) return "The fields are sent as JSON, as a form or with GraphQL.";
    if (entries.length > 50) return "Use at most 50 fields.";
    if ((send === create || send === update) && typeof send.fields[markerField] !== "string") return `"${markerField.slice(0, 80)}" has to be a text field of the create, and of the update if there is one.`;
    for (const [name, value] of entries) {
      if (name === "" || name.length > 80 || name === "__proto__") return "A field needs a name under 80 characters.";
      if (value !== null && !["string", "number", "boolean"].includes(typeof value)) return `The field ${name} holds a list or an object. Only single values can be checked.`;
      if (typeof value === "string" && value.length > 2000) return `The value of ${name} is too long.`;
    }
    const { idField } = send as { idField?: string | null };
    if (idField === undefined || idField === null) continue;
    if (idField === markerField && (send as unknown) === update) return "The id and the marker cannot be in the same field.";
    if (!Object.hasOwn(send.fields, idField) || !["string", "number"].includes(typeof send.fields[idField])) return `"${idField.slice(0, 80)}" has to be one of the fields, with an example of an id as its value: a number or a text.`;
  }
  return null;
}

/** The address a kind of record lives under: where it is created, without a last word such as "create". */
export const homeOf = (createPath: string) => createPath.replace(/\/(create|new|add|save|store)$/i, "");

const written = ({ type, query }: { type: SendType; query?: string }, fields: [string, FieldValue][]) =>
  type === "graphql" ? JSON.stringify({ query, variables: nested(fields) }) : type === "json" ? JSON.stringify(Object.fromEntries(fields)) : new URLSearchParams(fields.map(([name, value]) => [name, value === null ? "" : String(value)])).toString();
/** An id as the example has it: a number stays a number. */
const likeExample = (example: FieldValue | undefined, id: string): FieldValue => (typeof example === "number" && /^\d{1,15}$/.test(id) ? Number(id) : id);

/** The body of a create or an update, with the marker in its place. The one way it is written, so it can be compared letter by letter. */
export function recipeBody(send: RecipeSend, markerField: string, marked: string, id = ""): string {
  return written(send, Object.entries(send.fields).map(([name, value]) => [name, name === markerField ? marked : name === send.idField ? likeExample(value, id) : value]));
}

/** The body of a read or a delete that names its record there. */
export function idBody(body: Omit<IdBody, "idField"> & { idField: string | null }, id: string): string {
  return written(body, Object.entries(body.fields).map(([name, value]) => [name, name === body.idField ? likeExample(value, id) : value]));
}

/** The id of a record that does not exist, as the example has it. */
export const noSuchId = (body: { fields: Record<string, FieldValue>; idField: string | null }) => (body.idField !== null && typeof body.fields[body.idField] === "number" ? "2147480017" : "qaphela-no-such-record");

export const recipeType = (send: { type: SendType }) => (send.type === "form" ? "application/x-www-form-urlencoded" : "application/json");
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
