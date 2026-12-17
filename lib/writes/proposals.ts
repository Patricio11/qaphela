import { routeTemplate } from "@/lib/engine/fingerprint";
import { graphqlRoot } from "@/scanner-images/egress-proxy/graphql";
import { type Fields, type FieldTree, type FileKind, FILE_KINDS, homeOf, type IdBody, kindOf, type Lookup, MOST_LOOKUPS, neverPath, type RecipeSend, valuesOf, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/**
 * Reads write recipes out of recorded requests or an OpenAPI specification. Pure: nothing is sent, and
 * a proposal is a guess. A person corrects it and confirms it before it can be used.
 */

export type Proposal = Omit<WriteRecipe, "id">;

export const MAX_PROPOSALS = 100;
export class SpecError extends Error {}

const MARKER_NAMES = ["title", "name", "subject", "label", "summary", "text", "body", "content", "description", "note", "comment"];
/** The text field the marker fits in best, or "". */
function markerFieldOf(fields: Fields): string {
  const texts = valuesOf(fields).flatMap(([name, value]) => (typeof value === "string" ? [name] : []));
  return MARKER_NAMES.flatMap((name) => texts.filter((one) => one.split(".").at(-1)?.toLowerCase() === name))[0] ?? texts.find((name) => !/(^|_)(id|date|at|type|status|state|url|colou?r)$/i.test(name)) ?? "";
}

const isObject = (value: unknown): value is Fields => value !== null && typeof value === "object" && !Array.isArray(value);
/** One more text field, inside the others when its name has dots. */
function withText(fields: Fields, name: string): Fields {
  const [first = "", ...rest] = name.split(".");
  if (rest.length === 0) return { ...fields, [name]: "" };
  const inner = fields[first];
  // In a list there is no place to make up.
  return inner !== undefined && !isObject(inner) ? fields : { ...fields, [first]: withText(inner ?? {}, rest.join(".")) };
}
/** An update has to carry the marker along, so it is added when what was seen does not. An id beside the one in the address could name another record, so that is left out. */
function withMarker(send: RecipeSend | null, marker: string): RecipeSend | null {
  if (!send) return null;
  const fields = send.idField === undefined ? Object.fromEntries(Object.entries(send.fields).filter(([name]) => !/^_?(id|uuid)$/i.test(name))) : send.fields;
  const there = marker === "" || valuesOf(fields).some(([name, value]) => name === marker && typeof value === "string");
  return { ...send, fields: there ? fields : send.type === "graphql" ? { ...fields, [marker]: "" } : withText(fields, marker) };
}

export interface SeenRequest {
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody: string | null;
  status: number | null;
}

function sendOf(request: SeenRequest, path: string): RecipeSend | null {
  const type = Object.entries(request.requestHeaders).find(([name]) => name.toLowerCase() === "content-type")?.[1] ?? "";
  const body = request.requestBody ?? "";
  if (/json/i.test(type)) {
    try {
      const value: unknown = JSON.parse(body);
      return isObject(value) ? { method: request.method, path, type: "json", fields: value } : null;
    } catch {
      return null;
    }
  }
  if (/multipart\/form-data/i.test(type)) return uploadOf(request.method, path, /boundary="?([^";]+)/i.exec(type)?.[1] ?? "", body);
  if (!/x-www-form-urlencoded/i.test(type)) return null;
  return { method: request.method, path, type: "form", fields: Object.fromEntries(new URLSearchParams(body)) };
}

/** Which of Qaphela's own files stands in for the one that was sent. */
const fileLike = (name: string, type: string): FileKind => (/^image\//i.test(type) || /\.(png|jpe?g|gif|webp)$/i.test(name) ? "png" : /pdf/i.test(type) || /\.pdf$/i.test(name) ? "pdf" : FILE_KINDS[0]);
/** A recorded form that can carry a file. The file itself is not kept. */
function uploadOf(method: string, path: string, boundary: string, body: string): RecipeSend | null {
  if (boundary === "") return null;
  const fields: Fields = {};
  let file: RecipeSend["file"];
  for (const one of body.split(`--${boundary}`).slice(1)) {
    const [, head = "", value = ""] = /^\r?\n([\s\S]*?)\r?\n\r?\n([\s\S]*?)(?:\r?\n)?$/.exec(one) ?? [];
    const name = /;\s*name="([^"]*)"/i.exec(head)?.[1];
    if (name === undefined) continue;
    const filename = /;\s*filename="([^"]*)"/i.exec(head)?.[1];
    if (filename === undefined) fields[name] = value;
    else file ??= { field: name, kind: fileLike(filename, /content-type:\s*(\S+)/i.exec(head)?.[1] ?? "") };
  }
  return Object.keys(fields).length === 0 && !file ? null : { method, path, type: "multipart", fields, ...(file ? { file } : {}) };
}

const DELETES = /^(delete|remove|destroy)$/i;
const UPDATES = /^(edit|update|save)$/i;
const READS = /^(get|read|view|show|fetch|find|detail|details)$/i;
const LISTS = /^(list|search|query|filter)$/i;
/** What an address does, when its last part says so: `/notes/update`, or `/updateNote`. */
const does = (words: RegExp, path: string) => {
  const last = path.split("/").at(-1) ?? "";
  const [verb = "", ...noun] = last.replace(/([a-z0-9])([A-Z])/g, "$1-$2").split(/[^A-Za-z0-9]+/);
  return words.test(last) || (noun.length > 0 && words.test(verb));
};
/** A POST whose last word is one of these works with records that are there already. */
const onRecords = (path: string) => [DELETES, UPDATES, READS, LISTS].some((words) => does(words, path));

/** The field of a body that names a record of the kind this address is about: `id`, or `fileId` for `/files/get`. */
function idFieldOf(fields: Fields, path: string): string | null {
  const kind = (kindOf(path) ?? "").split(" ").at(-1) ?? "";
  const plain = (name: string) => (name.split(".").at(-1) ?? "").toLowerCase().replace(/[^a-z0-9]/g, "");
  return valuesOf(fields).find(([name, value]) => ["id", "uuid", `${kind}id`, `${kind}uuid`].includes(plain(name)) && ["string", "number"].includes(typeof value))?.[0] ?? null;
}

/**
 * The requests about the same kind of record as the one that makes it, which name the record in their body. A
 * search is offered as a read, which a person can confirm only together with who may read the record.
 */
function byBody(makes: string, posts: RecipeSend[], marker: string): Pick<Proposal, "update" | "remove" | "lookups"> & { post: (IdBody & { path: string }) | null } {
  const kind = neverPath(makes) ? null : kindOf(makes);
  const under = kind === null ? [] : posts.filter((one) => kindOf(one.path) === kind);
  const named = (words: RegExp) => under.flatMap((one) => {
    // Only a create can send a file.
    const idField = does(words, one.path) && one.type !== "multipart" ? idFieldOf(one.fields, makes) : null;
    return idField === null ? [] : [{ path: one.path, type: one.type, fields: one.fields, idField }];
  });
  const [post = null, ...more] = named(READS);
  const [changed] = named(UPDATES);
  const [removed] = named(DELETES);
  const lists = under.filter((one) => one.type !== "multipart" && does(LISTS, one.path));
  const lookups: Lookup[] = [...more, ...lists.map((one) => ({ path: one.path, type: one.type, fields: one.fields, idField: null }))];
  const seen = new Set<string>();
  return {
    post,
    update: changed ? withMarker({ method: "POST", ...changed }, marker) : null,
    remove: removed ? { method: "POST", path: removed.path, body: { type: removed.type, fields: removed.fields, idField: removed.idField } } : null,
    lookups: lookups.filter((one) => !seen.has(one.path) && seen.add(one.path)).slice(0, MOST_LOOKUPS),
  };
}
const readOf = (post: (IdBody & { path: string }) | null, item: string, field: string): WriteRecipe["read"] => (post ? { path: post.path, field, post: { type: post.type, fields: post.fields, idField: post.idField } } : { path: item, field });
/** A request whose address names the record in its query string. `path` is the address as a recipe writes it. */
interface ByQuery {
  method: string;
  path: string;
  send: RecipeSend | null;
}
/** The requests about the same kind of record as the one that makes it, which name the record in the query string. */
function byQuery(makes: string, all: ByQuery[]): { read?: string; update?: ByQuery & { send: RecipeSend }; remove?: ByQuery } {
  const kind = neverPath(makes) ? null : kindOf(makes);
  const same = kind === null ? [] : all.filter((one) => kindOf(one.path) === kind);
  const says = (words: RegExp, path: string) => does(words, path.split("?")[0] ?? "") || [...new URLSearchParams(path.split("?")[1] ?? "").values()].some((value) => words.test(value));
  const read = same.find((one) => one.method === "GET" && !says(DELETES, one.path) && !says(UPDATES, one.path));
  const update = same.find((one): one is ByQuery & { send: RecipeSend } => one.send !== null && one.send.type !== "multipart" && (["PUT", "PATCH"].includes(one.method) || (one.method === "POST" && says(UPDATES, one.path))));
  const remove = same.find((one) => one.method === "DELETE" || (one.method === "POST" && says(DELETES, one.path)));
  return { ...(read ? { read: read.path } : {}), ...(update ? { update } : {}), ...(remove ? { remove } : {}) };
}
/** `/note?id=7&action=delete` as a recipe writes it, or null when the query string names no record. Other values are left out. */
function queryPath(path: string, search: URLSearchParams): string | null {
  const id = idFieldOf(Object.fromEntries(search), path);
  if (id === null) return null;
  const does = [...search].filter(([name, value]) => name !== id && [DELETES, UPDATES, READS].some((words) => words.test(value)));
  return `${path}?${[[id, "{id}"], ...does].map((pair) => pair.join("=")).join("&")}`;
}
const withLookups = (lookups: Lookup[] | undefined) => (lookups && lookups.length > 0 ? { lookups } : {});

/** From requests a person recorded: a POST to an address, and what was seen at that address with a record's id after it. */
export function fromTraffic(requests: SeenRequest[]): Proposal[] {
  const every = requests.flatMap((request) => {
    if (!URL.canParse(request.url)) return [];
    const url = new URL(request.url);
    const path = url.pathname.replace(/(.)\/$/, "$1");
    return [{ request, path, query: queryPath(path, url.searchParams) }];
  });
  const queries = every.flatMap(({ request, query }): ByQuery[] => (query === null ? [] : [{ method: request.method, path: query, send: sendOf(request, query) }]));
  const at = every.filter((one) => one.query === null);
  const posts = at.flatMap(({ request, path }) => (request.method === "POST" && onRecords(path) ? (sendOf(request, path) ?? []) : []));
  const found = new Map<string, Proposal>();
  for (const { request, path } of at) {
    if (request.method !== "POST" || path === "/" || graphqlOf(request, path) || found.has(path) || found.size >= MAX_PROPOSALS) continue;
    // A POST to one record is a change of it, not a new one.
    const last = path.split("/").at(-1) ?? "";
    if (routeTemplate(path).endsWith("{id}") || onRecords(path)) continue;
    const create = sendOf(request, path);
    if (!create) continue;

    const home = homeOf(path);
    const item = `${home}/{id}`;
    const ofRecord = at.flatMap((one) => {
      const [id = "", action, ...more] = one.path.startsWith(`${home}/`) ? one.path.slice(home.length + 1).split("/") : [];
      return routeTemplate(`/${id}`) === "/{id}" && more.length === 0 ? [{ ...one, action }] : [];
    });
    const changed = ofRecord.find((one) => (one.action === undefined && ["PUT", "PATCH"].includes(one.request.method)) || (one.request.method === "POST" && UPDATES.test(one.action ?? "")));
    const removed = ofRecord.find((one) => (one.action === undefined && one.request.method === "DELETE") || (one.request.method === "POST" && DELETES.test(one.action ?? "")));
    const where = (one: { action?: string }) => (one.action === undefined ? item : `${item}/${one.action}`);
    const markerField = markerFieldOf(create.fields) || (create.file?.field ?? "");
    const body = byBody(path, posts, markerField);
    const named = byQuery(path, queries);
    const redirects = request.status !== null && request.status >= 300 && request.status < 400;
    found.set(path, {
      name: `${last || "Record"} at ${path}`.slice(0, 120),
      create,
      idFrom: redirects ? { place: "location" } : { place: "json", field: "id" },
      markerField,
      // An address that holds the id says more than a query string or a body that does.
      read: readOf(named.read !== undefined || ofRecord.some((one) => one.action === undefined && one.request.method === "GET") ? null : body.post, ofRecord.some((one) => one.action === undefined && one.request.method === "GET") ? item : (named.read ?? item), markerField),
      update: changed ? updateOf(create, sendOf(changed.request, where(changed)), markerField) : named.update ? updateOf(create, named.update.send, markerField) : body.update,
      remove: removed ? { method: removed.request.method, path: where(removed) } : named.remove ? { method: named.remove.method, path: named.remove.path } : body.remove,
      ...withLookups(body.lookups),
    });
  }
  return [...found.values(), ...fromGraphql(at)].slice(0, MAX_PROPOSALS);
}

/** Only a create can send a file, and what is only in a file's name cannot be changed. */
const updateOf = (create: RecipeSend, send: RecipeSend | null, marker: string) => (send?.type === "multipart" || create.file?.field === marker ? null : withMarker(send, marker));

interface GraphqlSend extends IdBody {
  path: string;
  query: string;
  root: string;
  mutation: boolean;
}

/** `{ input: { title: "x" } }` as a recipe writes it: `input.title`. A list stays one. */
const flat = (value: Json, before = "", depth = 0): [string, FieldTree][] =>
  Object.entries(value).flatMap(([name, one]) => (one && typeof one === "object" && !Array.isArray(one) && depth < 4 ? flat(one as Json, `${before}${name}.`, depth + 1) : [[before + name, one as FieldTree]]));

/** A recorded GraphQL request, or null. Also one that cannot be used as it is: a person can shorten its document. */
function graphqlOf(request: SeenRequest, path: string): GraphqlSend | null {
  if (request.method !== "POST") return null;
  let body: Json;
  try {
    body = obj(JSON.parse(request.requestBody ?? ""));
  } catch {
    return null;
  }
  const query = typeof body.query === "string" ? body.query.trim() : "";
  const [, kind = "query", name = ""] = /^(?:(query|mutation)\b[^{]*)?\{\s*(?:[A-Za-z_]\w*\s*:\s*)?([A-Za-z_]\w*)/.exec(query) ?? [];
  if (name === "") return null;
  return { path, type: "graphql", query, fields: Object.fromEntries(flat(obj(body.variables))), idField: "", root: graphqlRoot(query) ?? name, mutation: kind === "mutation" };
}

const CREATES = /^(create|add|new|insert|make)$/i;

/** One proposal for each mutation that makes a record, with what was seen for the same kind of record. */
function fromGraphql(at: { request: SeenRequest; path: string }[]): Proposal[] {
  const seen = new Map<string, GraphqlSend>();
  for (const { request, path } of at) {
    const one = graphqlOf(request, path);
    if (one && !seen.has(`${path} ${one.root}`)) seen.set(`${path} ${one.root}`, one);
  }
  const all = [...seen.values()];
  return all.flatMap((create): Proposal[] => {
    if (!create.mutation || !does(CREATES, create.root)) return [];
    const kind = kindOf(`/${create.root}`);
    const same = all.filter((one) => one !== create && one.path === create.path && kind !== null && kindOf(`/${one.root}`) === kind);
    const named = (mutation: boolean, words?: RegExp) => {
      const one = same.find((other) => other.mutation === mutation && (!words || does(words, other.root)) && idFieldOf(other.fields, `/${create.root}`) !== null);
      return one ? { path: one.path, type: one.type, query: one.query, fields: one.fields, idField: idFieldOf(one.fields, `/${create.root}`) ?? "" } : null;
    };
    const markerField = markerFieldOf(create.fields);
    const label = markerField.split(".").at(-1) ?? "";
    const [read, update, remove] = [named(false), named(true, UPDATES), named(true, DELETES)];
    const { path, query, fields } = create;
    const readRoot = read ? graphqlRoot(read.query) : null;
    return [{
      name: `${create.root} at ${path}`.slice(0, 120),
      create: { method: "POST", path, type: "graphql", query, fields },
      idFrom: { place: "json", field: `data.${create.root}.id` },
      markerField,
      read: { path, field: `data.${readRoot ?? "name"}.${label}`, post: read ? { type: read.type, query: read.query, fields: read.fields, idField: read.idField } : { type: "graphql", query: "", fields: { id: "x" }, idField: "id" } },
      update: update ? withMarker({ method: "POST", ...update }, markerField) : null,
      remove: remove ? { method: "POST", path, body: { type: remove.type, query: remove.query, fields: remove.fields, idField: remove.idField } } : null,
    }];
  });
}

type Json = Record<string, unknown>;
const obj = (value: unknown): Json => (value && typeof value === "object" && !Array.isArray(value) ? (value as Json) : {});

/** From an OpenAPI 3 or Swagger 2 file in JSON. Required fields only: the fewer are sent, the less can go wrong. */
export function fromOpenApi(text: string): Proposal[] {
  let root: Json;
  try {
    root = obj(JSON.parse(text));
  } catch {
    throw new SpecError("This is not valid JSON. A specification in YAML has to be converted to JSON first.");
  }
  if (typeof root.openapi !== "string" && typeof root.swagger !== "string") throw new SpecError("This is JSON, but not an OpenAPI specification.");

  const resolve = (value: unknown, depth = 0): Json => {
    const given = obj(value);
    if (typeof given.$ref !== "string") return given;
    // Only inside this file, and not for ever.
    if (depth > 10 || !given.$ref.startsWith("#/")) return {};
    const parts = given.$ref.slice(2).split("/").map((part) => part.replace(/~1/g, "/").replace(/~0/g, "~"));
    return resolve(parts.reduce<unknown>((at, part) => (Object.hasOwn(obj(at), part) ? obj(at)[part] : undefined), root), depth + 1);
  };
  const shapeOf = (value: unknown, depth = 0): { properties: Json; required: string[] } => {
    const schema = resolve(value);
    const parts = depth > 5 || !Array.isArray(schema.allOf) ? [] : schema.allOf.map((one) => shapeOf(one, depth + 1));
    return {
      properties: Object.assign({}, ...parts.map((part) => part.properties), obj(schema.properties)) as Json,
      required: [...parts.flatMap((part) => part.required), ...(Array.isArray(schema.required) ? schema.required.filter((name) => typeof name === "string") : [])],
    };
  };
  const exampleOf = (value: unknown, depth = 0): FieldTree => {
    const schema = resolve(value);
    const given = schema.example ?? schema.default ?? (Array.isArray(schema.enum) ? schema.enum[0] : undefined);
    if (given !== undefined) return given as FieldTree;
    const type = Array.isArray(schema.type) ? schema.type.find((one) => one !== "null") : schema.type;
    if (type === "integer" || type === "number") return typeof schema.minimum === "number" ? schema.minimum : 1;
    if (type === "boolean") return false;
    // No deeper than a recipe can hold, and a schema can be inside itself.
    if (type === "array") return depth < 3 && schema.items ? [exampleOf(schema.items, depth + 1)] : [];
    if (type === "object" || schema.properties || schema.allOf) {
      const { properties, required } = shapeOf(value);
      return depth < 3 ? Object.fromEntries(required.filter((name) => Object.hasOwn(properties, name)).map((name) => [name, exampleOf(properties[name], depth + 1)])) : {};
    }
    return "Qaphela test";
  };
  const sendFor = (method: string, path: string, raw: unknown, marker?: string): RecipeSend | null => {
    const operation = resolve(raw);
    const content = obj(resolve(operation.requestBody).content);
    const inBody = (Array.isArray(operation.parameters) ? operation.parameters : []).map((one) => resolve(one)).find((one) => one.in === "body");
    const json = Object.entries(content).find(([type]) => /json/i.test(type))?.[1];
    const form = Object.entries(content).find(([type]) => /x-www-form-urlencoded/i.test(type))?.[1];
    const parts = Object.entries(content).find(([type]) => /multipart\/form-data/i.test(type))?.[1];
    // Swagger 2 lists the fields of a form one by one.
    const inForm = (Array.isArray(operation.parameters) ? operation.parameters : []).map((one) => resolve(one)).filter((one) => one.in === "formData" && typeof one.name === "string");
    const body = inBody ?? json ?? form ?? parts;
    if (!body && inForm.length === 0) return null;
    const { properties: given, required } = body ? shapeOf(obj(body).schema) : { properties: Object.fromEntries(inForm.map((one) => [String(one.name), one])) as Json, required: inForm.filter((one) => one.required === true).map((one) => String(one.name)) };
    const isFile = (value: unknown) => ["binary"].includes(String(resolve(value).format)) || resolve(value).type === "file" || typeof resolve(value).contentMediaType === "string";
    const asParts = body ? !inBody && !json && !form : Object.values(given).some(isFile);
    const carrier = asParts ? Object.keys(given).find((name) => isFile(given[name])) : undefined;
    const properties = Object.fromEntries(Object.entries(given).filter(([, value]) => !asParts || !isFile(value)));
    const best = markerFieldOf(Object.fromEntries(Object.entries(properties).map(([name, schema]) => [name, exampleOf(schema)])));
    // Not always marked as required, and without it the request names no record.
    const named = onRecords(path) ? (idFieldOf(Object.fromEntries(Object.entries(properties).map(([name, schema]) => [name, exampleOf(schema)])), path) ?? "") : "";
    const wanted = [...new Set([...required, named, marker ?? (onRecords(path) ? "" : best)])].filter((name) => name !== "" && Object.hasOwn(properties, name));
    const type = inBody || json ? "json" : asParts ? "multipart" : "form";
    return { method, path, type, fields: Object.fromEntries(wanted.map((name) => [name, exampleOf(properties[name])])), ...(carrier === undefined ? {} : { file: { field: carrier, kind: fileLike(carrier, String(resolve(given[carrier]).contentMediaType ?? (/image|photo|picture|avatar/i.test(carrier) ? "image/" : ""))) } }) };
  };

  const server = obj(Array.isArray(root.servers) ? root.servers[0] : undefined).url;
  const base = (typeof root.basePath === "string" ? root.basePath : typeof server === "string" && URL.canParse(server, "http://spec.invalid") ? new URL(server, "http://spec.invalid").pathname : "").replace(/\/+$/, "");
  const paths = Object.entries(obj(root.paths)).map(([path, item]): [string, Json] => [path.replace(/(.)\/$/, "$1"), resolve(item)]);
  const posts = paths.flatMap(([path, operations]) => (operations.post && !path.includes("{") && onRecords(path) ? (sendFor("POST", base + path, operations.post) ?? []) : []));
  const queries = paths.flatMap(([path, operations]): ByQuery[] =>
    path.includes("{") ? [] : ["get", "put", "patch", "delete", "post"].flatMap((method): ByQuery[] => {
      const operation = operations[method] ? resolve(operations[method]) : null;
      const names = [operations.parameters, operation?.parameters].flatMap((list) => (Array.isArray(list) ? list : [])).map((one) => resolve(one)).filter((one) => one.in === "query" && typeof one.name === "string");
      const at = operation ? queryPath(base + path, new URLSearchParams(names.map((one) => [String(one.name), "1"]))) : null;
      return at === null ? [] : [{ method: method.toUpperCase(), path: at, send: sendFor(method.toUpperCase(), at, operation) }];
    }),
  );
  const proposals: Proposal[] = [];
  for (const [path, operations] of paths) {
    if (!operations.post || path.endsWith("}") || onRecords(path) || proposals.length >= MAX_PROPOSALS) continue;
    const create = sendFor("POST", base + path, operations.post);
    if (!create) continue;
    const home = homeOf(path);
    const ofRecord = paths.find(([one]) => one.startsWith(`${home}/`) && /^\{[^/}]+\}$/.test(one.slice(home.length + 1)))?.[1] ?? {};
    const recordAt = `${base}${home}/{id}`;
    const markerField = markerFieldOf(create.fields) || (create.file?.field ?? "");
    const body = byBody(base + path, posts, markerField);
    const named = byQuery(base + path, queries);
    const method = ofRecord.patch ? "PATCH" : ofRecord.put ? "PUT" : null;
    const located = Object.entries(obj(resolve(operations.post).responses)).some(([status, raw]) => {
      const answer = resolve(raw);
      return /^[23]/.test(status) && Object.keys(obj(answer.headers)).some((name) => name.toLowerCase() === "location") && Object.keys(obj(answer.content)).length === 0 && !answer.schema;
    });
    proposals.push({
      name: `${path.split("/").at(-1) || "Record"} at ${base}${path}`.slice(0, 120),
      create,
      idFrom: located ? { place: "location" } : { place: "json", field: "id" },
      markerField,
      read: readOf(ofRecord.get || named.read !== undefined ? null : body.post, ofRecord.get ? recordAt : (named.read ?? recordAt), markerField),
      update: method ? updateOf(create, sendFor(method, recordAt, ofRecord[method.toLowerCase()], markerField), markerField) : named.update ? updateOf(create, named.update.send, markerField) : body.update,
      remove: ofRecord.delete ? { method: "DELETE", path: recordAt } : named.remove ? { method: named.remove.method, path: named.remove.path } : body.remove,
      ...withLookups(body.lookups),
    });
  }
  return proposals;
}
