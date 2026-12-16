import { routeTemplate } from "@/lib/engine/fingerprint";
import type { FieldValue, RecipeSend, WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/**
 * Reads write recipes out of recorded requests or an OpenAPI specification. Pure: nothing is sent, and
 * a proposal is a guess. A person corrects it and confirms it before it can be used.
 */

export type Proposal = Omit<WriteRecipe, "id">;

export const MAX_PROPOSALS = 100;
export class SpecError extends Error {}

const MARKER_NAMES = ["title", "name", "subject", "label", "summary", "text", "body", "content", "description", "note", "comment"];
/** The text field the marker fits in best, or "". */
function markerFieldOf(fields: Record<string, FieldValue>): string {
  const texts = Object.entries(fields).flatMap(([name, value]) => (typeof value === "string" ? [name] : []));
  return MARKER_NAMES.flatMap((name) => texts.filter((one) => one.toLowerCase() === name))[0] ?? texts.find((name) => !/(^|_)(id|date|at|type|status|state|url|colou?r)$/i.test(name)) ?? "";
}

/** An update has to carry the marker along, so it is added when what was seen does not. */
const withMarker = (send: RecipeSend | null, marker: string): RecipeSend | null => (send && marker !== "" && typeof send.fields[marker] !== "string" ? { ...send, fields: { ...send.fields, [marker]: "" } } : send);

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
      return value && typeof value === "object" && !Array.isArray(value) ? { method: request.method, path, type: "json", fields: value as Record<string, FieldValue> } : null;
    } catch {
      return null;
    }
  }
  if (!/x-www-form-urlencoded/i.test(type)) return null;
  return { method: request.method, path, type: "form", fields: Object.fromEntries(new URLSearchParams(body)) };
}

const DELETES = /^(delete|remove|destroy)$/i;
const UPDATES = /^(edit|update|save)$/i;

/** From requests a person recorded: a POST to an address, and what was seen at that address with a record's id after it. */
export function fromTraffic(requests: SeenRequest[]): Proposal[] {
  const at = requests.flatMap((request) => (URL.canParse(request.url) ? [{ request, path: new URL(request.url).pathname.replace(/(.)\/$/, "$1") }] : []));
  const found = new Map<string, Proposal>();
  for (const { request, path } of at) {
    if (request.method !== "POST" || path === "/" || found.has(path) || found.size >= MAX_PROPOSALS) continue;
    // A POST to one record is a change of it, not a new one.
    const last = path.split("/").at(-1) ?? "";
    if (routeTemplate(path).endsWith("{id}") || DELETES.test(last) || UPDATES.test(last)) continue;
    const create = sendOf(request, path);
    if (!create) continue;

    const item = `${path}/{id}`;
    const ofRecord = at.flatMap((one) => {
      const [id = "", action, ...more] = one.path.startsWith(`${path}/`) ? one.path.slice(path.length + 1).split("/") : [];
      return routeTemplate(`/${id}`) === "/{id}" && more.length === 0 ? [{ ...one, action }] : [];
    });
    const changed = ofRecord.find((one) => (one.action === undefined && ["PUT", "PATCH"].includes(one.request.method)) || (one.request.method === "POST" && UPDATES.test(one.action ?? "")));
    const removed = ofRecord.find((one) => (one.action === undefined && one.request.method === "DELETE") || (one.request.method === "POST" && DELETES.test(one.action ?? "")));
    const where = (one: { action?: string }) => (one.action === undefined ? item : `${item}/${one.action}`);
    const markerField = markerFieldOf(create.fields);
    const redirects = request.status !== null && request.status >= 300 && request.status < 400;
    found.set(path, {
      name: `${last || "Record"} at ${path}`.slice(0, 120),
      create,
      idFrom: redirects ? { place: "location" } : { place: "json", field: "id" },
      markerField,
      read: { path: item, field: markerField },
      update: changed ? withMarker(sendOf(changed.request, where(changed)), markerField) : null,
      remove: removed ? { method: removed.request.method, path: where(removed) } : null,
    });
  }
  return [...found.values()];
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
  const exampleOf = (value: unknown): FieldValue => {
    const schema = resolve(value);
    const given = schema.example ?? schema.default ?? (Array.isArray(schema.enum) ? schema.enum[0] : undefined);
    if (given !== undefined) return given as FieldValue;
    const type = Array.isArray(schema.type) ? schema.type.find((one) => one !== "null") : schema.type;
    if (type === "integer" || type === "number") return typeof schema.minimum === "number" ? schema.minimum : 1;
    if (type === "boolean") return false;
    // A list or an object. Kept as one, so the page says that it cannot be sent.
    if (type === "array" || type === "object" || schema.properties) return {} as unknown as FieldValue;
    return "Qaphela test";
  };
  const sendFor = (method: string, path: string, raw: unknown, marker?: string): RecipeSend | null => {
    const operation = resolve(raw);
    const content = obj(resolve(operation.requestBody).content);
    const inBody = (Array.isArray(operation.parameters) ? operation.parameters : []).map((one) => resolve(one)).find((one) => one.in === "body");
    const json = Object.entries(content).find(([type]) => /json/i.test(type))?.[1];
    const form = Object.entries(content).find(([type]) => /x-www-form-urlencoded/i.test(type))?.[1];
    const body = inBody ?? json ?? form;
    if (!body) return null;
    const { properties, required } = shapeOf(obj(body).schema);
    const best = markerFieldOf(Object.fromEntries(Object.entries(properties).map(([name, schema]) => [name, exampleOf(schema)])));
    const wanted = [...new Set([...required, marker ?? best])].filter((name) => name !== "" && Object.hasOwn(properties, name));
    return { method, path, type: inBody || json ? "json" : "form", fields: Object.fromEntries(wanted.map((name) => [name, exampleOf(properties[name])])) };
  };

  const server = obj(Array.isArray(root.servers) ? root.servers[0] : undefined).url;
  const base = (typeof root.basePath === "string" ? root.basePath : typeof server === "string" && URL.canParse(server, "http://spec.invalid") ? new URL(server, "http://spec.invalid").pathname : "").replace(/\/+$/, "");
  const paths = Object.entries(obj(root.paths)).map(([path, item]): [string, Json] => [path.replace(/(.)\/$/, "$1"), resolve(item)]);
  const proposals: Proposal[] = [];
  for (const [path, operations] of paths) {
    if (!operations.post || path.endsWith("}") || proposals.length >= MAX_PROPOSALS) continue;
    const create = sendFor("POST", base + path, operations.post);
    if (!create) continue;
    const ofRecord = paths.find(([one]) => one.startsWith(`${path}/`) && /^\{[^/}]+\}$/.test(one.slice(path.length + 1)))?.[1] ?? {};
    const recordAt = `${base}${path}/{id}`;
    const markerField = markerFieldOf(create.fields);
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
      read: { path: recordAt, field: markerField },
      update: method ? withMarker(sendFor(method, recordAt, ofRecord[method.toLowerCase()], markerField), markerField) : null,
      remove: ofRecord.delete ? { method: "DELETE", path: recordAt } : null,
    });
  }
  return proposals;
}
