import { routeParam, routeTemplate } from "./fingerprint";
import { matchesTemplate, type SourceRoute } from "./routes";

/** The small judgements the access control engine (access.ts) is made of. Pure, and tested one by one. */

// ---------------------------------------------------------------- markers

const ENTITIES: Record<string, string> = { quot: '"', apos: "'", lt: "<", gt: ">", amp: "&" };
const codePoint = (code: number, whole: string) => (code <= 0x10ffff ? String.fromCodePoint(code) : whole);
const decodeEntities = (text: string) =>
  text
    .replace(/&#(\d{1,7});/g, (whole, code: string) => codePoint(Number(code), whole))
    .replace(/&#x([0-9a-f]{1,6});/gi, (whole, code: string) => codePoint(parseInt(code, 16), whole))
    .replace(/&(quot|apos|lt|gt|amp);/g, (_whole, name: string) => ENTITIES[name] ?? "");

function parseJson(body: string): unknown {
  if (!/^\s*[[{"]/.test(body)) return undefined;
  try {
    return JSON.parse(body) as unknown;
  } catch {
    return undefined;
  }
}

function strings(value: unknown): string[] {
  if (typeof value === "string") return [value];
  if (Array.isArray(value)) return value.flatMap(strings);
  return value !== null && typeof value === "object" ? Object.values(value).flatMap(strings) : [];
}

/** The markers in a body, however the app wrote them: as they are, with HTML entities, or with JSON escapes. */
export function markersIn(body: string, markers: string[]): string[] {
  if (markers.length === 0 || body === "") return [];
  const parsed = parseJson(body);
  const forms = [body, decodeEntities(body), parsed === undefined ? "" : strings(parsed).join("\n")];
  return markers.filter((marker) => forms.some((form) => form.includes(marker)));
}

export function decodeUrl(url: string): string {
  try {
    return decodeURIComponent(url.replace(/\+/g, " "));
  } catch {
    return url;
  }
}

// ---------------------------------------------------------------- identifiers

export type IdKind = "integer" | "uuid" | "hex" | "name";
export interface Identifier {
  where: "path" | "query" | "header";
  /** The parameter or header name, or the position in the path. */
  at: string;
  value: string;
  kind: IdKind;
}
export interface ReadRequest {
  url: string;
  headers: Record<string, string>;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const kindOf = (value: string): IdKind => (/^\d+$/.test(value) ? "integer" : UUID.test(value) ? "uuid" : /^[0-9a-f]{16,}$/i.test(value) ? "hex" : "name");
const looksLikeId = (value: string) => routeTemplate(`/${encodeURIComponent(value)}`) === "/{id}";
const ID_NAME = /(^id$|[a-z]Id$|[_-]id$|uuid|guid)/;
/** A header that names an account or a record, as single-page apps send. */
export const ID_HEADER = /^x-.*(id|user|account|tenant|org|customer|workspace|team)$/i;

const segmentsOf = (pathname: string) => pathname.split("/").filter(Boolean);

/**
 * Where a request names a record. `names` are values known to name one though they read as a word (a
 * username, a slug); `source` says which segments the app itself treats as a parameter.
 */
export function identifiers(request: ReadRequest, names: ReadonlySet<string>, source: SourceRoute[] = []): Identifier[] {
  const parsed = new URL(request.url);
  const found: Identifier[] = [];
  const route = source.some((s) => s.template === parsed.pathname) ? undefined : source.find((s) => s.template.includes("{") && matchesTemplate(s.template, parsed.pathname + parsed.search));
  const wanted = segmentsOf(route?.template.split("?")[0] ?? "");
  segmentsOf(parsed.pathname).forEach((segment, i) => {
    const value = decodeUrl(segment);
    if (looksLikeId(value) || names.has(value) || wanted[i]?.startsWith("{")) found.push({ where: "path", at: String(i), value, kind: kindOf(value) });
  });
  for (const [name, value] of parsed.searchParams) if (value && (ID_NAME.test(name) || looksLikeId(value) || names.has(value))) found.push({ where: "query", at: name, value, kind: kindOf(value) });
  for (const [name, value] of Object.entries(request.headers)) if (value && ID_HEADER.test(name)) found.push({ where: "header", at: name.toLowerCase(), value, kind: kindOf(value) });
  return found;
}

/**
 * Two accounts' own records, at addresses that differ in exactly one place: that place names the
 * record, however much its value reads as a word. Returns the two values, or null.
 */
export function namedApart(a: string, b: string): [string, string] | null {
  const [x, y] = [new URL(a), new URL(b)];
  const [p, q] = [segmentsOf(x.pathname).map(decodeUrl), segmentsOf(y.pathname).map(decodeUrl)];
  const keys = [...new Set([...x.searchParams.keys(), ...y.searchParams.keys()])];
  if (p.length !== q.length || keys.some((key) => !x.searchParams.has(key) || !y.searchParams.has(key))) return null;
  const pairs = [...p.map((segment, i) => [segment, q[i] ?? ""]), ...keys.map((key) => [x.searchParams.get(key) ?? "", y.searchParams.get(key) ?? ""])] as [string, string][];
  const different = pairs.filter(([one, other]) => one !== other);
  return different.length === 1 ? (different[0] ?? null) : null;
}

/** `/orders/{id}?doc={id}`: what a row of the table stands for. */
export function routeOf(url: string, ids: Identifier[]): string {
  const inPath = new Set(ids.filter((id) => id.where === "path").map((id) => id.at));
  const path = segmentsOf(new URL(url).pathname).map((segment, i) => (inPath.has(String(i)) ? "{id}" : segment)).join("/");
  const named = routeParam(url);
  const query = [...(named ? [named] : []), ...[...new Set(ids.filter((id) => id.where === "query").map((id) => `${id.at}={id}`))].sort()].join("&");
  return `/${path}${query ? `?${query}` : ""}`;
}

const NO_SUCH: Record<IdKind, (value: string) => string> = {
  integer: () => "2147480017",
  uuid: () => "ffffffff-ffff-4fff-bfff-fffffffffff0",
  hex: (value) => "f".repeat(value.length),
  name: () => "qaphela-no-such-record",
};

/** What kind of record a route is about: `/api/v1/invoices/{id}` and `/api/v2/invoices/{id}` are both about invoices. */
export function collectionOf(route: string): string {
  const parts = (route.split("?")[0] ?? "").replace(/\.json$/, "").split("/").filter(Boolean);
  return parts[parts.lastIndexOf("{id}") - 1] ?? parts.at(-1) ?? "";
}

/** Whether a text holds an identifier as a whole, not as a part of a longer one. */
export function holdsId(body: string, value: string): boolean {
  return value !== "" && new RegExp(`(?<![0-9a-z-])${value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![0-9a-z-])`, "i").test(body);
}

/** The same request for a record that does not exist. With no identifier in it: an address beside it that does not exist. */
export function missingRequest(request: ReadRequest, ids: Identifier[]): ReadRequest {
  const parsed = new URL(request.url);
  const segments = segmentsOf(parsed.pathname);
  const last = ids.at(-1);
  if (!last) {
    segments.splice(Math.max(0, segments.length - 1), 1, NO_SUCH.name(""));
    parsed.pathname = `/${segments.join("/")}`;
    return { url: parsed.toString(), headers: request.headers };
  }
  const value = NO_SUCH[last.kind](last.value);
  if (last.where === "header") return { url: request.url, headers: Object.fromEntries(Object.entries(request.headers).map(([name, v]) => [name, name.toLowerCase() === last.at ? value : v])) };
  if (last.where === "query") parsed.searchParams.set(last.at, value);
  else {
    segments[Number(last.at)] = value;
    parsed.pathname = `/${segments.join("/")}`;
  }
  return { url: parsed.toString(), headers: request.headers };
}

/** Ids in the JSON objects that hold one of the owner's markers. Other ids in the answer may be somebody else's, and are left alone. */
export function ownIds(body: string, markers: string[]): string[] {
  const found = new Set<string>();
  const walk = (value: unknown): void => {
    if (value === null || typeof value !== "object") return;
    if (Array.isArray(value)) {
      value.forEach(walk);
      return;
    }
    const entries = Object.entries(value);
    if (entries.some(([, v]) => typeof v === "string" && markers.some((marker) => v.includes(marker)))) {
      for (const [name, v] of entries) if (/^(_?id|uuid|guid|slug|number|reference)$/i.test(name) && (typeof v === "number" || typeof v === "string") && /^[\w.-]{1,80}$/.test(String(v))) found.add(String(v));
    }
    entries.forEach(([, v]) => walk(v));
  };
  walk(parseJson(body));
  return [...found];
}

/** The same record by another road: the API version before and after, another format, with and without the last slash. */
export function variantsOf(url: string): string[] {
  const out = new Set<string>();
  const change = (edit: (path: string) => string) => {
    const next = new URL(url);
    next.pathname = edit(next.pathname);
    if (next.toString() !== url) out.add(next.toString());
  };
  const version = /\/v(\d{1,2})(?=\/)/.exec(new URL(url).pathname)?.[1];
  if (version) for (const other of [Number(version) - 1, Number(version) + 1]) if (other >= 1) change((path) => path.replace(/\/v\d{1,2}(?=\/)/, `/v${other}`));
  change((path) => (path.endsWith(".json") ? path.slice(0, -5) : `${path.replace(/\/$/, "")}.json`));
  change((path) => (path.endsWith("/") ? path.slice(0, -1) : `${path}/`));
  return [...out];
}

// ---------------------------------------------------------------- comparing answers

/** Runs of letters. One that has a digit in it is an id, a date or a nonce, and says nothing. */
const words = (body: string) => new Set((body.replace(/<script\b[\s\S]*?<\/script>/gi, " ").toLowerCase().match(/[\p{L}\p{N}_]{2,}/gu) ?? []).filter((word) => !/\p{N}/u.test(word)));

/** How much of the wording two answers share, 0 to 1. Numbers are ignored: a date or a counter is not a difference. */
export function similarity(a: string, b: string): number {
  const [x, y] = [words(a), words(b)];
  if (x.size === 0 && y.size === 0) return a.trim() === b.trim() ? 1 : 0;
  const shared = [...x].filter((word) => y.has(word)).length;
  return shared / (x.size + y.size - shared);
}

export const asksForPassword = (body: string) => /<input\b[^>]*type\s*=\s*["']?password/i.test(body);

// ---------------------------------------------------------------- evidence

const FIELD = /^[A-Za-z_$][\w$-]{0,40}$/;

/** An answer with every value but the marker masked, and the fields that held the marker. Other people's data is not kept (Rule 9). */
export function maskedBody(body: string, markers: string[]): { text: string; fields: string[] } {
  const parsed = parseJson(body);
  if (parsed === undefined) return { text: markersIn(body, markers).map((marker) => `**** ${marker} ****`).join("\n"), fields: [] };
  const fields = new Set<string>();
  const holds = (value: unknown) => strings(value).some((text) => markers.some((marker) => text.includes(marker)));
  const walk = (value: unknown, path: string, depth: number): unknown => {
    if (typeof value === "string") {
      const marker = markers.find((m) => value.includes(m));
      if (!marker) return "****";
      fields.add(path || "(the whole answer)");
      return value === marker ? marker : `**** ${marker} ****`;
    }
    if (value === null || typeof value !== "object") return "****";
    if (Array.isArray(value)) {
      const shown = value.filter(holds).slice(0, 2).map((item) => walk(item, `${path}[]`, depth + 1));
      return value.length > shown.length ? [...shown, `(${value.length - shown.length} more, not kept)`] : shown;
    }
    return Object.fromEntries(
      Object.entries(value)
        .slice(0, 40)
        .map(([name, v]) => {
          const field = FIELD.test(name) ? name : "****";
          return [field, holds(v) || depth < 4 ? walk(v, path ? `${path}.${field}` : field, depth + 1) : "****"];
        }),
    );
  };
  return { text: (JSON.stringify(walk(parsed, "", 0), null, 2) ?? "").slice(0, 4000), fields: [...fields] };
}

// ---------------------------------------------------------------- ownership without a private text

/**
 * A field name that holds the identifier of a record: `id`, `orderId`, `order_id`, `uuid`, `slug`,
 * `reference`. A word that only ends in the letters, as `paid`, `valid` or `void` do, is not one.
 */
const isIdField = (name: string) => /^(id|uuid|guid|slug|number|reference|ref)$/i.test(name) || /([a-z0-9]I[dD]|[_-](id|ID))$/.test(name);

/**
 * The record identifiers a list or collection answer names, however it is shaped: values of id-like
 * fields that read as an identifier. Readable names are kept only from a `slug`, `ref` or `reference`
 * field, where a word really is the key. No other value is kept: this is for deciding whose records an
 * answer lists, not for storing them.
 */
export function listedIds(body: string): { value: string; kind: IdKind }[] {
  const out = new Map<string, IdKind>();
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) {
      value.forEach(walk);
      return;
    }
    if (value === null || typeof value !== "object") return;
    for (const [name, v] of Object.entries(value)) {
      if ((typeof v === "string" || typeof v === "number") && isIdField(name)) {
        const text = String(v);
        const kind = kindOf(text);
        if (/^[\w.-]{1,80}$/.test(text) && (kind !== "name" || /slug|ref/i.test(name))) out.set(text, kind);
      }
      walk(v);
    }
  };
  walk(parseJson(body));
  return [...out].map(([value, kind]) => ({ value, kind }));
}

/**
 * The shape of an answer with every value taken out: the field names and the structure, and no customer
 * data at all. For comparing records that carry no private text, and for the evidence of such a finding
 * (Rule 9). A non-JSON answer keeps only a note of its size, never its text.
 */
export function shapeOf(body: string): { text: string; fields: string[] } {
  const parsed = parseJson(body);
  if (parsed === undefined) return { text: `(a ${body.length}-character response of a shape that cannot be read as fields. No value was kept.)`, fields: [] };
  const fields = new Set<string>();
  const walk = (value: unknown, path: string, depth: number): unknown => {
    if (typeof value === "string") return "****";
    if (typeof value === "number") return 0;
    // Yes or no is a value of the record too, so it is not kept either.
    if (typeof value === "boolean") return "(yes or no)";
    if (value === null || typeof value !== "object") return null;
    if (Array.isArray(value)) {
      const shown = value.slice(0, 2).map((item) => walk(item, `${path}[]`, depth + 1));
      return value.length > shown.length ? [...shown, `(${value.length - shown.length} more, not kept)`] : shown;
    }
    return Object.fromEntries(
      Object.entries(value)
        .slice(0, 40)
        .map(([name, v]) => {
          const field = FIELD.test(name) ? name : "****";
          const here = path ? `${path}.${field}` : field;
          if (field !== "****") fields.add(here);
          return [field, depth < 6 ? walk(v, here, depth + 1) : "****"];
        }),
    );
  };
  const text = JSON.stringify(walk(parsed, "", 0), null, 2) ?? "";
  return { text: text.slice(0, 4000), fields: [...fields].slice(0, 40) };
}

/** The field names of a JSON answer, for comparing two records' shapes. Empty for an answer that is not JSON. */
export function fieldSet(body: string): string[] {
  return shapeOf(body).fields;
}

/** How much of the shape (the field names) two JSON answers share, 0 to 1. For answers that are not JSON, nothing. */
export function shapeOverlap(a: string, b: string): number {
  const [x, y] = [new Set(fieldSet(a)), new Set(fieldSet(b))];
  if (x.size === 0 || y.size === 0) return 0;
  const shared = [...x].filter((field) => y.has(field)).length;
  return shared / (x.size + y.size - shared);
}

/**
 * Do two answers look like the same kind of record? By their field names when both are JSON, and by
 * their wording otherwise. It says the shapes match, never that the values are equal: no value is read.
 */
export function recordsLookAlike(a: string, b: string): boolean {
  const byFields = shapeOverlap(a, b);
  if (byFields > 0) return byFields >= 0.8;
  return similarity(a, b) >= 0.9;
}
