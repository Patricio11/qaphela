/**
 * A request can name its method, its path and its site twice: on the request line, and again in a
 * header, the query or the body that a framework or a reverse proxy believes instead. Checking only
 * the request line would let a POST be a DELETE, and a page in scope be one outside it.
 *
 * This is the one place that knows those second names. Whatever they ask for is held to the same rules
 * as the request itself. It knows them in three ways (routing-names.ts): by a list, by the shape of a
 * name or value that is not on the list, and by the names a person entered for this target. A header
 * that fits none of these passes as it came: an application's own headers are none of the proxy's business.
 *
 * It also reads calls wrapped in another call (GraphQL, batch endpoints), and what a request claims
 * about the client's address and the connection.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import net from "node:net";
import { CLIENT_HEADERS, DESCRIBES, fieldName, headerName, kindOf, METHOD_FIELD_LIKE, METHOD_FIELDS, METHOD_HEADERS, SCHEME_HEADERS, TLS_FLAGS } from "./routing-names.ts";

/** How the caller judges what a second name asks for: as it judges the request line. */
export interface RouteRules {
  /** Only for a change that the canary ledger has compared letter by letter with a confirmed recipe: its one GraphQL document may be a mutation. */
  judgedMutation?: boolean;
  method: (method: string) => boolean;
  /** A host, with or without a port. */
  host: (host: string) => boolean;
  /** Path and query. Returns why it is refused, or null. */
  path: (path: string) => string | null;
  /** How the target is really reached. Absent: not checked. */
  scheme?: "http" | "https";
  port?: number;
  /** Names of headers and fields that a person said decide where a request goes in this application. */
  own?: string[];
  /** One of our own checks, sent with a cache key of its own. It may claim another scheme. */
  probe?: boolean;
}

/** `reason` names the header or the field. `detail` is what it asked for: for the log, not for the tool. */
export interface RouteRefusal {
  reason: string;
  detail: string;
}

const clip = (text: string) => text.replace(/[^\x20-\x7e]/g, "?").slice(0, 120);

const WRITES = new Set(["POST", "PUT", "PATCH", "DELETE", "MOVE", "COPY", "MKCOL", "PROPPATCH", "LINK", "UNLINK", "PURGE", "LOCK", "UNLOCK", "CONNECT", "TRACE"]);

/**
 * A value that is a method's name, or has one that writes in it, must be allowed. Anything else names
 * no method, so it overrides nothing: a check for an old ThinkPHP flaw sends `_method=__construct`.
 */
function methodRefused(value: string, rules: RouteRules): boolean {
  const named = value.trim();
  if (/^[a-z-]+$/i.test(named)) return !rules.method(named);
  return (named.match(/[a-z]+/gi) ?? []).some((word) => WRITES.has(word.toUpperCase()) && !rules.method(word));
}

const HTTP_METHODS = new Set(["GET", "HEAD", "OPTIONS", ...WRITES]);

/** The same for a name that is only shaped like a method's. `X-AjaxPro-Method: GetStore` calls a function, so only an HTTP method counts. */
const namesRefusedMethod = (value: string, rules: RouteRules) => (value.match(/[a-z]+/gi) ?? []).some((word) => HTTP_METHODS.has(word.toUpperCase()) && !rules.method(word));

/** Addresses that are nobody's: this computer, private networks, and the ones kept for examples. */
const NOBODY = new net.BlockList();
for (const [address, bits] of [["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 3]] as const) NOBODY.addSubnet(address, bits, "ipv4");
for (const [address, bits] of [["::", 127], ["fc00::", 7], ["fe80::", 10], ["2001:db8::", 32], ["ff00::", 8]] as const) NOBODY.addSubnet(address, bits, "ipv6");

/** An address in a client header that belongs to somebody else. Their address could end up in a log, or on a block list, for what a scan did. */
function strangerIn(value: string, rules: RouteRules): string | null {
  for (const part of value.split(/[,;]/)) {
    const bare = part.trim().replace(/^for\s*=\s*/i, "").replace(/["']/g, "").replace(/^\[([^\]]*)\].*$/, "$1");
    if (net.isIPv6(bare) && !/^::ffff:/i.test(bare)) {
      if (!NOBODY.check(bare, "ipv6") && !rules.host(`[${bare}]`)) return bare;
      continue;
    }
    for (const [address] of bare.slice(0, 2000).matchAll(/(?<![\w.])\d{1,3}(?:\.\d{1,3}){3}(?![\w.])/g)) if (net.isIPv4(address) && !NOBODY.check(address, "ipv4") && !rules.host(address)) return address;
  }
  return null;
}

/** A path header as an address: its host when it names one, and its path as it was written, not tidied up. */
function readPath(value: string): { host: string | null; path: string } {
  const full = /^(?:[a-z][a-z0-9+.-]*:)?[\\/]{2}([^\\/?#]*)(.*)$/i.exec(value);
  const path = (full ? full[2] : value) ?? "";
  return { host: full ? (full[1] ?? "") : null, path: /^[\\/]/.test(path) ? path : `/${path}` };
}

/** Several copies of a header arrive joined by a comma. A server may take any of them, so each is judged, and so is the whole. */
const copies = (value: string) => [...new Set([value, ...value.split(/,\s+|,(?=[\\/]|[a-z][a-z0-9+.-]*:)/i)])].map((part) => part.trim()).filter((part) => part !== "");

/** The hosts in a `Forwarded` header (RFC 7239): `for=1.2.3.4;host="example.com:80", host=other`. */
const forwardedHosts = (value: string) =>
  [...value.matchAll(/(?:^|[;,\s])host\s*=\s*("(?:[^"\\]|\\.){0,500}"?|[^;,\s]*)/gi)].map((match) => (match[1] ?? "").replace(/^"|"$/g, "").replace(/\\(.)/g, "$1"));

/** What a header claims about the client and its connection. */
function claimRefusal(name: string, value: string, rules: RouteRules): RouteRefusal | null {
  if (CLIENT_HEADERS.has(name) || name === "forwarded") {
    const stranger = strangerIn(name === "forwarded" ? value.split(/[,;]/).filter((part) => /^\s*for\s*=/i.test(part)).join(",") : value, rules);
    if (stranger) return { reason: `${name} gives an address that can be somebody else's`, detail: clip(stranger) };
  }
  if (rules.scheme === undefined || rules.probe) return null;
  const schemes = SCHEME_HEADERS.has(name)
    ? value.split(",")
    : TLS_FLAGS.has(name)
      ? [/^\s*on\s*$/i.test(value) ? "https" : "http"]
      : name === "forwarded"
        ? [...value.matchAll(/(?:^|[;,\s])proto\s*=\s*"?([^";,\s]*)/gi)].map((match) => match[1] ?? "")
        : [];
  const wrong = schemes.map((scheme) => scheme.trim().toLowerCase()).find((scheme) => scheme !== "" && scheme !== rules.scheme);
  if (wrong !== undefined) return { reason: `${name} claims another kind of connection`, detail: clip(wrong) };
  if (name === "x-forwarded-port" && value.split(",").some((port) => Number(port) !== rules.port)) return { reason: `${name} claims another port`, detail: clip(value) };
  return null;
}

/** A header or field a person named for this target. It may ask for a method, a path or a site, so it is read as whichever its value looks like. */
function ownRefusal(given: string, value: string, rules: RouteRules): RouteRefusal | null {
  const name = fieldName(given);
  if (!rules.own?.some((own) => fieldName(own) === name) || value.trim() === "") return null;
  const said = value.trim();
  const bad = { reason: `${clip(name)}, which this target's settings name, asks for something else`, detail: clip(said) };
  if (/^[a-z]+$/i.test(said) && HTTP_METHODS.has(said.toUpperCase())) return rules.method(said) ? null : bad;
  return /[\\/]/.test(said) ? (copies(said).some((part) => addressRefused(part, rules)) ? bad : null) : said.split(",").every((host) => rules.host(host.trim())) ? null : bad;
}

/** Why an address inside a request is refused, or null. */
function addressRefused(value: string, rules: RouteRules): string | null {
  const { host, path } = readPath(value);
  if (host !== null && !rules.host(host)) return "another site";
  const refused = rules.path(path);
  return refused === null ? null : `another path, ${refused}`;
}

/** The first header that asks for something the request itself may not, or null. */
export function headerRefusal(headers: Record<string, unknown>, rules: RouteRules): RouteRefusal | null {
  for (const [raw, given] of Object.entries(headers)) {
    const name = headerName(raw);
    if (given === undefined) continue;
    const value = (Array.isArray(given) ? given : [given]).map(String).join(", ");
    const own = ownRefusal(raw, value, rules);
    if (own) return own;
    const claim = claimRefusal(name, value, rules);
    if (claim) return claim;
    const kind = name === "forwarded" ? "host" : kindOf(name);
    // Whatever it is called, a header that says DELETE and nothing else is not read as small talk.
    if (kind === null) {
      if (!DESCRIBES.has(name) && WRITES.has(value.trim().toUpperCase()) && !rules.method(value.trim())) return { reason: `${name} asks for another method`, detail: clip(value.trim()) };
      continue;
    }
    if (kind === "method") {
      const bad = value.split(",").find((method) => (METHOD_HEADERS.has(name) ? methodRefused : namesRefusedMethod)(method, rules));
      if (bad !== undefined) return { reason: `${name} asks for another method`, detail: clip(bad.trim()) };
    } else if (kind === "path") {
      for (const part of copies(value)) {
        const { host, path } = readPath(part);
        if (host !== null && !rules.host(host)) return { reason: `${name} names another site`, detail: clip(host) };
        const refused = rules.path(path);
        if (refused !== null) return { reason: `${name} names another path, ${refused}`, detail: clip(path.split("?")[0] ?? "") };
      }
    } else {
      const hosts = name === "forwarded" ? forwardedHosts(value) : value.split(",");
      const bad = hosts.map((host) => host.trim()).find((host) => host !== "" && !rules.host(host));
      if (bad !== undefined) return { reason: `${name} names another site`, detail: clip(bad) };
    }
  }
  return null;
}

/** Percent escapes one by one, so one that is malformed does not hide the rest. */
const unescape = (text: string) => text.replace(/\+/g, " ").replace(/%([0-9a-f]{2})/gi, (_whole, hex: string) => String.fromCharCode(parseInt(hex, 16)));

function pairs(text: string): [string, string][] {
  return text.split(/[&;\r\n]/).map((pair) => {
    const eq = pair.indexOf("=");
    return eq < 0 ? [unescape(pair), ""] : [unescape(pair.slice(0, eq)), unescape(pair.slice(eq + 1))];
  });
}

function fieldRefusal(fields: [string, string][], where: string, rules: RouteRules): RouteRefusal | null {
  for (const [given, value] of fields) {
    const own = ownRefusal(given, value, rules);
    if (own) return own;
    const name = fieldName(given);
    if (METHOD_FIELDS.has(name) ? methodRefused(value, rules) : METHOD_FIELD_LIKE.test(name) && namesRefusedMethod(value, rules)) return { reason: `${clip(name)} in the ${where} asks for another method`, detail: clip(value.trim()) };
  }
  return null;
}

/**
 * True when a GraphQL text holds a mutation: an operation that writes, whatever method carries it.
 * Strings and comments are taken out first, and only a word outside every brace is an operation.
 */
export function graphqlWrites(text: string): boolean {
  if (!text.includes("mutation")) return false;
  let depth = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (c === "#") {
      while (i < text.length && text[i] !== "\n" && text[i] !== "\r") i++;
    } else if (c === '"') {
      const block = text.startsWith('"""', i);
      for (i += block ? 3 : 1; i < text.length; i++) {
        if (text[i] === "\\") i++;
        else if (block ? text.startsWith('"""', i) : text[i] === '"' || text[i] === "\n") break;
      }
      if (block) i += 2;
    } else if (c === "{" || c === "(") depth++;
    else if (c === "}" || c === ")") depth = Math.max(0, depth - 1);
    else if (depth === 0 && c === "m" && text.startsWith("mutation", i) && !/[\w$@]/.test(text[i - 1] ?? "")) {
      OPERATION.lastIndex = i + 8;
      if (OPERATION.test(text)) return true;
    }
  }
  return false;
}
/** After the word: an optional name, then what only an operation has. Commas and comments count as space in GraphQL. */
const OPERATION = /(?:[\s,\ufeff]|#[^\r\n]*[\r\n])*(?:(?<![\w])[A-Za-z_]\w{0,200}(?:[\s,\ufeff]|#[^\r\n]*[\r\n])*)?[{(@]/y;

const CALL_METHOD = /^(http_?)?(method|verb)$|^type$/;
const CALL_ADDRESS = /^(relative_?)?(url|uri|path)$|^(endpoint|href)$/;
const CALL_LIST = /^(sub_?)?(requests|batch|calls)$/;
const REQUEST_LINE = /^[ \t]{0,8}([A-Z]{3,10})[ \t]{1,8}(\S{1,2000})[ \t]{1,8}HTTP\/\d/;

/**
 * Calls inside a call. A batch endpoint takes a list of requests and makes them all, and a GraphQL
 * endpoint takes a whole program. What is inside is held to the same rules as what carries it.
 */
function callRefusal(text: string, fields: [string, string][], where: string, rules: RouteRules): RouteRefusal | null {
  // JSON in a form field, and JSON written as text inside JSON.
  let nested = fields;
  const all = [...fields];
  for (let level = 0; level < 3 && nested.length > 0; level++) {
    nested = nested.flatMap(([, value]) => (/^\s{0,100}[[{]/.test(value) ? jsonPairs(value) : []));
    // One by one: a body can hold more texts than a call can take arguments.
    for (const pair of nested) all.push(pair);
  }
  if (!rules.judgedMutation && (graphqlWrites(text) || all.some(([, value]) => graphqlWrites(value)))) return { reason: `a GraphQL mutation in the ${where} changes data`, detail: "mutation" };
  const named = all.map(([name, value]): [string, string] => [fieldName(name), value.trim()]);
  if (where === "body" && named.some(([name]) => name === "persistedquery" || name === "sha256hash") && !named.some(([name, value]) => name === "query" && value !== "")) {
    return { reason: "the body asks for a GraphQL operation by its number, so it cannot be checked", detail: "persistedQuery" };
  }

  const methods = named.filter(([name, value]) => CALL_METHOD.test(name) && HTTP_METHODS.has(value.toUpperCase()));
  const addresses = named.filter(([name, value]) => CALL_ADDRESS.test(name) && value !== "");
  const lists = named.some(([name]) => CALL_LIST.test(name));
  if (addresses.length > 0 && (methods.length > 0 || lists)) {
    const method = methods.find(([, value]) => !rules.method(value));
    if (method) return { reason: `a call inside the ${where} asks for another method`, detail: clip(method[1]) };
    for (const [, value] of addresses) {
      const refused = addressRefused(value, rules);
      if (refused) return { reason: `a call inside the ${where} names ${refused}`, detail: clip(value.split("?")[0] ?? "") };
    }
  }
  // multipart/mixed, as OData and Google APIs take it: whole requests, one after the other.
  if (text.includes(" HTTP/")) {
    for (const line of text.split(/\r\n|\r|\n/)) {
      const [, method = "", address = ""] = REQUEST_LINE.exec(line.slice(0, 2100)) ?? [];
      if (!HTTP_METHODS.has(method)) continue;
      if (!rules.method(method)) return { reason: `a call inside the ${where} asks for another method`, detail: method };
      const refused = addressRefused(address, rules);
      if (refused) return { reason: `a call inside the ${where} names ${refused}`, detail: clip(address.split("?")[0] ?? "") };
    }
  }
  return null;
}

/** A path with its query, for a method named in the query. */
export function queryRefusal(path: string, rules: RouteRules): RouteRefusal | null {
  const at = path.indexOf("?");
  if (at < 0) return null;
  const fields = pairs(path.slice(at + 1));
  return fieldRefusal(fields, "query", rules) ?? callRefusal("", fields, "query", rules);
}

/** Longer than any check sends. A body that cannot be read to its end cannot be checked, so it is not sent. */
export const BODY_LIMIT = 1024 * 1024;

// Bounded, so that no body can make this slow. A longer text is neither a field nor a method.
const JSON_PAIR = /"((?:[^"\\]|\\.){0,140})"\s*:\s*"((?:[^"\\]|\\.){0,140})"/g;
const PART_NAME = /\bname\s{0,20}=\s{0,20}(?:"([^"]{0,200})"|'([^']{0,200})'|([^;\s"']{1,200}))/gi;
const LONGEST_HEADER = 2000;

/** The fields of a multipart form: a name in a part's headers, an empty line, and the value. Line by line, so a long body costs no more than its length. */
function formParts(text: string): [string, string][] {
  const found: [string, string][] = [];
  let names: string[] = [];
  let value = false;
  for (const line of text.split(/\r\n|\r|\n/)) {
    if (value) {
      for (const name of names) found.push([name, line]);
      names = [];
      value = false;
    } else if (line === "") value = names.length > 0;
    else if (line.startsWith("--")) names = [];
    else if (names.length < 100) for (const match of line.slice(0, LONGEST_HEADER).matchAll(PART_NAME)) names.push(match[1] ?? match[2] ?? match[3] ?? "");
  }
  return found;
}

const ESCAPES: Record<string, string> = { n: "\n", r: "\r", t: "\t", b: "\b", f: "\f" };
const jsonText = (raw: string) => raw.replace(/\\(?:u([0-9a-f]{4})|([\s\S]))/gi, (_whole, hex?: string, one?: string) => (hex ? String.fromCharCode(parseInt(hex, 16)) : (ESCAPES[one ?? ""] ?? one ?? "")));

/**
 * Every name in a JSON text with the text it holds, and every text on its own. Read once from front to
 * back, at any depth and any length, also when a name is there twice or the JSON is not whole.
 */
function jsonPairs(text: string): [string, string][] {
  const found: [string, string][] = [];
  const space = (at: number) => {
    while (at < text.length && /\s/.test(text[at] ?? "")) at++;
    return at;
  };
  const read = (at: number): [string, number] => {
    let end = at + 1;
    while (end < text.length && text[end] !== '"') end += text[end] === "\\" ? 2 : 1;
    return [jsonText(text.slice(at + 1, end)), end + 1];
  };
  for (let i = text.indexOf('"'); i >= 0 && i < text.length; i = text.indexOf('"', i)) {
    const [first, after] = read(i);
    const colon = space(after);
    if (text[colon] !== ":") {
      found.push(["", first]);
      i = after;
      continue;
    }
    const start = space(colon + 1);
    if (text[start] !== '"') {
      found.push([first, ""]);
      i = colon + 1;
      continue;
    }
    const [value, end] = read(start);
    found.push([first, value]);
    i = end;
  }
  return found;
}

/**
 * A method named in a body. It is read as a form, as JSON and as a multipart form whatever its type
 * says, because the server decides how to read it and the type is only what the tool wrote.
 */
export function bodyRefusal(body: Buffer, encoding: string | undefined, rules: RouteRules): RouteRefusal | null {
  if (body.length === 0) return null;
  if (encoding !== undefined && !/^\s*(identity)?\s*$/i.test(encoding)) return { reason: "the body is compressed, so it cannot be checked", detail: clip(encoding) };
  // Without the zero bytes, UTF-16 reads like the rest.
  const text = body.toString("latin1").replace(/\0/g, "");
  const json = [...text.matchAll(JSON_PAIR)].map((match): [string, string] => [jsonText(match[1] ?? ""), jsonText(match[2] ?? "")]);
  const fields = [...pairs(text), ...json, ...formParts(text), ...jsonPairs(text)];
  return fieldRefusal(fields, "body", rules) ?? callRefusal(text, fields, "body", rules);
}
