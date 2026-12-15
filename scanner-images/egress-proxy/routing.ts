/**
 * A request can name its method, its path and its site twice: on the request line, and again in a
 * header, the query or the body that a framework or a reverse proxy believes instead. Checking only
 * the request line would let a POST be a DELETE, and a page in scope be one outside it.
 *
 * This is the one list of those second names. Whatever they ask for is held to the same rules as the
 * request itself. A header that is not listed here passes as it came: an application's own headers
 * are none of the proxy's business.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */

/** Say which method is really meant. The value has to be a method the profile sends. */
const METHOD_HEADERS = new Set(["x-http-method-override", "x-http-method", "x-method-override", "x-original-method", "x-forwarded-method"]);
/** Say which path is really meant, or what comes before it. The value has to be a path in scope that the signed-in guard would open. */
const PATH_HEADERS = new Set(["x-original-url", "x-rewrite-url", "x-original-uri", "x-rewrite-uri", "x-forwarded-uri", "x-forwarded-url", "x-forwarded-path", "x-forwarded-prefix", "x-override-url", "x-request-uri", "x-envoy-original-path", "x-proxy-path"]);
/** Say which site is really meant. The value has to be a registered host. */
const HOST_HEADERS = new Set(["x-forwarded-host", "x-host", "x-original-host", "x-forwarded-server", "x-http-host-override", "x-host-override"]);
/** The same in a form, a query or a JSON body. Compared after `fieldName`. */
const METHOD_FIELDS = new Set(["_method", "_httpmethod", "$httpmethod", "x_http_method_override", "x_http_method", "x_method_override"]);

/** CGI, WSGI and PHP read `X_Forwarded_Host` and `X-Forwarded-Host` as one header. */
const headerName = (name: string) => name.toLowerCase().replace(/_/g, "-");
/** PHP turns a space, a dot and an open bracket in a field's name into an underscore. */
const fieldName = (name: string) => name.trimStart().toLowerCase().replace(/[-.\s[]/g, "_");

/** True for a header that says where a request goes or what it does. No credential may travel in one. */
export function decidesRoute(name: string): boolean {
  const header = headerName(name);
  return header === "forwarded" || METHOD_HEADERS.has(header) || PATH_HEADERS.has(header) || HOST_HEADERS.has(header);
}

/** How the caller judges what a second name asks for: as it judges the request line. */
export interface RouteRules {
  method: (method: string) => boolean;
  /** A host, with or without a port. */
  host: (host: string) => boolean;
  /** Path and query. Returns why it is refused, or null. */
  path: (path: string) => string | null;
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

/** The first header that asks for something the request itself may not, or null. */
export function headerRefusal(headers: Record<string, unknown>, rules: RouteRules): RouteRefusal | null {
  for (const [raw, given] of Object.entries(headers)) {
    const name = headerName(raw);
    if (given === undefined || !decidesRoute(name)) continue;
    const value = (Array.isArray(given) ? given : [given]).map(String).join(", ");
    if (METHOD_HEADERS.has(name)) {
      const bad = value.split(",").find((method) => methodRefused(method, rules));
      if (bad !== undefined) return { reason: `${name} asks for another method`, detail: clip(bad.trim()) };
    } else if (PATH_HEADERS.has(name)) {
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
  const bad = fields.find(([name, value]) => METHOD_FIELDS.has(fieldName(name)) && methodRefused(value, rules));
  return bad ? { reason: `${fieldName(bad[0])} in the ${where} asks for another method`, detail: clip(bad[1].trim()) } : null;
}

/** A path with its query, for a method named in the query. */
export function queryRefusal(path: string, rules: RouteRules): RouteRefusal | null {
  const at = path.indexOf("?");
  return at < 0 ? null : fieldRefusal(pairs(path.slice(at + 1)), "query", rules);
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

const jsonText = (raw: string) => raw.replace(/\\u([0-9a-f]{4})/gi, (_whole, hex: string) => String.fromCharCode(parseInt(hex, 16)));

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
  return fieldRefusal([...pairs(text), ...json, ...formParts(text)], "body", rules);
}
