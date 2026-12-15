import { inScope, type Scope } from "@/lib/scope";
import { cleanBody, cleanRequestHeaders, cleanResponseHeaders, cleanUrl, MAX_BODY } from "./clean";

/**
 * Reads traffic a person recorded in their own browser (HAR) or in Burp (XML), and keeps what a
 * scan of this target may use. Pure: text in, rows out.
 *
 * What is kept is the shape of each request. Credentials are removed, an address outside the scope
 * is dropped, and the response body is never kept: the recording was made as a real session, and
 * what that session could read is not Qaphela's to store.
 */

export const MAX_IMPORT_BYTES = 30 * 1024 * 1024;
export const MAX_IMPORT_REQUESTS = 1000;
export const MAX_IMPORTS = 5;

export class ImportError extends Error {}

interface RawRequest {
  method: string;
  url: string;
  headers: [string, string][];
  body: string | null;
  status: number | null;
  responseType: string | null;
}

export interface ImportedRequest {
  method: string;
  url: string;
  requestHeaders: Record<string, string>;
  requestBody: string | null;
  status: number | null;
  responseHeaders: Record<string, string | string[]>;
}

export interface ImportResult {
  format: "har" | "burp";
  kept: ImportedRequest[];
  offScope: number;
  duplicates: number;
  /** Entries that could not be read as a request. */
  unreadable: number;
  /** True when the file held more different requests than are kept. */
  truncated: boolean;
}

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});
const str = (v: unknown) => (typeof v === "string" ? v : "");
const statusOf = (v: unknown) => (Number.isInteger(Number(v)) && Number(v) >= 100 && Number(v) < 600 ? Number(v) : null);

function readHar(text: string): (RawRequest | null)[] {
  let root: unknown;
  try {
    root = JSON.parse(text);
  } catch {
    throw new ImportError("This is not a HAR file: it is not valid JSON.");
  }
  const entries = obj(obj(root).log).entries;
  if (!Array.isArray(entries)) throw new ImportError("This is JSON, but not a HAR file: it has no list of entries.");
  return entries.map((entry) => {
    const request = obj(obj(entry).request);
    const response = obj(obj(entry).response);
    if (!str(request.url) || !str(request.method)) return null;
    const headers = (Array.isArray(request.headers) ? request.headers : []).map((h): [string, string] => [str(obj(h).name), str(obj(h).value)]).filter(([name]) => name);
    return { method: str(request.method), url: str(request.url), headers, body: str(obj(request.postData).text) || null, status: statusOf(response.status), responseType: str(obj(response.content).mimeType) || null };
  });
}

/** The text of one element of a Burp item, with its CDATA wrapper and base64 taken off. Burp's own format is flat, so no XML parser is needed. */
function element(item: string, name: string): string {
  const open = item.indexOf(`<${name}`);
  const start = open < 0 ? -1 : item.indexOf(">", open) + 1;
  if (start <= 0) return "";
  const attributes = item.slice(open, start);
  let value = item.slice(start, item.indexOf(`</${name}>`, start) < 0 ? undefined : item.indexOf(`</${name}>`, start));
  const cdata = /^\s*<!\[CDATA\[([\s\S]*)\]\]>\s*$/.exec(value);
  if (cdata) value = cdata[1] ?? "";
  else value = value.replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&quot;/g, '"').replace(/&apos;/g, "'").replace(/&amp;/g, "&");
  return /base64="true"/.test(attributes) ? Buffer.from(value, "base64").toString("utf8") : value;
}

function readBurp(text: string): (RawRequest | null)[] {
  const items = text.split(/<item>/).slice(1);
  if (!/<items\b/.test(text.slice(0, 20_000)) || items.length === 0) throw new ImportError("This is XML, but not a list of items saved from Burp.");
  return items.map((item) => {
    const raw = element(item, "request");
    const url = element(item, "url");
    if (!raw || !url) return null;
    const split = /\r?\n\r?\n/.exec(raw);
    const head = split ? raw.slice(0, split.index) : raw;
    const body = split ? raw.slice(split.index + split[0].length) : "";
    const [line = "", ...lines] = head.split(/\r?\n/);
    const headers = lines.flatMap((l): [string, string][] => {
      const colon = l.indexOf(":", 1);
      return colon > 0 ? [[l.slice(0, colon).trim(), l.slice(colon + 1).trim()]] : [];
    });
    const responseType = /^content-type:\s*(.+)$/im.exec(element(item, "response").split(/\r?\n\r?\n/)[0] ?? "")?.[1] ?? null;
    return { method: line.split(" ")[0] ?? "", url, headers, body: body || null, status: statusOf(element(item, "status")), responseType };
  });
}

const textual = (type: string) => type === "" || /json|xml|text|urlencoded|graphql|javascript/i.test(type);

export function readTraffic(text: string, scope: Scope): ImportResult {
  const trimmed = text.replace(/^\uFEFF/, "").trimStart();
  const format = trimmed.startsWith("{") ? "har" : trimmed.startsWith("<") ? "burp" : null;
  if (!format) throw new ImportError("This is neither a HAR file nor items saved from Burp.");
  const raw = format === "har" ? readHar(trimmed) : readBurp(trimmed);

  const result: ImportResult = { format, kept: [], offScope: 0, duplicates: 0, unreadable: 0, truncated: false };
  const seen = new Set<string>();
  for (const item of raw) {
    const method = item?.method.toUpperCase() ?? "";
    if (!item || !/^[A-Z]{3,10}$/.test(method) || !URL.canParse(item.url) || item.url.length > 4000) {
      result.unreadable++;
      continue;
    }
    if (!inScope(scope, item.url).allowed) {
      result.offScope++;
      continue;
    }
    const url = new URL(cleanUrl(item.url));
    // The same identity the recorder uses: one per method, path and set of parameter names.
    const key = `${method} ${url.origin}${url.pathname}?${[...new Set(url.searchParams.keys())].sort().join("&")}`;
    if (seen.has(key)) {
      result.duplicates++;
      continue;
    }
    if (result.kept.length >= MAX_IMPORT_REQUESTS) {
      result.truncated = true;
      continue;
    }
    seen.add(key);
    const type = item.headers.find(([name]) => name.toLowerCase() === "content-type")?.[1] ?? "";
    result.kept.push({
      method,
      url: url.toString(),
      requestHeaders: cleanRequestHeaders(Object.fromEntries(item.headers)),
      requestBody: item.body && textual(type) ? cleanBody(item.body.slice(0, MAX_BODY), type) : null,
      status: item.status,
      responseHeaders: item.responseType ? cleanResponseHeaders({ "content-type": item.responseType }) : {},
    });
  }
  return result;
}
