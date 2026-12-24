import { asWritten, withoutPort, withPort } from "./address";

/**
 * katana (ProjectDiscovery): the crawler. It is run twice per scan: once as a plain HTTP crawler,
 * which is fast and reports status codes and forms, and once driving a headless browser, which
 * sees what a single-page app requests after its scripts run.
 *
 * It never fills in or submits a form (`-aff` is not used): submitting a form can create data on
 * the target, and the crawl must only read (Rule 7). Forms are reported, not sent.
 */

export interface KatanaOptions {
  url: string;
  /** More addresses to start from, beside `url`. */
  seeds?: string[];
  proxyUrl: string;
  headless: boolean;
  depth?: number;
  /** A hard stop on the crawl, in seconds. */
  durationSeconds?: number;
  /** Requests per second. */
  rateLimit?: number;
}

export function katanaCommand(options: KatanaOptions): string[] {
  const args = [
    // katana reads a comma in -u as a separator, so an address that holds one cannot be a seed.
    ...[options.url, ...(options.seeds ?? []).filter((seed) => !/[,\s]/.test(seed))].flatMap((url) => ["-u", withPort(url)]),
    "-proxy",
    options.proxyUrl,
    "-jsonl",
    "-silent",
    "-no-color",
    "-disable-update-check",
    "-depth",
    String(options.depth ?? 3),
    // Read endpoints out of JavaScript files.
    "-js-crawl",
    // robots.txt and sitemap.xml. katana asks for them under every starting address, so only when there is one.
    ...(options.seeds?.length ? [] : ["-known-files", "all"]),
    "-form-extraction",
    "-omit-body",
    "-omit-raw",
    // Stay on the registered host name. The proxy refuses anything else in any case.
    "-field-scope",
    "fqdn",
    "-rate-limit",
    String(options.rateLimit ?? 20),
    "-concurrency",
    "5",
    "-crawl-duration",
    `${options.durationSeconds ?? 120}s`,
    "-timeout",
    "10",
  ];
  if (options.headless) {
    args.push(
      "-headless",
      "-system-chrome",
      // The container is the sandbox: no root, no capabilities, read-only, no route out. Chrome's own
      // sandbox needs privileges the container does not have.
      "-no-sandbox",
      "-xhr-extraction",
      // Stop the browser's own background calls (updates, sync). The proxy refuses them regardless.
      "-headless-options",
      "disable-background-networking,disable-component-update,disable-sync,disable-default-apps,no-first-run,disable-domain-reliability",
    );
  }
  return args;
}

export interface KatanaForm {
  method: string;
  action: string;
  parameters: string[];
}

export interface KatanaResult {
  method: string;
  url: string;
  statusCode: number | null;
  /** The page the link was found on. */
  source: string | null;
  /** True when katana matched the URL in script or page text, rather than reading it from a link. */
  guessed: boolean;
  /** Response headers, lower-case names. */
  headers: Record<string, string>;
  forms: KatanaForm[];
  /** Requests the page made from script, seen by the headless browser. */
  xhr: { method: string; url: string }[];
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);
const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : {});

function headersOf(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, v] of Object.entries(obj(value))) {
    if (typeof v === "string") out[name.toLowerCase().replace(/_/g, "-")] = v;
  }
  return out;
}

const address = (value: unknown): string | null => {
  const text = str(value);
  const read = text && asWritten(text);
  return read && withoutPort(read);
};

/** Parse katana's JSON lines. Lines that are not JSON objects are ignored, not fatal. */
export function parseKatanaOutput(stdout: string): KatanaResult[] {
  const results: KatanaResult[] = [];
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let row: Record<string, unknown>;
    try {
      row = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }
    const request = obj(row.request);
    const response = obj(row.response);
    const url = address(request.endpoint);
    if (!url) continue;
    const forms: KatanaForm[] = [];
    for (const raw of Array.isArray(response.forms) ? response.forms : []) {
      const form = obj(raw);
      const action = address(form.action);
      if (!action) continue;
      forms.push({
        method: (str(form.method) ?? "GET").toUpperCase(),
        action,
        parameters: Array.isArray(form.parameters) ? form.parameters.filter((p): p is string => typeof p === "string") : [],
      });
    }
    const xhr: KatanaResult["xhr"] = [];
    for (const raw of Array.isArray(response.xhr_requests) ? response.xhr_requests : []) {
      const call = obj(raw);
      const endpoint = address(call.endpoint);
      if (endpoint) xhr.push({ method: (str(call.method) ?? "GET").toUpperCase(), url: endpoint });
    }
    results.push({
      method: (str(request.method) ?? "GET").toUpperCase(),
      url,
      statusCode: typeof response.status_code === "number" ? response.status_code : null,
      source: address(request.source),
      guessed: request.attribute === "regex" || request.attribute === "text",
      headers: headersOf(response.headers),
      forms,
      xhr,
    });
  }
  return results;
}
