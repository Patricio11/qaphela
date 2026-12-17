import { withoutPort, withPort } from "./address";

/**
 * httpx (ProjectDiscovery): probes URLs and reports status, title, server, headers and detected
 * technology. This module only builds the command and parses the output. Running it, and deciding
 * which URLs are in scope, belongs to the orchestrator; turning results into observations belongs
 * to lib/engine/normalisers/httpx.ts.
 */

export interface HttpxOptions {
  urls: string[];
  /** The egress proxy. Omitted only by the self-test's isolation step, which must reach nothing. */
  proxyUrl?: string;
  timeoutSeconds?: number;
  /** Report only responses whose body matches this regular expression. */
  matchRegex?: string;
}

export function httpxCommand(options: HttpxOptions): string[] {
  const args = [
    "-json",
    "-silent",
    "-no-color",
    "-disable-update-check",
    "-status-code",
    "-title",
    "-web-server",
    "-tech-detect",
    "-include-response-header",
    // Follow a redirect only when it stays on the same host. The proxy refuses the rest anyway.
    "-follow-host-redirects",
    "-max-redirects",
    "5",
    "-timeout",
    String(options.timeoutSeconds ?? 5),
    "-retries",
    "0",
  ];
  if (options.proxyUrl) args.push("-http-proxy", options.proxyUrl);
  if (options.matchRegex) args.push("-match-regex", options.matchRegex);
  for (const url of options.urls) args.push("-u", withPort(url));
  return args;
}

export interface HttpxResult {
  /** The URL as it was given. */
  input: string;
  url: string;
  /** Where a same-host redirect chain ended, when there was one. */
  finalUrl: string | null;
  statusCode: number | null;
  title: string | null;
  webServer: string | null;
  technologies: string[];
  /** Response headers, lower-case names with hyphens (httpx reports them with underscores). */
  headers: Record<string, string>;
  failed: boolean;
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

function headersOf(value: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (value && typeof value === "object" && !Array.isArray(value)) {
    for (const [name, v] of Object.entries(value)) {
      if (typeof v === "string") out[name.toLowerCase().replace(/_/g, "-")] = v;
    }
  }
  return out;
}

/** Parse httpx's JSON lines. Lines that are not JSON objects are ignored, not fatal. */
export function parseHttpxOutput(stdout: string): HttpxResult[] {
  const results: HttpxResult[] = [];
  for (const line of stdout.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed.startsWith("{")) continue;
    let row: Record<string, unknown>;
    try {
      row = JSON.parse(trimmed) as Record<string, unknown>;
    } catch {
      continue;
    }
    const url = str(row.url);
    if (!url) continue;
    const finalUrl = str(row.final_url);
    results.push({
      input: withoutPort(str(row.input) ?? url),
      url: withoutPort(url),
      finalUrl: finalUrl && withoutPort(finalUrl),
      statusCode: typeof row.status_code === "number" ? row.status_code : null,
      title: str(row.title),
      webServer: str(row.webserver),
      technologies: Array.isArray(row.tech) ? row.tech.filter((t): t is string => typeof t === "string") : [],
      headers: headersOf(row.header),
      failed: row.failed === true,
    });
  }
  return results;
}
