/**
 * httpx (ProjectDiscovery): probes URLs and reports status, title, server and detected technology.
 * This module only builds the command and parses the output. Running it, and deciding which URLs
 * are in scope, belongs to the orchestrator.
 */

export interface HttpxOptions {
  urls: string[];
  /** The egress proxy. Omitted only by the self-test's isolation step, which must reach nothing. */
  proxyUrl?: string;
  timeoutSeconds?: number;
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
    "-timeout",
    String(options.timeoutSeconds ?? 5),
    "-retries",
    "0",
  ];
  if (options.proxyUrl) args.push("-http-proxy", options.proxyUrl);
  for (const url of options.urls) args.push("-u", url);
  return args;
}

export interface HttpxResult {
  /** The URL as it was given. */
  input: string;
  url: string;
  statusCode: number | null;
  title: string | null;
  webServer: string | null;
  technologies: string[];
  failed: boolean;
}

const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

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
    results.push({
      input: str(row.input) ?? url,
      url,
      statusCode: typeof row.status_code === "number" ? row.status_code : null,
      title: str(row.title),
      webServer: str(row.webserver),
      technologies: Array.isArray(row.tech) ? row.tech.filter((t): t is string => typeof t === "string") : [],
      failed: row.failed === true,
    });
  }
  return results;
}
