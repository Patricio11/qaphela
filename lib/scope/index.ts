/**
 * The scope policy (Rule 1). A scope is the set of origins and path prefixes a scan may touch.
 *
 * Two things use it:
 *   inScope()          the orchestrator and every runner check a URL before handing it to a tool.
 *   egressAllowlist()  the host and port list given to the egress proxy, which is where scope is
 *                      actually enforced, because tools follow links and redirects on their own.
 *
 * Pure: no network, no DNS. A hostname is compared as written, never resolved here.
 */

export interface ScopeOrigin {
  host: string;
  port: number;
}

export interface Scope {
  origins: ScopeOrigin[];
  /** Path prefixes, each starting with "/". ["/"] means the whole origin. */
  pathPrefixes: string[];
  /** Names of headers and fields that decide a method, a path or a site in this application. The proxy holds what they ask for to this scope. */
  overrideNames?: string[];
}

export type ScopeDecision = { allowed: true } | { allowed: false; reason: string };

const DEFAULT_PORTS: Record<string, number> = { "http:": 80, "https:": 443 };

function normaliseHost(host: string): string {
  // URL keeps IPv6 literals in brackets; strip them and any trailing dot so comparisons are exact.
  return host.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function parseHttpUrl(value: string): URL | null {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  return url.protocol in DEFAULT_PORTS ? url : null;
}

function portOf(url: URL): number {
  return url.port ? Number(url.port) : (DEFAULT_PORTS[url.protocol] ?? 0);
}

/** Does `path` fall under `prefix` on a segment boundary? "/api" covers "/api/x" but not "/apix". */
export function pathUnder(prefix: string, path: string): boolean {
  if (prefix === "/" || prefix === "") return true;
  const p = prefix.endsWith("/") ? prefix.slice(0, -1) : prefix;
  return path === p || path.startsWith(p + "/");
}

/** The scope a target gets from its base URL alone: that one origin, under the base path. */
export function scopeFromBaseUrl(baseUrl: string): Scope {
  const url = parseHttpUrl(baseUrl);
  if (!url) throw new Error(`Not an http or https URL: ${baseUrl}`);
  const prefix = url.pathname === "" ? "/" : url.pathname;
  return {
    origins: [{ host: normaliseHost(url.hostname), port: portOf(url) }],
    pathPrefixes: [prefix],
  };
}

export function inScope(scope: Scope, candidate: string): ScopeDecision {
  const url = parseHttpUrl(candidate);
  if (!url) return { allowed: false, reason: "not an http or https URL" };
  if (url.username !== "" || url.password !== "") {
    return { allowed: false, reason: "URL carries credentials" };
  }
  const host = normaliseHost(url.hostname);
  const port = portOf(url);
  const originOk = scope.origins.some((o) => normaliseHost(o.host) === host && o.port === port);
  if (!originOk) return { allowed: false, reason: `host ${host}:${port} is not registered` };

  // The whole origin is in scope: every path on it is, however it is written.
  if (scope.pathPrefixes.some((prefix) => prefix === "/" || prefix === "")) return { allowed: true };

  // Compare the path as the server will see it: decoded once, with dot segments already resolved
  // by the URL parser. An encoded slash or backslash is refused instead of guessed at.
  if (/%2f|%5c/i.test(url.pathname)) return { allowed: false, reason: "encoded path separator" };
  let path: string;
  try {
    path = decodeURIComponent(url.pathname);
  } catch {
    return { allowed: false, reason: "malformed path encoding" };
  }
  if (path.split("/").includes("..")) return { allowed: false, reason: "path traversal" };
  const pathOk = scope.pathPrefixes.some((prefix) => pathUnder(prefix, path));
  if (!pathOk) return { allowed: false, reason: `path ${path} is outside the registered prefixes` };
  return { allowed: true };
}

/** The exact host and port pairs the egress proxy will let a scan reach. Sorted, no duplicates. */
export function egressAllowlist(scope: Scope): ScopeOrigin[] {
  const seen = new Map<string, ScopeOrigin>();
  for (const origin of scope.origins) {
    const host = normaliseHost(origin.host);
    seen.set(`${host}:${origin.port}`, { host, port: origin.port });
  }
  return [...seen.entries()].sort(([a], [b]) => a.localeCompare(b)).map(([, origin]) => origin);
}
