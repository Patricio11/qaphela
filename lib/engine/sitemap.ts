import { inScope, type Scope } from "@/lib/scope";
import { routeTemplate } from "./fingerprint";
import type { SiteMapEntry, SiteMapKind } from "./types";

/**
 * The site map: what a scan found on the target, in scope. Pure: no network, no database.
 *
 * Everything a tool reports goes through here before it is stored or handed to another tool, and
 * two kinds of line are dropped on the way:
 *   - a URL that is out of scope (a tool reports the links it saw, wherever they point)
 *   - an answer written by the egress proxy and not by the target (a refusal, or "unreachable")
 */

/** The header the egress proxy puts on every response it writes itself. */
export const PROXY_MARKER_HEADER = "x-qaphela-egress";

export const MAX_SITE_MAP_ENTRIES = 2000;
const MAX_URL_LENGTH = 2000;

export interface DiscoveredUrl {
  method: string;
  url: string;
  source: string;
  statusCode?: number | null;
  /** Response headers, lower-case names, when the tool had them. */
  headers?: Record<string, string>;
  /** Parameter names beyond those in the query string (form fields). */
  params?: string[];
  kind?: SiteMapKind;
  /** True when the tool cut the URL out of text that looked like a path, rather than following a link. */
  guessed?: boolean;
}

const SCRIPT = /\.(js|mjs|cjs|jsx|ts)$/i;
const ASSET = /\.(css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|map|mp4|webm|mp3|pdf|zip|gz|wasm)$/i;
const API_PATH = /(^|\/)(api|rest|graphql|rpc|v\d+)(\/|$)/i;

export function classifyUrl(pathname: string, contentType?: string): SiteMapKind {
  if (SCRIPT.test(pathname)) return "script";
  if (ASSET.test(pathname)) return "asset";
  const type = (contentType ?? "").toLowerCase();
  if (type.includes("json") || type.includes("xml") || API_PATH.test(pathname)) return "api";
  if (type === "" || type.includes("html")) return "page";
  if (type.includes("javascript")) return "script";
  if (type.startsWith("image/") || type.startsWith("font/") || type.includes("css")) return "asset";
  return "other";
}

export interface SiteMapResult {
  entries: SiteMapEntry[];
  /** Lines dropped because the URL was out of scope. */
  offScope: number;
  /** Lines dropped because the answer came from the proxy, not the target. */
  proxyAnswered: number;
  /** True when there were more URLs than the cap, and the least certain were left out. */
  truncated: boolean;
}

/**
 * One entry per method, path and set of parameter names. The values are left out of the identity:
 * a polling endpoint asked for forty times with a new timestamp is one place, not forty.
 */
const entryKey = (method: string, url: URL, params: string[]) => `${method} ${url.origin}${url.pathname}?${params.join("&")}`;

/** What to keep first when there are more URLs than the map holds: what exists, then guesses, then what does not. */
function certainty(entry: SiteMapEntry, guessed: boolean): number {
  if (entry.statusCode === 404 || entry.statusCode === 410) return 2;
  return entry.statusCode === null && guessed ? 1 : 0;
}

const answered = (status: number | null | undefined) => status != null && status >= 200 && status < 300;

/**
 * Merge discovered URLs into one de-duplicated, in-scope site map. Earlier lines win; a later status
 * fills a gap. With `identity`, the discovered URLs were requested as that identity: a page that
 * answered it and nobody before it takes its status and its label.
 */
export function buildSiteMap(scope: Scope, discovered: DiscoveredUrl[], existing: SiteMapEntry[] = [], identity: string | null = null): SiteMapResult {
  const byKey = new Map<string, SiteMapEntry>();
  for (const entry of existing) byKey.set(entryKey(entry.method, new URL(entry.url), entry.params), entry);
  let offScope = 0;
  let proxyAnswered = 0;
  /** Keys seen only as text that looked like a path. */
  const guesses = new Set<string>();

  for (const item of discovered) {
    let parsed: URL;
    try {
      parsed = new URL(item.url);
    } catch {
      offScope++;
      continue;
    }
    parsed.hash = "";
    const url = parsed.toString();
    if (url.length > MAX_URL_LENGTH || !inScope(scope, url).allowed) {
      offScope++;
      continue;
    }
    if (item.headers?.[PROXY_MARKER_HEADER] !== undefined) {
      proxyAnswered++;
      continue;
    }
    const method = item.method.toUpperCase();
    const params = [...new Set([...parsed.searchParams.keys(), ...(item.params ?? [])])].sort();
    const key = entryKey(method, parsed, params);
    const known = byKey.get(key);
    if (known) {
      if (!item.guessed) guesses.delete(key);
      if (item.statusCode != null && (known.statusCode === null || (identity !== null && answered(item.statusCode) && !answered(known.statusCode)))) {
        known.statusCode = item.statusCode;
        known.identity = identity;
      }
      if (params.length > known.params.length) known.params = [...new Set([...known.params, ...params])].sort();
      continue;
    }
    if (item.guessed) guesses.add(key);
    byKey.set(key, {
      method,
      url,
      kind: item.kind ?? classifyUrl(parsed.pathname, item.headers?.["content-type"]),
      source: item.source,
      statusCode: item.statusCode ?? null,
      params,
      ...(identity !== null ? { identity } : {}),
    });
  }
  if (byKey.size <= MAX_SITE_MAP_ENTRIES) return { entries: [...byKey.values()], offScope, proxyAnswered, truncated: false };
  // The sort is stable, so the order of discovery holds within each rank.
  const ranked = [...byKey].map(([key, entry]) => ({ entry, rank: certainty(entry, guesses.has(key)) })).sort((a, b) => a.rank - b.rank);
  return { entries: ranked.slice(0, MAX_SITE_MAP_ENTRIES).map((r) => r.entry), offScope, proxyAnswered, truncated: true };
}

/**
 * What a visitor reached. The tools that send crafted requests get only this: an address that only a
 * signed-in account reached can be one person's record, and those are read, never attacked.
 */
export const reachedByAnyone = (entries: SiteMapEntry[]): SiteMapEntry[] => entries.filter((entry) => entry.identity == null);

/**
 * The URLs worth handing to an active scanner: one per route template and parameter set, so
 * `/products?id=1` and `/products?id=2` are tested once. Scripts and assets are left out.
 */
export function scanSeeds(entries: SiteMapEntry[], limit: number): SiteMapEntry[] {
  const seen = new Set<string>();
  const seeds: SiteMapEntry[] = [];
  for (const entry of entries) {
    if (entry.method !== "GET" || entry.kind === "script" || entry.kind === "asset") continue;
    if (entry.statusCode !== null && (entry.statusCode === 404 || entry.statusCode >= 500)) continue;
    const key = `${routeTemplate(entry.url)}?${entry.params.join("&")}`;
    if (seen.has(key)) continue;
    seen.add(key);
    seeds.push(entry);
    if (seeds.length >= limit) break;
  }
  return seeds;
}

export interface SiteMapNode {
  /** One path segment, or the origin for a root. */
  name: string;
  path: string;
  /** Entries that end exactly here. */
  entries: SiteMapEntry[];
  children: SiteMapNode[];
  /** Entries here and below. */
  total: number;
  /** Findings located here and below. */
  findings: number;
}

/**
 * The site map as a tree of path segments, one root per origin. `findingUrls` are the URL
 * locations of the scan's findings; each is counted on the deepest node that matches its path.
 */
export function siteMapTree(entries: SiteMapEntry[], findingUrls: string[] = []): SiteMapNode[] {
  const roots = new Map<string, SiteMapNode>();
  const node = (name: string, path: string): SiteMapNode => ({ name, path, entries: [], children: [], total: 0, findings: 0 });
  const descend = (origin: string, pathname: string, create: boolean): SiteMapNode[] => {
    let root = roots.get(origin);
    if (!root) {
      if (!create) return [];
      root = node(origin, "/");
      roots.set(origin, root);
    }
    const trail = [root];
    let current = root;
    let path = "";
    for (const segment of pathname.split("/").filter((s) => s.length > 0)) {
      path += "/" + segment;
      let child = current.children.find((c) => c.name === segment);
      if (!child) {
        if (!create) break;
        child = node(segment, path);
        current.children.push(child);
      }
      trail.push(child);
      current = child;
    }
    return trail;
  };

  for (const entry of entries) {
    const url = new URL(entry.url);
    const trail = descend(url.origin, url.pathname, true);
    for (const step of trail) step.total++;
    trail[trail.length - 1]?.entries.push(entry);
  }
  for (const value of findingUrls) {
    let url: URL;
    try {
      url = new URL(value);
    } catch {
      continue;
    }
    for (const step of descend(url.origin, url.pathname, false)) step.findings++;
  }
  const sort = (n: SiteMapNode) => {
    n.children.sort((a, b) => a.name.localeCompare(b.name));
    n.entries.sort((a, b) => a.url.localeCompare(b.url) || a.method.localeCompare(b.method));
    n.children.forEach(sort);
  };
  const out = [...roots.values()];
  out.forEach(sort);
  return out;
}
