import { createHash } from "node:crypto";
import type { Category } from "./types";

/**
 * The stable identity of a finding. Two observations with the same fingerprint on the same target
 * are the same finding, whichever tool reported them and whichever scan they came from.
 *
 * What goes into the hash depends on where the issue lives (ROADMAP.md, "Fingerprint rules"):
 *   url      the route template, never the concrete ids in the path, and never the host
 *   file     a hash of the flagged code with whitespace removed, never the line number
 *   package  the ecosystem, the package name and the advisory id, never the installed version
 *   host     host, port and protocol
 *
 * The host is left out of url fingerprints on purpose: the same app scanned at localhost and at a
 * staging address is still the same target with the same issues.
 */
export type FingerprintInput =
  | { kind: "url"; category: Category; ruleFamily: string; url: string; method?: string; param?: string }
  | { kind: "file"; category: Category; ruleFamily: string; path: string; code: string }
  | { kind: "package"; category: Category; ecosystem: string; name: string; advisoryId: string }
  | { kind: "host"; category: Category; ruleFamily: string; host: string; port: number; protocol: string };

/** Bump only with a migration plan: changing it orphans every stored finding. */
const VERSION = "v1";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const NUMERIC = /^\d+$/;
const LONG_HEX = /^[0-9a-f]{16,}$/i;
/** A long opaque token: 20 or more URL-safe characters with at least one digit. */
const OPAQUE = /^(?=.*\d)[A-Za-z0-9_-]{20,}$/;

function isIdSegment(segment: string): boolean {
  return NUMERIC.test(segment) || UUID.test(segment) || LONG_HEX.test(segment) || OPAQUE.test(segment);
}

/**
 * `r=order/view`, where a parameter names the page, as in a Yii app without pretty addresses. Null: none does.
 * Such pages all have one path, and are still different routes.
 */
export function routeParam(urlOrPath: string): string | null {
  const query = /\?([^#]*)/.exec(urlOrPath)?.[1];
  const value = query === undefined ? null : new URLSearchParams(query).get("r");
  return value !== null && /^[a-z][\w-]*(?:\/[a-z][\w-]*){1,4}$/i.test(value) ? `r=${value}` : null;
}

/**
 * Turn a URL or a path into its route template: `/users/123/orders/9f0c...` becomes
 * `/users/{id}/orders/{id}`. The query string and fragment are dropped.
 */
export function routeTemplate(urlOrPath: string): string {
  let path = urlOrPath;
  try {
    path = new URL(urlOrPath).pathname;
  } catch {
    path = urlOrPath.split(/[?#]/)[0] ?? "";
  }
  const segments = path.split("/").filter((s) => s.length > 0);
  const templated = segments.map((s) => {
    let decoded = s;
    try {
      decoded = decodeURIComponent(s);
    } catch {
      // A malformed escape: keep the raw segment.
    }
    return isIdSegment(decoded) ? "{id}" : s;
  });
  return "/" + templated.join("/");
}

/** The same with the parameter that names the page. To tell pages apart only: the identity of a finding never holds it, because that would lose every stored one. */
export function pageTemplate(urlOrPath: string): string {
  const named = routeParam(urlOrPath);
  return routeTemplate(urlOrPath) + (named ? `?${named}` : "");
}

/** Repo-relative, forward slashes, no leading `./`. */
export function normalisePath(path: string): string {
  return path.replace(/\\/g, "/").replace(/^\.\//, "").replace(/^\/+/, "");
}

/** Code with all whitespace removed, so reformatting or moving a line does not change the finding. */
export function normaliseCode(code: string): string {
  return code.replace(/\s+/g, "");
}

function hash(parts: readonly string[]): string {
  return createHash("sha256").update(JSON.stringify([VERSION, ...parts])).digest("hex");
}

export function fingerprint(input: FingerprintInput): string {
  switch (input.kind) {
    case "url":
      return hash([
        "url",
        input.category,
        input.ruleFamily,
        (input.method ?? "GET").toUpperCase(),
        routeTemplate(input.url),
        input.param ?? "",
      ]);
    case "file":
      return hash([
        "file",
        input.category,
        input.ruleFamily,
        normalisePath(input.path),
        createHash("sha256").update(normaliseCode(input.code)).digest("hex"),
      ]);
    case "package":
      return hash([
        "package",
        input.category,
        input.ecosystem.toLowerCase(),
        input.name.toLowerCase(),
        input.advisoryId.toUpperCase(),
      ]);
    case "host":
      return hash([
        "host",
        input.category,
        input.ruleFamily,
        input.host.toLowerCase(),
        String(input.port),
        input.protocol.toLowerCase(),
      ]);
  }
}
