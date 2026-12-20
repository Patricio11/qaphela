import { matchesTemplate, type SourceRoute } from "./routes";
import type { FindingLocation, Severity } from "./types";

/**
 * A mistake that was read in the source, and the same mistake as the running target showed it. Pure.
 *
 * The source rules say "this file builds a query from a request", and cannot say whether the code is
 * reached. A scanner of the running target says "this address has an SQL injection", and cannot say
 * where the code is. The route inventory (`routes.ts`) knows which file serves which address, so the two
 * can be joined, and each then says what the other could not.
 *
 * Nothing is worked out from titles. A pair is joined only when all of this holds:
 *   - the file of the source finding is the file that serves a route,
 *   - the address of the other finding belongs to that route,
 *   - both name the same CWE. A finding without a CWE is never joined, and the category alone joins
 *     nothing: "injection" would join a query to a command, and two tools file one CWE under two categories.
 *
 * The finding of the running target is kept in front: it is the one that was seen to happen. The source
 * finding stands behind it, with its code as the second evidence. Nothing is deleted, and no severity moves.
 */

/** The tools whose findings are read out of the source by a rule. Packages and secrets are not about the code of a route. */
export const SOURCE_RULE_TOOLS = ["opengrep", "routes"];

export interface Weakness {
  id: string;
  location: FindingLocation;
  cwe: string | null;
  /** When the last scan that saw it was started. */
  lastSeenAt: number;
}

const normal = (file: string) => file.replace(/\\/g, "/").replace(/^\.?\/+/, "");

export interface Correlated {
  /** The finding from the source, which goes behind. */
  sourceId: string;
  /** The finding of the running target, which stays in front. */
  runningId: string;
  route: string;
  file: string;
  /** For the page, after "both are about". */
  about: string;
}

/**
 * A setting that a rule read in the source, and the same setting as the running target was seen to run
 * with. A table that a person wrote: a pair is joined only when both rules stand in one line of it.
 * No route is needed: a setting is of the whole application.
 */
export const SAME_SETTING: readonly { source: string; running: string; what: string }[] = [{ source: "opengrep:laravel-debug-on-by-default", running: "config:laravel-debug", what: "the debug mode of Laravel" }];

/** The same as a `Weakness`, with the rules that reported it and how it is rated. */
export type Ruled = Weakness & { rules: readonly string[]; severity: Severity };
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };

export function correlateSettings(source: readonly Ruled[], running: readonly Ruled[]): Correlated[] {
  const out: Correlated[] = [];
  for (const line of SAME_SETTING) {
    for (const inSource of source) {
      if (inSource.location.kind !== "file" || !inSource.rules.includes(line.source)) continue;
      const file = normal(inSource.location.value);
      for (const seen of running) {
        // As for the code of a route: never behind a finding that was seen less lately.
        if (!seen.rules.includes(line.running) || seen.lastSeenAt < inSource.lastSeenAt) continue;
        // Nor behind one that is rated lower: on a local address the running finding is Info, and what the source says still counts for the next server.
        if (RANK[seen.severity] < RANK[inSource.severity]) continue;
        out.push({ sourceId: inSource.id, runningId: seen.id, route: "", file, about: `${line.what}, which ${file} sets` });
      }
    }
  }
  return out;
}

/** The path of an address with its query, as the templates of the routes are compared. Null: not an address. */
function addressOf(location: FindingLocation): string | null {
  if (location.kind !== "url") return null;
  try {
    const url = new URL(location.value);
    return url.pathname + url.search;
  } catch {
    return null;
  }
}

/**
 * `source`: findings of the source rules. `running`: findings at an address. `routes`: the inventory.
 * A route that takes any number of parts (`rest`) is left out: its template does not say which address is its own.
 */
export function correlate(source: readonly Weakness[], running: readonly Weakness[], routes: readonly Pick<SourceRoute, "template" | "file" | "rest">[]): Correlated[] {
  const out: Correlated[] = [];
  for (const inSource of source) {
    if (inSource.location.kind !== "file" || inSource.cwe === null) continue;
    const file = normal(inSource.location.value);
    const served = routes.filter((route) => route.rest === undefined && normal(route.file) === file);
    if (served.length === 0) continue;
    for (const seen of running) {
      if (seen.cwe !== inSource.cwe) continue;
      // A finding never stands behind one that was seen less lately: that one may be repaired.
      if (seen.lastSeenAt < inSource.lastSeenAt) continue;
      const address = addressOf(seen.location);
      const route = address === null ? undefined : served.find((one) => matchesTemplate(one.template, address));
      if (!route) continue;
      out.push({ sourceId: inSource.id, runningId: seen.id, route: route.template, file, about: `the code of the route ${route.template}, which is in ${file}` });
    }
  }
  return out;
}
