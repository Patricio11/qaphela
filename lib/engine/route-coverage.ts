import { matchesTemplate, type SourceRoute } from "./routes";

/**
 * Routes in the source against routes tested: of the routes that the source names, to which did a
 * request of the scan go? Pure. "Tested" says no more than that: an address of the route was asked
 * for and the proxy let the request through. What the tools did there is in the findings.
 */

export interface RouteCoverage {
  /** How many routes the source names, and to how many of them a request went. */
  routes: number;
  asked: number;
  /** The routes that no request went to. `refused`: the scan would not open it, because its source changes something. */
  never: { template: string; refused: boolean }[];
}

/** One route for every template: a page and a handler can share an address. */
const byTemplate = (routes: SourceRoute[]): SourceRoute[] => {
  const seen = new Map<string, SourceRoute>();
  for (const route of routes) {
    const known = seen.get(route.template);
    // Refused only when every file of the address is.
    seen.set(route.template, known ? { ...known, ...(known.changes && route.changes ? {} : { changes: undefined }) } : route);
  }
  return [...seen.values()];
};

/** `[...slug]` takes one segment or more, `[[...slug]]` also none. */
function belongs(route: SourceRoute, address: string): boolean {
  if (route.rest === undefined) return matchesTemplate(route.template, address);
  const want = (route.template.split("?")[0] ?? "").split("/").filter(Boolean).slice(0, -1);
  const have = (address.split("?")[0] ?? "").split("/").filter(Boolean);
  if (have.length < want.length + (route.rest === "some" ? 1 : 0)) return false;
  return want.every((segment, i) => segment.startsWith("{") || segment === have[i]);
}

/** `asked`: the paths, with or without a query, of the requests that were let through to the target. */
export function routeCoverage(routes: SourceRoute[], asked: Iterable<string>): RouteCoverage {
  const paths = [...new Set(asked)];
  const all = byTemplate(routes);
  const never = all.filter((route) => !paths.some((path) => belongs(route, path)));
  return {
    routes: all.length,
    asked: all.length - never.length,
    never: never.map((route) => ({ template: route.template, refused: route.changes !== undefined })).sort((a, b) => a.template.localeCompare(b.template)),
  };
}
