/**
 * The route inventory: which addresses an app answers, read from its source. It finds the routes the
 * interface never links to, which a crawl cannot. Pure: it is given file paths and their text, and
 * reads them as text. Nothing from the repository is ever run.
 *
 * Here: the Next.js `app/` and `pages/` trees. Laravel's route list is in laravel-routes.ts.
 */

export interface SourceFile {
  /** From the root of the repository, with forward slashes. */
  path: string;
  text: string;
}

export interface SourceRoute {
  /** `/orders/{id}`: a dynamic segment is its name in braces. */
  template: string;
  /** The methods the file handles. Empty: the file does not say. */
  methods: string[];
  file: string;
  kind: "page" | "handler";
  /** `[...slug]`: the last part takes any number of segments, and as `[[...slug]]` ("any") also none. */
  rest?: "some" | "any";
  /** The parameter that can name this route instead of the path, and the one that must name no other: see `SourceChange`. */
  query?: string;
  unless?: string;
  /** What its source changes when it is only opened (source-changes.ts). Such a route is listed and not opened. */
  changes?: string;
}

const METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];
const CODE = /\.(tsx?|jsx?|mjs|mdx?)$/;

const dynamic = (name: string) => name.replace(/^\[{1,2}(?:\.\.\.)?([^\]]+)\]{1,2}$/, "{$1}");

/** One directory name as a piece of the address. `null`: it adds nothing. `undefined`: nothing below it is a route of its own. */
function segmentOf(name: string): string | null | undefined {
  if (name.startsWith("_") || /^\(\.+\)/.test(name)) return undefined; // private folders, intercepted routes
  if (/^\(.*\)$/.test(name) || name.startsWith("@")) return null; // groups and slots
  return dynamic(name.replace(/^%5F/i, "_"));
}

const restOf = (name = ""): Pick<SourceRoute, "rest"> => (name.startsWith("[[...") ? { rest: "any" } : name.startsWith("[...") ? { rest: "some" } : {});

function exportedMethods(text: string): string[] {
  return METHODS.filter((method) => new RegExp(`export\\s+(?:async\\s+)?(?:function\\s*\\*?|const|let|var)\\s+${method}\\b|export\\s*(?:const\\s*)?\\{[^}]*\\b${method}\\b[^}]*\\}`).test(text));
}

function appRoute(parts: string[], file: SourceFile): SourceRoute | null {
  const name = (parts.at(-1) ?? "").replace(CODE, "");
  if (name !== "page" && name !== "route") return null;
  const segments: string[] = [];
  let last = "";
  for (const part of parts.slice(0, -1)) {
    const segment = segmentOf(part);
    if (segment === undefined) return null;
    if (segment === null) continue;
    segments.push(segment);
    last = part;
  }
  return { template: `/${segments.join("/")}`, methods: name === "page" ? ["GET"] : exportedMethods(file.text), file: file.path, kind: name === "page" ? "page" : "handler", ...restOf(last) };
}

function pagesRoute(parts: string[], file: SourceFile): SourceRoute | null {
  const names = [...parts.slice(0, -1), (parts.at(-1) ?? "").replace(CODE, "")];
  const api = names[0] === "api";
  if (names.length === 1 && /^(_.*|404|500)$/.test(names[0] ?? "")) return null;
  if (names.at(-1) === "index") names.pop();
  const methods = api ? METHODS.filter((method) => new RegExp(`["'\`]${method}["'\`]`).test(file.text)) : ["GET"];
  return { template: `/${names.map(dynamic).join("/")}`, methods, file: file.path, kind: api ? "handler" : "page", ...restOf(names.at(-1)) };
}

export function nextRoutes(files: SourceFile[], basePath = ""): SourceRoute[] {
  const routes: SourceRoute[] = [];
  for (const file of files) {
    const match = /^(?:src\/)?(app|pages)\/(.+)$/.exec(file.path);
    if (!match?.[2] || !CODE.test(file.path) || /\.(test|spec|stories|d)\.[a-z]+$/.test(file.path)) continue;
    const parts = match[2].split("/");
    const route = match[1] === "app" ? appRoute(parts, file) : pagesRoute(parts, file);
    if (route) routes.push({ ...route, template: route.template === "/" ? basePath || "/" : basePath + route.template });
  }
  return routes.sort((a, b) => a.template.localeCompare(b.template) || a.file.localeCompare(b.file));
}

/** The `basePath` in a Next.js config, when it is written there as plain text. */
export const nextBasePath = (config: string): string => /\bbasePath\s*:\s*["'`](\/[\w./-]+)["'`]/.exec(config)?.[1] ?? "";

/**
 * Does an address, a path with or without its query, belong to a route template? A dynamic segment takes
 * exactly one segment. Where the template has a fixed parameter, as `/index.php?r=order/view`, the address must have it too.
 */
export function matchesTemplate(template: string, address: string): boolean {
  const [route = "", asked] = template.split("?");
  const [pathname = "", query] = address.split("?");
  if (asked !== undefined) {
    const given = new URLSearchParams(query ?? "");
    for (const [name, value] of new URLSearchParams(asked)) if (!value.startsWith("{") && given.get(name) !== value) return false;
  }
  const want = route.split("/").filter(Boolean);
  const have = pathname.split("/").filter(Boolean);
  return want.length === have.length && want.every((segment, i) => segment.startsWith("{") || segment === have[i]);
}

const ACTION = new Set(
  "cron job jobs send run sync trigger webhook webhooks seed migrate migration callback revalidate cleanup process execute start stop restart approve confirm verify pay checkout refund notify invite draft preview enable generate create update import unlock lock ban".split(" "),
);

/**
 * True when the name of a route says it does something. A route nobody linked to may be a job that a
 * timer calls, and a GET would start it. Those are listed and not opened (Rule 7).
 */
export function looksLikeAction(template: string): boolean {
  return template
    .replace(/\{[^}]*\}/g, "")
    .replace(/([a-z])([A-Z])/g, "$1-$2")
    .toLowerCase()
    .split(/[^a-z]+/)
    .some((word) => ACTION.has(word));
}
