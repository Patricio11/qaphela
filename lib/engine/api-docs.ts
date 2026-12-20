/**
 * API documentation pages: where a page that shows an API (Swagger UI, Redoc) keeps the specification
 * it shows. Pure: no network and no file.
 *
 * Such a page is not a specification. It is a page of HTML that either names the address of one, in
 * its own text or in a small script beside it, or carries the whole document inside a script. Juice
 * Shop's `/api-docs` does the second, and the API test found nothing there to test.
 *
 * Nothing here is run. A script is read as text, and a specification inside one is taken only when it
 * is written as JSON, which is how the pages that are made by a program write it. A specification
 * written as a JavaScript object, with names that are not in quotes, is not read.
 */

/** A page that may show an API, by the last parts of its path. */
const DOCS_PAGE = /(^|\/)(api[-_]?docs?|swagger([-_]ui)?(\.html)?|docs?|redoc|openapi|apidocs?|api\/documentation|documentation)(\/(index\.html)?)?$/i;

/** Paths where such a page is commonly served, beside what the crawl found. */
export const DOCS_WELL_KNOWN = ["api-docs", "api-docs/", "swagger", "swagger/", "swagger/index.html", "swagger-ui", "swagger-ui/", "swagger-ui.html", "swagger-ui/index.html", "docs", "docs/", "redoc", "api/docs", "api/docs/", "api/documentation", "apidocs"];

/** No more scripts of one page are read than this. */
export const MOST_SCRIPTS_OF_A_PAGE = 4;

/** True when the path of an address is named like a page that shows an API. */
export function looksLikeDocsPage(url: string): boolean {
  try {
    return DOCS_PAGE.test(new URL(url).pathname);
  } catch {
    return false;
  }
}

/** A script of a documentation page that sets the page up, by its name. The large bundles of the viewer itself are not read. */
const SETUP_SCRIPT = /(init|initializer|config|setup|settings|spec)[^/]*\.js$/i;
const BUNDLE = /(bundle|standalone|preset|\.min)[^/]*\.js$/i;

export interface DocsReading {
  /** Addresses the text names as the specification it shows, made whole against the address of the page, each once. */
  links: string[];
  /** Scripts of the page that may set it up, made whole, at most `MOST_SCRIPTS_OF_A_PAGE`. Empty for the text of a script. */
  scripts: string[];
  /** A specification that is written into the text itself. Null: there is none that can be read. */
  inline: Record<string, unknown> | null;
}

const whole = (value: string, base: string): string | null => {
  try {
    const url = new URL(value, base);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
};

/** The ways a page names the address of its specification. Each has the address in its first group. */
const NAMES_A_SPEC = [
  // Swagger UI: `url: "/openapi.json"`, and `urls: [{ url: "/v1.json", name: "v1" }]`. In JSON the name is in quotes.
  /(?:^|[\s,{[(])["']?url["']?\s*:\s*["']([^"'\s<>]{1,500})["']/g,
  // Redoc: `<redoc spec-url="/openapi.json">`, and `Redoc.init("/openapi.json", ...)`.
  /\bspec-url\s*=\s*["']([^"'\s<>]{1,500})["']/gi,
  /\bRedoc\.init\(\s*["']([^"'\s<>]{1,500})["']/g,
  // Others (RapiDoc, Scalar, Stoplight Elements): `spec-url`, `data-url`, `apiDescriptionUrl`.
  /\b(?:data-url|apiDescriptionUrl|api-description-url)\s*=\s*["']([^"'\s<>]{1,500})["']/gi,
  // Swagger UI can also be told where its settings are, which then name the specification: springdoc does that.
  /(?:^|[\s,{[(])["']?configUrl["']?\s*:\s*["']([^"'\s<>]{1,500})["']/g,
];

/**
 * The object that starts at `text[start]`, which is `{`, up to the brace that closes it. Braces inside
 * a string do not count. Null when it does not close within `most` characters.
 */
function objectAt(text: string, start: number, most = 2_000_000): string | null {
  let depth = 0;
  let quote: string | null = null;
  const end = Math.min(text.length, start + most);
  for (let i = start; i < end; i += 1) {
    const char = text[i];
    if (quote !== null) {
      if (char === "\\") i += 1;
      else if (char === quote) quote = null;
    } else if (char === '"' || char === "'" || char === "`") quote = char;
    else if (char === "{") depth += 1;
    else if (char === "}") {
      depth -= 1;
      if (depth === 0) return text.slice(start, i + 1);
    }
  }
  return null;
}

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null && !Array.isArray(value);

/** True for an OpenAPI 3 or Swagger 2 document with at least a list of paths. */
export function isSpecification(value: unknown): value is Record<string, unknown> {
  if (!isObject(value) || !isObject(value.paths)) return false;
  const version = value.openapi ?? value.swagger;
  return typeof version === "string" && /^[23]\./.test(version);
}

/** The names a page gives the specification it carries: swagger-ui-express writes `swaggerDoc`, Swagger UI reads `spec`, Redoc `__redoc_state`. */
const CARRIES_A_SPEC = /["']?(?:swaggerDoc|spec|definition|openapi_spec|apiSpec)["']?\s*[:=]\s*\{/g;

/**
 * A specification written into a text as JSON, or the text itself when it is one. Null when there is
 * none: nothing is named like one, or what is named is not JSON or not a specification.
 */
export function inlineSpecification(text: string): Record<string, unknown> | null {
  const trimmed = text.trimStart();
  if (trimmed.startsWith("{")) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      if (isSpecification(parsed)) return parsed;
    } catch {
      // Not a document of JSON by itself. It may still carry one.
    }
  }
  for (const match of text.matchAll(CARRIES_A_SPEC)) {
    const written = objectAt(text, match.index + match[0].length - 1);
    if (written === null) continue;
    try {
      const parsed: unknown = JSON.parse(written);
      if (isSpecification(parsed)) return parsed;
    } catch {
      // Written as a JavaScript object and not as JSON: not read.
    }
  }
  return null;
}

/** What the text of a documentation page, or of one of its scripts, says about the specification it shows. */
export function readDocs(text: string, pageUrl: string, kind: "page" | "script" = "page"): DocsReading {
  const links = new Set<string>();
  for (const pattern of NAMES_A_SPEC) {
    for (const match of text.matchAll(pattern)) {
      const url = whole(match[1] ?? "", pageUrl);
      // A page names many addresses. Kept: what is not plainly a picture, a style or a script.
      if (url !== null && !/\.(js|css|png|svg|ico|gif|jpe?g|woff2?|map)$/i.test(new URL(url).pathname)) links.add(url);
    }
  }
  const scripts: string[] = [];
  if (kind === "page") {
    for (const match of text.matchAll(/<script\b[^>]*\bsrc\s*=\s*["']([^"'\s<>]{1,500})["']/gi)) {
      const url = whole(match[1] ?? "", pageUrl);
      if (url === null || scripts.includes(url)) continue;
      const name = new URL(url).pathname;
      if (SETUP_SCRIPT.test(name) && !BUNDLE.test(name)) scripts.push(url);
    }
  }
  return { links: [...links], scripts: scripts.slice(0, MOST_SCRIPTS_OF_A_PAGE), inline: inlineSpecification(text) };
}

/**
 * The address the paths of a specification are under, for one that was read out of a page and has no
 * address of its own: the registered origin, with the base path the document names. Swagger 2 has
 * `basePath`. OpenAPI 3 has `servers`, of which the first that is on the registered origin, or is
 * written without one, is taken. A server somewhere else is not followed: requests go to the target.
 */
export function baseOf(spec: Record<string, unknown>, origin: string): string {
  const clean = (path: string) => `${origin}${path === "/" ? "" : path.replace(/\/+$/, "")}`;
  if (typeof spec.basePath === "string" && spec.basePath.startsWith("/")) return clean(spec.basePath);
  for (const server of Array.isArray(spec.servers) ? spec.servers : []) {
    const url = isObject(server) && typeof server.url === "string" ? server.url : null;
    if (url === null || url.includes("{")) continue;
    try {
      const parsed = new URL(url, `${origin}/`);
      if (parsed.origin === origin) return clean(parsed.pathname);
    } catch {
      // Not an address. The next one.
    }
  }
  return origin;
}

/** How many operations of a specification are read with GET: the ones the API test may send. */
export function getOperations(spec: Record<string, unknown>): number {
  return Object.values(isObject(spec.paths) ? spec.paths : {}).filter((item) => isObject(item) && isObject(item.get)).length;
}
