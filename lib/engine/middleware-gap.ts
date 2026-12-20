import { fingerprint } from "./fingerprint";
import type { SourceRoute } from "./routes";
import { closing, maskSource } from "./source-text";
import type { ObservationDraft } from "./types";

/**
 * Middleware that does not cover a route (ROADMAP.md, Phase 6). Pure: it is handed the routes of a
 * Next.js app as the inventory read them, what its middleware covers, and the text of the files.
 *
 * Many Next.js apps ask who the caller is in one place, the middleware, and name in its matcher where
 * it runs. A route that the matcher leaves out is then answered without that question. That is right
 * for a sign-in page and wrong for a handler that deletes an order. So a route is reported only when
 * all of this holds:
 *   - the middleware itself checks who the caller is, by a call that is known as such a check,
 *   - its matcher does not name the route, or the middleware's own condition (`pathname.startsWith("/admin")`)
 *     puts its check somewhere else,
 *   - the route changes something (it answers POST, PUT, PATCH or DELETE), or it lies beside routes
 *     that the middleware does cover, in the same first folder of the address (under /api, the first two),
 *   - no such check stands in the file of the route, nor in a layout around it,
 *   - and it is not a route that must be open: signing in, signing up, a message of another system.
 *
 * A check may stand in a function of the project that the file calls, such as `requireMember()`. Such a
 * function is followed one step: where the file imports it from the project and calls it, its body is
 * read for a known check. Deeper than that is not followed. The finding says so, and is never more than
 * medium sure. Nothing is run and nothing is asked of the running target.
 */

const TOOL = "routes";
export const GAP_RULE = "routes:next-middleware-gap";

/** Calls that ask who the caller is, by the names that Next.js apps and their sign-in libraries use. */
const CHECK = /\b(?:auth|getSession|getServerSession|getSessionCookie|getCookieCache|getIronSession|getKindeServerSession|getAuth|verifySession|currentUser|getCurrentUser|getUser|requireUser|requireAuth|requireSession|requireRole|requireAdmin|authorize|assertCan|checkPermission|protect|getToken|verifyToken|verifyJwt|jwtVerify|validateRequest|withAuth|clerkMiddleware|authMiddleware|updateSession)\s*\(/i;
/** A middleware that is the check of a library, handed on as it is: `export { auth as middleware }`. */
const HANDED_ON = /\bexport\s*\{\s*(?:auth|withAuth)\s+as\s+(?:middleware|proxy|default)\b|\bexport\s+default\s+(?:auth|withAuth|clerkMiddleware|authMiddleware)\b/;
/** A middleware that sends a caller without a session to the sign-in page. */
const SENDS_TO_SIGN_IN = /\bredirect\s*\([^)]{0,200}["'`/](?:login|log-in|signin|sign-in|auth\/signin)\b/i;
/** A message of another system carries its own proof. */
const SIGNED = /\b(?:verifySignature|constructEvent|verifyWebhook|timingSafeEqual|createHmac)\s*\(/;
/** Addresses that are open on purpose. */
const OPEN = /^\/(?:api\/)?(?:auth|login|log-in|logout|signin|sign-in|signup|sign-up|register|forgot-password|reset-password|verify-email|webhooks?|health|healthz|status|ping|robots\.txt|sitemap\.xml|manifest\.\w+|favicon\.ico|_next)(?:\/|$)|\/webhooks?(?:\/|$)|\/callback(?:\/|$)/i;
const CHANGING = ["POST", "PUT", "PATCH", "DELETE"];

/** Does this code ask who the caller is? Comments and the insides of texts are not read as code. */
export function checksCaller(text: string): boolean {
  const masked = maskSource(text);
  return CHECK.test(masked.code) || HANDED_ON.test(masked.code);
}

/** The same for a middleware, which may also do it by sending a caller to the sign-in page. */
export function middlewareChecksCaller(text: string): boolean {
  return checksCaller(text) || SENDS_TO_SIGN_IN.test(maskSource(text).text);
}

/** Where the conditions of a middleware put its check. `only`: it checks at addresses that start so, and at no other. `open`: it lets addresses that start so through. */
export interface Narrowing {
  only: string[];
  open: string[];
}

const STARTS = /(!\s*)?[\w$.?]*\.\s*startsWith\s*\(\s*["'`](\/[^"'`$]+)["'`]\s*\)/g;
const LETS_THROUGH = /\bNextResponse\s*\.\s*next\s*\(|\breturn\s*(?:;|\}|$)/;

/**
 * Read the `if`s of a middleware that ask where the request goes: `pathname.startsWith("/admin")`.
 * What stands under such an `if` says what it is for: a check of the caller, or letting the request
 * through. A condition that is written another way, such as a list of addresses, is not read.
 */
export function narrowing(text: string): Narrowing {
  const masked = maskSource(text);
  const only = new Set<string>();
  const open = new Set<string>();
  for (const match of masked.code.matchAll(/\bif\s*\(/g)) {
    const from = match.index + match[0].length - 1;
    const to = closing(masked.code, from);
    const asked: { not: boolean; at: string }[] = [...masked.text.slice(from, to).matchAll(STARTS)].map((one) => ({ not: Boolean(one[1]), at: one[2] ?? "" }));
    // `if (isProtected(pathname))`: a function of the same file that names the addresses stands for them.
    for (const call of asked.length === 0 ? masked.code.slice(from, to).matchAll(/(!\s*)?(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(/g) : []) {
      const body = bodyOf(text, call[2] ?? "", true) ?? "";
      for (const one of [...body.matchAll(STARTS), ...body.matchAll(/()[!=]==?\s*["'`](\/[^"'`$]+)["'`]/g)]) asked.push({ not: Boolean(call[1]), at: one[2] ?? "" });
    }
    if (asked.length === 0) continue;
    const rest = masked.code.slice(to);
    const braced = /^\s*\{/.test(rest);
    const end = braced ? closing(masked.code, masked.code.indexOf("{", to)) : to + (rest.search(/[;\n]/) < 0 ? rest.length : rest.search(/[;\n]/) + 1);
    const [code, plain] = [masked.code.slice(from, end), masked.text.slice(from, end)];
    const checks = CHECK.test(code) || SENDS_TO_SIGN_IN.test(plain) || /\b(?:401|403)\b/.test(code);
    const passes = !checks && LETS_THROUGH.test(masked.code.slice(to, end));
    if (!checks && !passes) continue;
    // `if (at /admin) check` and `if (not at /admin) let through` say the same: the check is for /admin.
    for (const one of asked) (checks === !one.not ? only : open).add(one.at.length > 1 ? one.at.replace(/\/$/, "") : one.at);
  }
  return { only: [...only].sort(), open: [...open].filter((one) => !only.has(one)).sort() };
}

/** Does the check of the middleware hold at this address, by what its conditions say? */
export const checkedAt = (template: string, narrow: Narrowing): boolean => (narrow.only.length === 0 || narrow.only.some((one) => startsAt(template, one))) && !narrow.open.some((one) => startsAt(template, one));

/** A first part of the address that stands for a language or a tenant (`/[locale]/dashboard`) is what such a middleware takes off before it compares. */
const startsAt = (template: string, prefix: string): boolean => [template, named(template)].some((one) => one === prefix || one.startsWith(prefix.endsWith("/") ? prefix : `${prefix}/`));

/** A function that a file imports from the project: the name it is called by there, the name it has where it is written (`default` for a default export), and the text of that file. */
export interface Helper {
  name: string;
  defined: string;
  text: string;
}

/** The body of a function as it is written in a file, or null. Comments and the insides of texts are spaces. */
export function bodyOf(text: string, defined: string, withTexts = false): string | null {
  const masked = maskSource(text);
  const { code } = masked;
  const named = defined.replace(/[^\w$]/g, "");
  const at = defined === "default" ? /\bexport\s+default\s+(?:async\s+)?(?:function\b[^(]*|\(?)/.exec(code) : new RegExp(`\\b(?:function\\s+${named}\\b|(?:const|let|var)\\s+${named}\\s*(?::[^=]{0,200})?=\\s*(?:async\\s*)?(?:function\\b[^(]*)?)`).exec(code);
  if (!at || named === "") return null;
  const open = code.indexOf("(", at.index + at[0].length - 1);
  if (open < 0 || open - (at.index + at[0].length) > 40) return null;
  const after = closing(code, open) + 1;
  const brace = code.indexOf("{", after);
  // An arrow that is one expression has no braces: what follows it up to the end of the statement.
  const from = withTexts ? masked.text : code;
  if (brace < 0 || /=>\s*[^\s{]/.test(code.slice(after, brace + 1))) return from.slice(after, after + (code.slice(after, after + 400).split(/;|\n\s*\n/)[0] ?? "").length);
  return from.slice(brace, closing(code, brace) + 1);
}

/** Does this file ask who the caller is, by itself or by a function of the project that it calls? One step is followed, and no more. */
export function asksCaller(text: string, helpers: readonly Helper[] = []): boolean {
  if (checksCaller(text)) return true;
  const { code } = maskSource(text);
  return helpers.some((one) => new RegExp(`(?<![.\\w$])${one.name.replace(/[^\w$]/g, "")}\\s*\\(`).test(code) && CHECK.test(bodyOf(one.text, one.defined) ?? ""));
}

export interface GapInput {
  /** The routes of the Next.js app, as the inventory read them. */
  routes: readonly SourceRoute[];
  /** The middleware: its file, its text, the patterns of its matcher in words, and the routes that it runs for. Null: the app has none. */
  middleware: { file: string; text: string; runsAt: string[]; covers: readonly SourceRoute[] } | null;
  /** The text of the file of each route, and of each layout around a route, by path. A file that is not here was not read. */
  texts: ReadonlyMap<string, string>;
  /** The layouts and templates around each route, by the file of the route. */
  around: ReadonlyMap<string, readonly string[]>;
  /** The functions that each file imports from the project, by the path of the file. Absent: none was followed. */
  helpers?: ReadonlyMap<string, readonly Helper[]>;
}

export interface Gap {
  route: SourceRoute;
  /** `changes`: it answers a method that changes something. `beside`: it lies beside routes that are covered. */
  why: "changes" | "beside";
  methods: string[];
  /** A covered route in the same first folder, for the sentence. */
  beside?: string;
  /** The middleware runs for the route, and by its own conditions checks the caller only at addresses that start so. */
  only?: string[];
}

export interface GapResult {
  /** `none`: no middleware. `no-check`: it does not ask who the caller is, so that it leaves a route out says nothing. `compared`: the routes were compared. */
  state: "none" | "no-check" | "compared";
  gaps: Gap[];
  /** How many routes the middleware runs for, and how many it leaves out. */
  covered: number;
  left: number;
  /** Routes that were left out and whose file could not be read, so nothing is said of them. */
  unread: string[];
}

/** The folder that routes stand beside each other in: the first part of the address, and under `/api` the first two, since every handler of an app is under `/api`. */
/** Without the first parts that stand for a language or a tenant: `/[locale]/dashboard` is `/dashboard`. */
const named = (template: string): string => template.replace(/^(?:\/\{[^}]+\})+/, "") || "/";
const first = (template: string) => {
  // A part that is a value, such as a language, is no folder that routes share: every page of the app would lie beside every other.
  const parts = named(template).split("?")[0]?.split("/").filter(Boolean) ?? [];
  if (parts[0]?.startsWith("{")) return "";
  return parts[0] === "api" ? parts.slice(0, 2).join("/") : (parts[0] ?? "");
};
const same = (a: SourceRoute, b: SourceRoute) => a.file === b.file && a.template === b.template;

export function middlewareGaps(input: GapInput): GapResult {
  const { middleware, routes } = input;
  if (!middleware) return { state: "none", gaps: [], covered: 0, left: 0, unread: [] };
  // The middleware runs where its matcher says, and its check holds where its own conditions say.
  const narrow = narrowing(middleware.text);
  const ran = routes.filter((route) => middleware.covers.some((one) => same(one, route)));
  const covered = ran.filter((route) => checkedAt(route.template, narrow));
  const left = routes.filter((route) => !covered.includes(route));
  const asks = (file: string) => asksCaller(input.texts.get(file) ?? "", input.helpers?.get(file));
  if (!middlewareChecksCaller(middleware.text) && !asks(middleware.file)) return { state: "no-check", gaps: [], covered: covered.length, left: left.length, unread: [] };
  const gaps: Gap[] = [];
  const unread: string[] = [];
  for (const route of left) {
    // An address that the middleware lets through by name is open because a person wrote so.
    if (OPEN.test(route.template) || OPEN.test(named(route.template)) || narrow.open.some((one) => startsAt(route.template, one))) continue;
    const methods = route.methods.filter((method) => CHANGING.includes(method));
    const beside = first(route.template) === "" ? undefined : covered.find((one) => first(one.template) === first(route.template))?.template;
    const why = route.kind === "handler" && methods.length > 0 ? "changes" : beside !== undefined ? "beside" : null;
    if (why === null) continue;
    const text = input.texts.get(route.file);
    if (text === undefined) {
      unread.push(route.template);
      continue;
    }
    if (asks(route.file) || SIGNED.test(maskSource(text).code)) continue;
    // A layout that asks who the caller is does so for every page under it. A handler has no layout.
    if (route.kind === "page" && (input.around.get(route.file) ?? []).some(asks)) continue;
    gaps.push({ route, why, methods, ...(why === "beside" && beside !== undefined ? { beside } : {}), ...(ran.includes(route) ? { only: narrow.only } : {}) });
  }
  return { state: "compared", gaps: gaps.sort((a, b) => a.route.template.localeCompare(b.route.template) || a.route.file.localeCompare(b.route.file)), covered: covered.length, left: left.length, unread: unread.sort() };
}

const MOST_LINES = 8;

/** The lines of the file where the route answers, for the evidence: the first method that changes something, or the start of what the file exports. */
function shown(text: string, gap: Gap): { startLine: number; snippet: string } {
  const lines = text.split(/\r?\n/);
  const wanted = gap.methods.length > 0 ? new RegExp(`\\bexport\\s+(?:async\\s+)?(?:function\\s+|const\\s+)(?:${gap.methods.join("|")})\\b`) : /\bexport\s+default\b|\bexport\s+(?:async\s+)?function\s+GET\b/;
  const at = Math.max(0, lines.findIndex((line) => wanted.test(line)));
  return { startLine: at + 1, snippet: lines.slice(at, at + MOST_LINES).join("\n") };
}

const NOT_SEEN = "A rule compared the routes of the source with the matcher of its middleware and read these files as text. A function of the project that the route calls was read too, one step deep. A check that stands deeper, or under a name that is not known as a check, is not seen, and nothing was asked of the running target.";

export function gapDrafts(input: GapInput, gaps: readonly Gap[]): ObservationDraft[] {
  const middleware = input.middleware;
  if (!middleware) return [];
  return gaps.map((gap): ObservationDraft => {
    const { route } = gap;
    const { startLine, snippet } = shown(input.texts.get(route.file) ?? "", gap);
    const what = gap.why === "changes" ? `It answers ${gap.methods.join(", ")}, which changes something.` : `It lies beside ${gap.beside}, which the middleware does run for.`;
    return {
      tool: TOOL,
      ruleId: GAP_RULE,
      toolSeverity: null,
      // The route and its file, not its code: the finding is about where the route stands, and stays the same one when its code is edited.
      fingerprint: fingerprint({ kind: "file", category: "access_control", ruleFamily: GAP_RULE, path: route.file, code: route.template }),
      title: `The middleware checks the caller and does not ${gap.only ? "do so" : "run"} for ${route.template}: ${route.file}`,
      category: "access_control",
      cwe: "CWE-862",
      severity: "medium",
      severityReasons: [
        gap.why === "changes"
          ? "The application asks who the caller is in its middleware, and this route, which changes something, is answered without it. No check of the caller stands in the file of the route. Such a route is rated Medium."
          : "The application asks who the caller is in its middleware for the routes beside this one, and this route is answered without it. No check of the caller stands in its file. What the route hands out is not known to the rule, so it is rated Medium.",
        NOT_SEEN,
      ],
      // Two facts are established for a route that changes something. That a route beside covered ones needs a check is an assumption, and so is the reading of a condition in the middleware.
      confidence: gap.why === "changes" && !gap.only ? "medium" : "low",
      location: { kind: "file", value: route.file, line: startLine },
      description: [
        `${
          gap.only
            ? `${middleware.file} runs for the route ${route.template}, in ${route.file}, and its check of the caller does not: by its own conditions it checks only at addresses that start with ${gap.only.join(", ")}.`
            : `${middleware.file} checks who the caller is, and runs at: ${middleware.runsAt.join(", ")}. The route ${route.template}, in ${route.file}, is not among those addresses.`
        } ${what} No call that is known as a check of the caller stands in ${route.file}${route.kind === "page" ? ", nor in a layout around it" : ""}.`,
        NOT_SEEN,
      ].join("\n\n"),
      remediation: `${gap.only ? `Let the check in ${middleware.file} hold for this address too` : `Add the address to the matcher of ${middleware.file}`}, or ask who the caller is at the start of the route itself, and whether that person may do this. Where the route is meant to be open, nothing needs to change: say so by marking this finding as accepted.`,
      references: ["https://cwe.mitre.org/data/definitions/862.html"],
      evidence: { kind: "code", path: route.file, startLine, snippet, flaggedLine: startLine },
    };
  });
}
