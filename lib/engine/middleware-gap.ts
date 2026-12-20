import { fingerprint } from "./fingerprint";
import type { SourceRoute } from "./routes";
import { maskSource } from "./source-text";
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
 *   - its matcher does not name the route,
 *   - the route changes something (it answers POST, PUT, PATCH or DELETE), or it lies beside routes
 *     that the middleware does cover, in the same first folder of the address (under /api, the first two),
 *   - no such check stands in the file of the route, nor in a layout around it,
 *   - and it is not a route that must be open: signing in, signing up, a message of another system.
 *
 * It cannot see a check in a function that the route calls. The finding says so, and is never more
 * than medium sure. Nothing is run and nothing is asked of the running target.
 */

const TOOL = "routes";
export const GAP_RULE = "routes:next-middleware-gap";

/** Calls that ask who the caller is, by the names that Next.js apps and their sign-in libraries use. */
const CHECK = /\b(?:auth|getSession|getServerSession|verifySession|currentUser|getCurrentUser|getUser|requireUser|requireAuth|requireSession|requireRole|requireAdmin|authorize|assertCan|checkPermission|protect|getToken|verifyToken|verifyJwt|jwtVerify|validateRequest|withAuth|clerkMiddleware|authMiddleware|updateSession)\s*\(/i;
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

export interface GapInput {
  /** The routes of the Next.js app, as the inventory read them. */
  routes: readonly SourceRoute[];
  /** The middleware: its file, its text, the patterns of its matcher in words, and the routes that it runs for. Null: the app has none. */
  middleware: { file: string; text: string; runsAt: string[]; covers: readonly SourceRoute[] } | null;
  /** The text of the file of each route, and of each layout around a route, by path. A file that is not here was not read. */
  texts: ReadonlyMap<string, string>;
  /** The layouts and templates around each route, by the file of the route. */
  around: ReadonlyMap<string, readonly string[]>;
}

export interface Gap {
  route: SourceRoute;
  /** `changes`: it answers a method that changes something. `beside`: it lies beside routes that are covered. */
  why: "changes" | "beside";
  methods: string[];
  /** A covered route in the same first folder, for the sentence. */
  beside?: string;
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
const first = (template: string) => {
  const parts = template.split("?")[0]?.split("/").filter(Boolean) ?? [];
  return parts[0] === "api" ? parts.slice(0, 2).join("/") : (parts[0] ?? "");
};
const same = (a: SourceRoute, b: SourceRoute) => a.file === b.file && a.template === b.template;

export function middlewareGaps(input: GapInput): GapResult {
  const { middleware, routes } = input;
  if (!middleware) return { state: "none", gaps: [], covered: 0, left: 0, unread: [] };
  const covered = routes.filter((route) => middleware.covers.some((one) => same(one, route)));
  const left = routes.filter((route) => !covered.includes(route));
  if (!middlewareChecksCaller(middleware.text)) return { state: "no-check", gaps: [], covered: covered.length, left: left.length, unread: [] };
  const gaps: Gap[] = [];
  const unread: string[] = [];
  for (const route of left) {
    if (OPEN.test(route.template)) continue;
    const methods = route.methods.filter((method) => CHANGING.includes(method));
    const beside = first(route.template) === "" ? undefined : covered.find((one) => first(one.template) === first(route.template))?.template;
    const why = route.kind === "handler" && methods.length > 0 ? "changes" : beside !== undefined ? "beside" : null;
    if (why === null) continue;
    const text = input.texts.get(route.file);
    if (text === undefined) {
      unread.push(route.template);
      continue;
    }
    if (checksCaller(text) || SIGNED.test(maskSource(text).code)) continue;
    // A layout that asks who the caller is does so for every page under it. A handler has no layout.
    if (route.kind === "page" && (input.around.get(route.file) ?? []).some((file) => checksCaller(input.texts.get(file) ?? ""))) continue;
    gaps.push({ route, why, methods, ...(why === "beside" && beside !== undefined ? { beside } : {}) });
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

const NOT_SEEN = "A rule compared the routes of the source with the matcher of its middleware and read these files as text. A check in a function that the route calls is not seen, and nothing was asked of the running target.";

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
      title: `The middleware checks the caller and does not run for ${route.template}: ${route.file}`,
      category: "access_control",
      cwe: "CWE-862",
      severity: "medium",
      severityReasons: [
        gap.why === "changes"
          ? "The application asks who the caller is in its middleware, and this route, which changes something, is answered without it. No check of the caller stands in the file of the route. Such a route is rated Medium."
          : "The application asks who the caller is in its middleware for the routes beside this one, and this route is answered without it. No check of the caller stands in its file. What the route hands out is not known to the rule, so it is rated Medium.",
        NOT_SEEN,
      ],
      // Two facts are established for a route that changes something. That a route beside covered ones needs a check is an assumption.
      confidence: gap.why === "changes" ? "medium" : "low",
      location: { kind: "file", value: route.file, line: startLine },
      description: [
        `${middleware.file} checks who the caller is, and runs at: ${middleware.runsAt.join(", ")}. The route ${route.template}, in ${route.file}, is not among those addresses. ${what} No call that is known as a check of the caller stands in ${route.file}${route.kind === "page" ? ", nor in a layout around it" : ""}.`,
        NOT_SEEN,
      ].join("\n\n"),
      remediation: `Add the address to the matcher of ${middleware.file}, or ask who the caller is at the start of the route itself, and whether that person may do this. Where the route is meant to be open, nothing needs to change: say so by marking this finding as accepted.`,
      references: ["https://cwe.mitre.org/data/definitions/862.html"],
      evidence: { kind: "code", path: route.file, startLine, snippet, flaggedLine: startLine },
    };
  });
}
