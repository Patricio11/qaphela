import { fingerprint } from "./fingerprint";
import type { ObservationDraft } from "./types";

/**
 * A route of a Laravel app that no middleware checks the caller for, in an app that does check the
 * caller with middleware on other routes.
 *
 * Laravel asks who the caller is in middleware that a route or a group of routes names: `auth`,
 * `auth:sanctum`, `verified`, `can`. A route that is written outside the group is answered without it,
 * and nothing in the app says so. This reads the route list as the inventory read it, with the
 * middleware of each route: what its groups name, what the controller asks for itself, and what runs on
 * every request. A route is reported when no such middleware stands on it, and neither its controller
 * method, nor the constructor, nor the form request it takes asks who the caller is.
 *
 * It is the same comparison as the one for a Next.js middleware (middleware-gap.ts), and it has the
 * same bounds: a check is known by its name, and a check in a function that the method calls is not
 * seen. Nothing is run and nothing is asked of the running target.
 */

export const LARAVEL_GAP_RULE = "routes:laravel-route-without-auth";
const TOOL = "routes";

/** A route as it is defined, with what stands before its handler. */
export interface GuardedRoute {
  template: string;
  methods: string[];
  /** The file the route is written in. */
  file: string;
  /** Middleware of the route, its groups, its controller and of every request: names as written, and the classes behind them. */
  middleware: string[];
  /** Where the handler is written. Null: it is not in the repository, or nothing of the app answers. */
  handler: {
    name: string;
    file: string;
    line: number;
    /** The lines where it starts, for the evidence. */
    snippet: string;
    /** The code of the method or closure, and of the constructor of its class. Comments and the insides of texts are spaces. */
    code: string;
    /** The code of `authorize()` of each form request that the method takes. */
    requests: string[];
  } | null;
}

/** Middleware that asks who the caller is or what the caller may do, by the short names Laravel and its usual packages give it. */
const AUTH_NAME = /^(?:auth(?:\.[\w.-]+)?|verified|can|role|roles|permission|permissions|role_or_permission|ability|abilities|scope|scopes|password\.confirm|signed|admin|is_?admin|jwt(?:\.[\w.-]+)?|client)$/i;
/** The same by the name of the class. */
const AUTH_CLASS = /(?:^|\\)(?:Authenticate\w*|Authorize\w*|EnsureEmailIsVerified|ValidateSignature|RequirePassword|CheckAbilities|CheckForAnyAbility|CheckScopes|CheckForAnyScope|CheckClientCredentials\w*|\w*(?:Admin|Role|Permission)\w*)$/;
/** Calls that ask who the caller is, in the code of a controller. */
const CHECK = /\$this\s*->\s*authorize(?:Resource)?\s*\(|\bGate\s*::\s*(?:authorize|allows|denies|check|any|none|inspect)\s*\(|\bAuth\s*::\s*(?:user|check|id|guest|guard|authenticate)\b|\bauth\s*\(|->\s*user\s*\(\s*\)|->\s*(?:can|cannot|cant)\s*\(/;
/** A message of another system carries its own proof. */
const SIGNED = /\b(?:hash_equals|hash_hmac)\s*\(|\b(?:constructEvent|hasValidSignature|verifyHeader|verifySignature)\s*\(/;
/** Addresses that are open on purpose. */
const OPEN = /^\/(?:api\/)?(?:auth|login|log-in|logout|signin|sign-in|signup|sign-up|register|forgot-password|reset-password|password|email\/verify|verify-email|webhooks?|health|healthz|up|status|ping|sanctum|oauth|broadcasting|livewire|_ignition)(?:\/|$)|\/webhooks?(?:\/|$)|\/callback(?:\/|$)/i;
const CHANGING = ["POST", "PUT", "PATCH", "DELETE"];

export const isAuthMiddleware = (name: string): boolean => AUTH_NAME.test(name.split(":")[0] ?? "") || AUTH_CLASS.test(name);
/** `guest` says the route is for a caller who is not signed in. */
const forGuests = (route: GuardedRoute) => route.middleware.some((name) => /^guest$|(?:^|\\)RedirectIfAuthenticated$/.test(name.split(":")[0] ?? ""));

/** Does the handler ask who the caller is itself? A form request does when its `authorize()` is more than `return true`. */
export function handlerChecks(handler: NonNullable<GuardedRoute["handler"]>): boolean {
  return CHECK.test(handler.code) || handler.requests.some((code) => !/^\W*return\s+true\W*$/.test(code) && code.trim() !== "");
}

export interface LaravelGap {
  /** The routes of one address that one handler file answers. */
  route: GuardedRoute;
  methods: string[];
  why: "changes" | "beside";
  /** For `beside`: a route beside it that does carry such middleware. */
  beside?: string;
  /** The middleware that the app checks the caller with elsewhere, by name. */
  used: string[];
}

export interface LaravelGapResult {
  /** `none`: no routes. `no-check`: no route carries middleware that checks the caller, so nothing can be compared. */
  state: "none" | "no-check" | "compared";
  gaps: LaravelGap[];
  /** Routes that carry such middleware, and routes that do not. */
  covered: number;
  left: number;
  /** Routes without it whose handler is not in the repository, so nothing is said of them. */
  unread: string[];
}

const first = (template: string): string => {
  const parts = template.split("/").filter((part) => part !== "" && !part.startsWith("{"));
  return parts[0] === "api" ? parts.slice(0, 2).join("/") : (parts[0] ?? "");
};

export function laravelGaps(routes: readonly GuardedRoute[]): LaravelGapResult {
  if (routes.length === 0) return { state: "none", gaps: [], covered: 0, left: 0, unread: [] };
  const covered = routes.filter((route) => route.middleware.some(isAuthMiddleware));
  const left = routes.filter((route) => !covered.includes(route));
  if (covered.length === 0) return { state: "no-check", gaps: [], covered: 0, left: left.length, unread: [] };
  const used = [...new Set(covered.flatMap((route) => route.middleware.filter(isAuthMiddleware)))].sort().slice(0, 6);
  const found = new Map<string, LaravelGap>();
  const unread = new Set<string>();
  for (const route of left) {
    if (OPEN.test(route.template) || forGuests(route)) continue;
    const methods = route.methods.filter((method) => CHANGING.includes(method));
    const beside = first(route.template) === "" ? undefined : covered.find((one) => first(one.template) === first(route.template))?.template;
    const why = methods.length > 0 ? "changes" : beside !== undefined ? "beside" : null;
    if (why === null) continue;
    if (!route.handler) {
      unread.add(route.template);
      continue;
    }
    if (handlerChecks(route.handler) || SIGNED.test(route.handler.code)) continue;
    const key = `${route.template} ${route.handler.file}`;
    const known = found.get(key);
    // One address that one file answers is one finding: `PUT` and `DELETE` of a resource are not two.
    if (known) {
      known.methods = [...new Set([...known.methods, ...methods])];
      if (why === "changes") known.why = "changes";
    } else found.set(key, { route, methods, why, used, ...(beside !== undefined ? { beside } : {}) });
  }
  return {
    state: "compared",
    gaps: [...found.values()].sort((a, b) => a.route.template.localeCompare(b.route.template) || (a.route.handler?.file ?? "").localeCompare(b.route.handler?.file ?? "")),
    covered: covered.length,
    left: left.length,
    unread: [...unread].sort(),
  };
}

const NOT_SEEN = "A rule read the route list of the source with the middleware of each route, and the code of the handler as text. A check in a function that the handler calls, or under a name that is not known as a check, is not seen, and nothing was asked of the running target.";

export function laravelGapDrafts(gaps: readonly LaravelGap[]): ObservationDraft[] {
  return gaps.flatMap((gap): ObservationDraft[] => {
    const { route } = gap;
    const handler = route.handler;
    if (!handler) return [];
    const what = gap.why === "changes" ? `It answers ${gap.methods.join(", ")}, which changes something.` : `It lies beside ${gap.beside}, which does carry such middleware.`;
    const own = route.middleware.filter((name) => !name.includes("\\")).slice(0, 8);
    return [
      {
        tool: TOOL,
        ruleId: LARAVEL_GAP_RULE,
        toolSeverity: null,
        // The route and the file of its handler, not its code: the finding stays the same one when the code is edited.
        fingerprint: fingerprint({ kind: "file", category: "access_control", ruleFamily: LARAVEL_GAP_RULE, path: handler.file, code: route.template }),
        title: `No middleware checks the caller for ${route.template}: ${handler.file}`,
        category: "access_control",
        cwe: "CWE-862",
        severity: "medium",
        severityReasons: [
          gap.why === "changes"
            ? "The application asks who the caller is in middleware on other routes, and this route, which changes something, carries none of it. No check of the caller stands in its handler. Such a route is rated Medium."
            : "The application asks who the caller is in middleware on the routes beside this one, and this route carries none of it. No check of the caller stands in its handler. What the route hands out is not known to the rule, so it is rated Medium.",
          NOT_SEEN,
        ],
        // Two facts are established for a route that changes something. That a route beside guarded ones needs a check is an assumption.
        confidence: gap.why === "changes" ? "medium" : "low",
        location: { kind: "file", value: handler.file, line: handler.line },
        description: [
          `The routes of this application check who the caller is with middleware: ${gap.used.join(", ")}. The route ${route.template}, written in ${route.file} and answered by ${handler.name}, carries ${own.length > 0 ? `only: ${own.join(", ")}` : "no middleware of its own"}. ${what} No call that is known as a check of the caller stands in the handler, in the constructor of its class, or in a form request that it takes.`,
          NOT_SEEN,
        ].join("\n\n"),
        remediation: `Put the route inside the group that carries the middleware, or name the middleware on the route in ${route.file}. Where the caller must also be allowed to do this, ask so in the handler, with a policy or a gate. Where the route is meant to be open, nothing needs to change: say so by marking this finding as accepted.`,
        references: ["https://cwe.mitre.org/data/definitions/862.html"],
        evidence: { kind: "code", path: handler.file, startLine: handler.line, snippet: handler.snippet, flaggedLine: handler.line },
      },
    ];
  });
}
