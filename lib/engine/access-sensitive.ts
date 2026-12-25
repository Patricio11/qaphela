import { realWorldActive } from "@/scanner-images/egress-proxy/guard";
import type { Answer, Subject } from "./access";
import { reader, requestText, type TestedRequest } from "./access-findings";
import { fingerprint, routeTemplate } from "./fingerprint";
import type { ObservationDraft } from "./types";

/**
 * Routes that by their name move money, reach a person or change another system (the hard floor of the
 * egress proxy, `REACHES_WORLD` in `guard.ts`). No attack request is ever sent to one, so what a scan can
 * say of them is who is let in, and where a request was held back. Pure. Nothing here sends anything.
 */

const TOOL = "access";
const REFERENCE = "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/";
const NOT_SENT = "Qaphela saw this without sending a payment, a message or a call to another system: only reads were sent, and no attack request goes to such a route.";
const FIX =
  "Check on the server, before anything else in the handler, that the caller is signed in and holds the role or the permission this action needs, and refuse by default. For a route that moves money or sends a message, also check that the record it names belongs to the caller, and ask for a token against cross-site requests on every request that is more than a read.";

/** Does the name of this path or route say that it moves money, reaches a person or changes another system? */
export const sensitiveRoute = (route: string): boolean => realWorldActive(route.replace(/\{[^}]*\}/g, "0")) !== null;

/** `visitor`: it opens without signing in. `cross-role`: it opens for an ordinary account, and only higher accounts are led there. */
export type Exposure = "visitor" | "cross-role";

export interface Exposed {
  request: TestedRequest;
  viewer: Subject;
  /** Who is led there by the interface, and gets the same page. */
  reference: Subject;
  answer: Answer;
  exposure: Exposure;
}

/** A sensitive route gives a reader who is not led there the page that a reader who is led there gets. */
export function sensitiveDraft({ request, viewer, reference, answer, exposure }: Exposed): ObservationDraft {
  const who = exposure === "visitor" ? "a visitor who is not signed in" : reader(viewer);
  return {
    tool: TOOL,
    ruleId: "access:sensitive-route",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-sensitive-route", url: request.route, method: "GET" }),
    title: exposure === "visitor" ? "A route that moves money or reaches a person opens without signing in" : "A route that moves money or reaches a person opens for an account of a lower role",
    category: "access_control",
    cwe: exposure === "visitor" ? "CWE-306" : "CWE-285",
    location: { kind: "url", value: request.url, method: "GET" },
    severity: "high",
    severityReasons: [
      `By its name, ${request.route} moves money, reaches a person or changes another system.`,
      exposure === "visitor" ? `It gave a visitor the page that ${reference.label} gets, and no link leads a visitor there.` : `It gave ${viewer.label} the page that ${reference.label} gets, and only accounts of a higher role are led there.`,
      "Only the page was read. Whether the action behind it can be carried out by this reader was not tested, and is not tested by Qaphela.",
    ],
    confidence: "medium",
    description: [
      `${who.charAt(0).toUpperCase()}${who.slice(1)} opened ${request.route} twice and got the same content as ${reader(reference)}. An address beside it that does not exist answers differently, so this is the page itself and not a page for everybody. `,
      exposure === "visitor" ? "The interface shows this address only to a signed-in account. " : "The interface shows this address only to accounts of a higher role. ",
      "Hiding a link is not a check. ",
      NOT_SENT,
      " If the page is meant to be open to this reader, say so in the access table and it is not reported again.",
    ].join(""),
    remediation: FIX,
    references: [REFERENCE],
    evidence: {
      kind: "http",
      request: requestText(request, viewer),
      response: `HTTP ${answer.status}\ncontent-type: ${answer.contentType}\n\n(${answer.body.length} characters, in the same words as ${reference.label} gets. Not stored.)`,
    },
  };
}

/**
 * A route that another system calls: the callback of a payment provider, a webhook. It has to open without a session,
 * and what it must check instead (who sent the message) is the matter of `notify-gap.ts`.
 */
export const calledByAnotherSystem = (route: string): boolean => /(?:^|[/._-])(?:webhooks?|callbacks?|notify|notifications?|ipn|itn|postback|listener)(?:[/._-]|$)/i.test(route.split("?")[0] ?? route);

export interface Unlinked {
  request: TestedRequest;
  answer: Answer;
  /** Routes of the same section that turned the visitor away and let a test account in. */
  gatedBeside: string[];
}

/**
 * A sensitive route that is read from the source, that no page links to, and that opens for a visitor, in a section
 * whose other routes turn a visitor away. Nobody is led there, so there is no page of a rightful reader to compare
 * with: it is for a person to decide, and it says so.
 */
export function unlinkedDraft({ request, answer, gatedBeside }: Unlinked): ObservationDraft {
  const beside = [...gatedBeside].sort();
  return {
    tool: TOOL,
    ruleId: "access:sensitive-route-unlinked",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-sensitive-route-unlinked", url: request.route, method: "GET" }),
    title: "A route that moves money or reaches a person, and that no page links to, opens without signing in",
    category: "access_control",
    cwe: "CWE-306",
    location: { kind: "url", value: request.url, method: "GET" },
    severity: "medium",
    severityReasons: [
      `By its name, ${request.route} moves money, reaches a person or changes another system.`,
      `It gave a visitor a page of its own twice, and ${beside.length} other route(s) of the same section turned that visitor away.`,
      "No page links to it, so no test account is led there and there is no page of a rightful reader to compare with. Whether it is meant to be open is for a person to say.",
    ],
    confidence: "low",
    description: [
      `The source of the application has the route ${request.route}, and no page that the scan saw links to it. A visitor who is not signed in opened it twice and got the same page, which is not the page of an address that does not exist. `,
      `Other routes of the same section refuse a visitor and open for a signed-in test account: ${beside.slice(0, 5).join(", ")}${beside.length > 5 ? `, and ${beside.length - 5} more` : ""}. `,
      "A route that nobody links to is easy to forget when the checks are written, and it is found by anyone who reads the source or guesses the name. ",
      NOT_SENT,
      " If the page is meant to be open to a visitor, say so in the access table and it is not reported again.",
    ].join(""),
    remediation: FIX,
    references: [REFERENCE],
    evidence: {
      kind: "http",
      request: [`GET ${new URL(request.url).pathname} HTTP/1.1`, `host: ${new URL(request.url).host}`, "(no session)"].join("\n"),
      response: `HTTP ${answer.status}\ncontent-type: ${answer.contentType}\n\n(${answer.body.length} characters, the same at the second request. Not stored.)`,
    },
  };
}

export interface Gated {
  baseUrl: string;
  /** The routes, with what a visitor was answered at each. */
  routes: { route: string; example: string; status: number | null }[];
}

/** How many routes one finding names. */
const NAMED = 40;

/**
 * The sensitive routes of a target that turned a visitor away, as one finding for information: where
 * the money and the messages of this application are, and that each was asked for as a visitor.
 */
export function gatedDraft({ baseUrl, routes }: Gated): ObservationDraft {
  const origin = new URL(baseUrl).origin;
  const sorted = [...routes].sort((a, b) => a.route.localeCompare(b.route));
  const first = sorted[0];
  const asked = new URL(first?.example ?? baseUrl);
  return {
    tool: TOOL,
    ruleId: "access:sensitive-route-gated",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-sensitive-route-gated", url: `${origin}/`, method: "GET" }),
    title: "Routes that move money or reach a person turn a visitor away",
    category: "access_control",
    cwe: null,
    location: { kind: "url", value: `${origin}/`, method: "GET" },
    severity: "info",
    severityReasons: ["Each of these routes refused a visitor who is not signed in, which is what it should do.", "Nothing is wrong here as far as a read can tell. It is listed so that a person knows which routes were looked at, and which a test by hand should start with."],
    confidence: "high",
    description: [
      `${sorted.length} route(s) of this target move money, reach a person or change another system, by their name, and a signed-in test account opens them: `,
      sorted.slice(0, NAMED).map((one) => `${one.route}${one.status === null ? "" : ` (${one.status})`}`).join(", "),
      sorted.length > NAMED ? `, and ${sorted.length - NAMED} more. ` : ". ",
      "A visitor was refused at each. ",
      NOT_SENT,
      " What a signed-in account can do there with a record that is not its own is not tested by a read.",
    ].join(""),
    remediation: "Nothing has to be repaired. Keep the check on the server for each of these routes, and test by hand, on a system with test data, what a signed-in account of a lower role can do at them.",
    references: [REFERENCE],
    evidence: {
      kind: "http",
      request: [`GET ${asked.pathname} HTTP/1.1`, `host: ${asked.host}`, "(no session)"].join("\n"),
      response: `HTTP ${first?.status ?? "(no status)"}\n\n(The visitor was turned away. Nothing of the answer was stored.)`,
    },
  };
}

/** One request that the egress proxy held back, as far as a finding needs it. */
export interface HeldRequest {
  method: string;
  host: string;
  port: number;
  path: string;
  secure?: boolean;
  /** The label of the identity it was to be sent as. Absent: a visitor. */
  identity?: string;
}

/** How many held routes one step reports. */
export const MAX_HELD = 40;

/**
 * Requests that the proxy refused under the real-world floor, as findings: one for each method and
 * route. The caller hands over only requests whose method and address the crawl saw as a form or a call
 * of the target (`lib/scan/held.ts`), so the route is there and the reader is offered it. It was not sent, so nothing is known of what it would have done: info,
 * for a person to test by hand. The query and the body are never kept: they hold the scanner's payload.
 */
export function heldDrafts(held: HeldRequest[]): ObservationDraft[] {
  const seen = new Map<string, HeldRequest & { count: number; pathname: string }>();
  for (const one of held) {
    const pathname = one.path.split(/[?#]/)[0] ?? "";
    if (!sensitiveRoute(pathname)) continue;
    const method = one.method.toUpperCase();
    const key = `${method} ${one.host}:${one.port} ${routeTemplate(pathname)} ${one.identity ?? ""}`;
    const known = seen.get(key);
    if (known) known.count++;
    else if (seen.size < MAX_HELD) seen.set(key, { ...one, method, pathname, count: 1 });
  }
  return [...seen.values()].map((one): ObservationDraft => {
    const usual = one.secure ? 443 : 80;
    const origin = `${one.secure ? "https" : "http"}://${one.host}${one.port === usual ? "" : `:${one.port}`}`;
    const route = routeTemplate(one.pathname);
    const as = one.identity ?? "a visitor";
    return {
      tool: TOOL,
      ruleId: "access:sensitive-route-held",
      toolSeverity: null,
      fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-sensitive-route-held", url: route, method: one.method }),
      title: "A request to a route that moves money or reaches a person was held back, and the route is not tested",
      category: "access_control",
      cwe: null,
      location: { kind: "url", value: origin + one.pathname, method: one.method },
      severity: "info",
      severityReasons: [
        `By its name, ${route} moves money, reaches a person or changes another system.`,
        `The application offers it to ${as}: the crawl saw a form or a call of the target with this method at this address.`,
        "The request was not sent, so nothing is known of what the route does with it. That is why this is for information, and not a weakness.",
      ],
      confidence: "low",
      description: [
        `A ${one.method} to ${route} as ${as} was held back by the egress proxy${one.count > 1 ? `, ${one.count} times` : ""}: its address says that it moves money, reaches a person or changes another system. `,
        "Such a request is never sent, whatever was allowed for this target, because the people and the systems it would reach did not agree to a test. ",
        "The crawl saw a form or a call of the target with this method at this address. So Qaphela saw that the route is there and is offered to this reader without sending a payment or a message, and did not test it for injection, for a missing check of the caller or for a request from another site. ",
        "It needs a test by hand, on a system that holds only test data.",
      ].join(""),
      remediation: `Test ${route} by hand, with a sandbox of the payment or message provider: who may call it, whether the record it names must belong to the caller, and whether it asks for a token against cross-site requests. ${FIX}`,
      references: [REFERENCE],
      evidence: {
        kind: "http",
        request: [`${one.method} ${one.pathname} HTTP/1.1`, `host: ${one.host}${one.port === usual ? "" : `:${one.port}`}`, one.identity ? `(the session of ${one.identity})` : "(no session)", "(The query and the body are not kept.)"].join("\n"),
        response: "(Not sent. The egress proxy refused it: its address says that it moves money, reaches a person or changes another system.)",
      },
    };
  });
}
