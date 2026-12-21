import { asksForPassword, similarity } from "@/lib/engine/access-parts";
import type { Expectation } from "@/lib/engine/access";
import { fingerprint } from "@/lib/engine/fingerprint";
import { type GuardedRoute, isAuthMiddleware, LARAVEL_GAP_RULE, laravelGaps } from "@/lib/engine/laravel-gap";
import { checkedAt, GAP_RULE, type GapInput, middlewareGaps, narrowing } from "@/lib/engine/middleware-gap";
import { looksLikeAction, matchesTemplate, type SourceRoute } from "@/lib/engine/routes";
import { DEBUG_RULE, openFindings, yiiOpen } from "@/lib/engine/notify-gap";
import type { ObservationDraft } from "@/lib/engine/types";
import { YII_GAP_RULE, type YiiGuarded, yiiGaps, yiiWrites } from "@/lib/engine/yii-gap";
import { routeFor } from "./exposure";

/**
 * What the source rules report, asked of the running target as a visitor.
 *
 * The rules of the step `routes` read the source and say "no check of the caller stands before this
 * route". They cannot say whether the running target hands the route to somebody who is not signed in: a
 * check can stand where a rule does not see it, and a route of the source may not be reachable at all.
 * This asks. One GET for each reported route that only reads, as a visitor, and then two controls:
 *
 *   - an address beside it that does not exist. Where that gets the same page, the answer says nothing.
 *   - a page of the same application that a check does stand before, by the same reading of the source.
 *     Where the target refuses a visitor there and not here, the finding of the source is confirmed.
 *
 * Only reads, and only what the source says is a read: a route whose code writes, that takes no GET,
 * whose name says that it does something, or that the source reader found to change something when it
 * is opened, is listed and not asked (Rule 7). No identifier is guessed: a route that names a record is
 * asked only at an address of it that the crawl of this scan saw. Of an answer nothing is kept but its
 * status, its type and its length.
 *
 * No database and no network of its own: the caller passes `ask`.
 */

const TOOL = "route-visitor";
export const VISITOR_RULE = "route-visitor:opens-without-sign-in";
/** How many reported routes are asked at most. */
export const MOST_ASKED = 40;
/** Alike enough to be the same page. */
const SAME = 0.9;

/** One route that a source rule reported, as far as this check needs it. */
export interface VisitorCandidate {
  framework: "Yii 2" | "Laravel" | "Next.js";
  /** The rule of the source that reported it. */
  rule: string;
  /** As the source names it. */
  name: string;
  /** Its address, with `{id}` for what the caller names. */
  template: string;
  /** Where it is written. */
  file: string;
  line?: number;
  /** Why it is not asked. Absent: it only reads. */
  held?: string;
  /** Pages of the same application that a check does stand before and that only read, the nearest first. */
  controls: string[];
}

/** Names that say a GET does something, besides those of `looksLikeAction`. */
const DOES = /(?:^|[^a-z])(?:log-?out|sign-?out|delete|remove|destroy|reset|clear|flush|purge|cancel|revoke|toggle|switch|impersonate|resend|retry|capture|settle|payout|disburse)(?:[^a-z]|$)/i;
const named = (template: string) => template.replace(/\{[^}]*\}/g, "");
const actionLike = (template: string) => looksLikeAction(template) || DOES.test(named(template));
const fixed = (template: string) => !template.includes("{");
const BY_NAME = "its name says that it does something, and a GET could start it";
const changed = (template: string, routes: readonly SourceRoute[]) => routes.find((one) => one.template === template)?.changes;
const top = <T>(list: T[], rank: (one: T) => number, most = 3): T[] => [...list].sort((a, b) => rank(a) - rank(b)).slice(0, most);

/** Why a route is not opened, as far as its address and the inventory say. */
function heldBy(template: string, routes: readonly SourceRoute[]): string | undefined {
  const changes = changed(template, routes);
  if (changes) return `the source says that opening it changes something: ${changes}`;
  return actionLike(template) ? BY_NAME : undefined;
}

/** The actions that the Yii rule reports (lib/engine/yii-gap.ts). `routes`: the inventory of the source. */
export function yiiCandidates(actions: readonly YiiGuarded[], routes: readonly SourceRoute[] = []): VisitorCandidate[] {
  const reads = (one: YiiGuarded) => (one.methods.length === 0 || one.methods.includes("GET")) && (one.builtin === null || one.builtin === "index" || one.builtin === "view") && one.handler !== null && !yiiWrites(one.handler.code);
  const guarded = actions.filter((one) => one.filters.length > 0 && reads(one) && one.needs.length === 0 && fixed(one.template) && heldBy(one.template, routes) === undefined);
  const candidate = (action: YiiGuarded, rule: string, writes: boolean, beside?: string): VisitorCandidate => {
    const held = writes || !reads(action) ? "its code writes something, or it takes no GET" : heldBy(action.template, routes);
    const controls = top(guarded, (one) => (one.template === beside ? 0 : one.file === action.file ? 1 : one.group === action.group ? 2 : 3)).map((one) => one.template);
    return { framework: "Yii 2", rule, name: action.route, template: action.template, file: action.handler?.file ?? action.file, ...(action.handler ? { line: action.handler.line } : {}), ...(held ? { held } : {}), controls };
  };
  // And the pages that print what the server knows of itself (lib/engine/notify-gap.ts): whether such a page is deployed is what a visitor can tell.
  const printing = openFindings(yiiOpen(actions)).flatMap((one) => (one.rule === DEBUG_RULE ? actions.filter((action) => action.route === one.handler.name) : []));
  return [...yiiGaps(actions).gaps.map(({ action, why, beside }) => candidate(action, YII_GAP_RULE, why === "changes", beside)), ...printing.map((action) => candidate(action, DEBUG_RULE, false))];
}

const firstPart = (template: string) => named(template).split("?")[0]?.split("/").filter(Boolean)[0] ?? "";

/** The routes that the Laravel rule reports (lib/engine/laravel-gap.ts). `folder`: where the app lives below the address of the target. */
export function laravelCandidates(guarded: readonly GuardedRoute[], routes: readonly SourceRoute[] = [], folder = ""): VisitorCandidate[] {
  const at = (template: string) => (folder === "" ? template : folder + (template === "/" ? "" : template));
  const taken = (route: GuardedRoute) => route.methods.includes("GET");
  const checked = guarded.filter((route) => route.middleware.some(isAuthMiddleware) && taken(route) && fixed(route.template) && heldBy(at(route.template), routes) === undefined);
  return laravelGaps(guarded).gaps.map(({ route, beside }): VisitorCandidate => {
    // One address that one file answers is one finding. Its GET can be a route of its own beside the one that changes something.
    const read = guarded.find((one) => one.template === route.template && taken(one) && !one.middleware.some(isAuthMiddleware) && one.handler?.file === route.handler?.file);
    // `Route::any` and `Route::match`: one handler for the GET and for what changes.
    const mixed = read?.methods.some((method) => ["POST", "PUT", "PATCH", "DELETE"].includes(method));
    const held = !read ? "it takes no GET" : mixed ? "one handler answers its GET and the methods that change something" : heldBy(at(route.template), routes);
    const controls = top(checked, (one) => (one.template === beside ? 0 : firstPart(one.template) === firstPart(route.template) ? 1 : 2)).map((one) => at(one.template));
    const handler = (read ?? route).handler;
    return { framework: "Laravel", rule: LARAVEL_GAP_RULE, name: route.template, template: at(route.template), file: handler?.file ?? route.file, ...(handler ? { line: handler.line } : {}), ...(held ? { held } : {}), controls };
  });
}

/** The routes that the rule for a Next.js middleware reports (lib/engine/middleware-gap.ts). */
export function nextCandidates(input: GapInput, routes: readonly SourceRoute[] = input.routes): VisitorCandidate[] {
  const { middleware } = input;
  if (!middleware) return [];
  const narrow = narrowing(middleware.text);
  const taken = (route: SourceRoute) => route.kind === "page" || route.methods.includes("GET");
  const covered = input.routes.filter((route) => middleware.covers.some((one) => one.file === route.file && one.template === route.template) && checkedAt(route.template, narrow) && taken(route) && fixed(route.template) && route.rest === undefined && heldBy(route.template, routes) === undefined);
  return middlewareGaps(input).gaps.map(({ route, beside }): VisitorCandidate => {
    const held = !taken(route) ? "it takes no GET" : route.rest !== undefined ? "its address takes any number of parts, so none of them is its own" : heldBy(route.template, routes);
    const controls = top(covered, (one) => (one.template === beside ? 0 : firstPart(one.template) === firstPart(route.template) ? 1 : 2)).map((one) => one.template);
    return { framework: "Next.js", rule: GAP_RULE, name: route.template, template: route.template, file: route.file, ...(held ? { held } : {}), controls };
  });
}

export interface VisitorAnswer {
  status: number;
  contentType: string;
  body: string;
  /** Why nothing was sent, or why the answer is not the target's. */
  blocked?: string;
}

export interface VisitorInput {
  baseUrl: string;
  candidates: readonly VisitorCandidate[];
  /** Addresses that answered somebody during the crawl of this scan with a 2xx. An address of a record is taken from here, and never made up. */
  seen: readonly string[];
  /** The inventory of the source, for the name of a route in the access table. */
  source?: SourceRoute[];
  /** What a person decided for a visitor, by route. */
  rules?: readonly { route: string; expected: Expectation }[];
  /** One GET as a visitor. */
  ask: (url: string) => Promise<VisitorAnswer>;
  /** A part of an address that nothing answers to. */
  random: () => string;
}

/** How one reported route ended. */
export type VisitorOutcome = "opens" | "refused" | "unclear" | "held" | "no-address" | "allowed" | "not-asked";

export interface VisitorRow {
  candidate: VisitorCandidate;
  outcome: VisitorOutcome;
  /** In words, for the log. */
  detail: string;
  /** The status of the answer, where one came. */
  status?: number;
  /** The target refused a visitor at a guarded page, and not here. */
  proven?: boolean;
}

export interface VisitorResult {
  drafts: ObservationDraft[];
  rows: VisitorRow[];
  requests: number;
}

const ok = (answer: VisitorAnswer) => !answer.blocked && answer.status >= 200 && answer.status < 300;
/** The target sends a visitor away, or says that it will not answer one. */
const refuses = (answer: VisitorAnswer) => !answer.blocked && ((answer.status >= 300 && answer.status < 400) || answer.status === 401 || answer.status === 403);

/** Does an address belong to a template, with everything that the template wants named? */
export function fits(template: string, url: string, origin: string): boolean {
  if (!URL.canParse(url)) return false;
  const parsed = new URL(url);
  if (parsed.origin !== origin || !matchesTemplate(template, parsed.pathname + parsed.search)) return false;
  for (const [name, value] of new URLSearchParams(template.split("?")[1] ?? "")) if (value.startsWith("{") && !parsed.searchParams.get(name)) return false;
  return true;
}

/** An address beside this one that nothing answers to: the last part of its name is replaced. */
export function nowhereBeside(template: string, url: string, random: string): string {
  const parsed = new URL(url);
  // Yii without pretty addresses names the page in a parameter: `/index.php?r=order/view`.
  const naming = [...new URLSearchParams(template.split("?")[1] ?? "")].find(([, value]) => !value.startsWith("{") && value !== "");
  if (naming) {
    const parts = (parsed.searchParams.get(naming[0]) ?? naming[1]).split("/");
    parsed.searchParams.set(naming[0], [...parts.slice(0, -1), random].join("/"));
    // As the application writes it: the slash of a page's name is not encoded.
    parsed.search = parsed.search.replace(/%2F/gi, "/");
    return parsed.toString();
  }
  const parts = parsed.pathname.split("/").filter(Boolean);
  parsed.pathname = `/${[...parts.slice(0, -1), random].join("/")}`;
  return parsed.toString();
}

const shownPath = (url: string) => new URL(url).pathname;
const sizeOf = (answer: VisitorAnswer) => `${Buffer.byteLength(answer.body)} bytes`;

function draftOf(candidate: VisitorCandidate, url: string, answer: VisitorAnswer, control: { template: string; status: number } | null, nowhere: VisitorAnswer): ObservationDraft {
  const parsed = new URL(url);
  const address = `${parsed.origin}${parsed.pathname}${parsed.search}`;
  const where = `${candidate.file}${candidate.line ? `:${candidate.line}` : ""}`;
  const proven = control !== null;
  const nowhereSaid = nowhere.blocked ? "could not be asked" : `answered ${nowhere.status}`;
  return {
    tool: TOOL,
    ruleId: VISITOR_RULE,
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: VISITOR_RULE, url: address, method: "GET" }),
    title: `A visitor who is not signed in opens ${candidate.name}, which no check of the source stands before`,
    category: "access_control",
    cwe: "CWE-862",
    severity: "medium",
    severityReasons: [
      `A rule of the source reported that no check of the caller stands before ${candidate.name} (${where}), and the running target answered a visitor there with ${answer.status}.`,
      proven
        ? `The same target refused a visitor at ${control.template} with ${control.status}, a page that a check does stand before by the same reading of the source. So it does send visitors away, and not here.`
        : "No page that a check stands before could be asked as a control, or the target did not refuse a visitor there. That this page opens is seen. That it is the missing check which opens it is not, so the confidence is medium.",
      "Whether a visitor is meant to have this page is not known to the check. What it hands out was not kept, and it is rated Medium as the finding of the source is.",
    ],
    confidence: proven ? "high" : "medium",
    location: { kind: "url", value: address, method: "GET" },
    description: [
      `The source of this ${candidate.framework} application was read, and the rule ${candidate.rule} reported ${candidate.name}: no filter or middleware that asks who the caller is stands before it, and no such check is in its code (${where}). The source says that it only reads, so it was asked for once, with a GET, by a visitor who is not signed in. It answered ${answer.status} with ${sizeOf(answer)} of ${answer.contentType || "no named type"}.`,
      `Two controls were asked the same way. An address beside it that does not exist ${nowhereSaid}, and not with the same page. ${proven ? `${control.template}, which a check does stand before, answered ${control.status}: the target refuses a visitor there.` : "A guarded page that refuses a visitor was not found to compare with."}`,
      "Nothing was sent but these reads, no identifier was guessed, and nothing of the answers was kept but status, type and length.",
    ].join("\n\n"),
    remediation: "Decide whether a visitor is meant to have this page. If not, put the check before it that the guarded pages of the application have, as the finding of the source says for its framework, and scan again: the page must then send a visitor away. If it is meant to be open, say so in the access table of the target or mark this finding as accepted.",
    references: ["https://cwe.mitre.org/data/definitions/862.html", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
    evidence: {
      kind: "http",
      request: `GET ${parsed.pathname}${parsed.search}\n(as a visitor: no cookie and no token)`,
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType || "(none)"}`, `(${sizeOf(answer)}, not kept)`, "", `Control, an address beside it that does not exist: ${nowhere.blocked ? "not asked" : `HTTP ${nowhere.status}`}`, `Control, a guarded page (${control?.template ?? "none"}): ${control ? `HTTP ${control.status}` : "not refused, or not asked"}`].join("\n"),
    },
    ...(proven ? { verification: "verified" as const } : {}),
  };
}

export async function checkVisitor(input: VisitorInput): Promise<VisitorResult> {
  const origin = new URL(input.baseUrl).origin;
  const answers = new Map<string, Promise<VisitorAnswer>>();
  let requests = 0;
  const ask = (url: string) => {
    const known = answers.get(url);
    if (known) return known;
    requests++;
    const asked = input.ask(url);
    answers.set(url, asked);
    return asked;
  };
  const seen = [...new Set(input.seen)].sort();
  const at = (template: string) => (fixed(template) ? new URL(template, origin).toString() : (seen.find((url) => fits(template, url, origin)) ?? null));

  const rows: VisitorRow[] = [];
  const drafts: ObservationDraft[] = [];
  const done = new Set<string>();
  let asked = 0;
  for (const candidate of input.candidates) {
    if (done.has(candidate.template)) continue;
    done.add(candidate.template);
    const row = (outcome: VisitorOutcome, detail: string, more: Partial<VisitorRow> = {}) => void rows.push({ candidate, outcome, detail, ...more });
    if (candidate.held) {
      row("held", `Not asked for, ${candidate.held}.`);
      continue;
    }
    const url = at(candidate.template);
    if (url === null) {
      row("no-address", "Not asked for: its address names a record, the crawl of this scan saw no address of it, and none is guessed.");
      continue;
    }
    if (input.rules?.find((rule) => rule.route === routeFor(url, input.source ?? []))?.expected === "allow") {
      row("allowed", "Not asked for: a person said in the access table that a visitor may open it.");
      continue;
    }
    if (asked >= MOST_ASKED) {
      row("not-asked", `Not asked for: this check asks for ${MOST_ASKED} reported routes at most in one scan.`);
      continue;
    }
    asked++;
    const answer = await ask(url);
    if (answer.blocked) {
      row("not-asked", `Not asked: ${answer.blocked}.`);
      continue;
    }
    const status = answer.status;
    if (refuses(answer)) {
      row("refused", `The target answered a visitor with ${status}. A check that the rule of the source did not see stands before it, on this target.`, { status });
      continue;
    }
    if (!ok(answer)) {
      row("unclear", status === 404 ? "The target answered 404: the route of the source is not at this address of the target, so nothing is known." : `The target answered ${status}, which says nothing about who may open it.`, { status });
      continue;
    }
    if (answer.body.trim() === "") {
      row("unclear", `The target answered ${status} with nothing in it.`, { status });
      continue;
    }
    if (asksForPassword(answer.body)) {
      row("unclear", `The target answered ${status} with a page that asks for a password, which may be its sign-in page.`, { status });
      continue;
    }
    const nowhere = await ask(nowhereBeside(candidate.template, url, input.random()));
    if (ok(nowhere) && similarity(answer.body, nowhere.body) >= SAME) {
      row("unclear", `The target answered ${status} with the same page as an address that does not exist.`, { status });
      continue;
    }
    let control: { template: string; status: number } | null = null;
    let same: string | null = null;
    for (const template of candidate.controls) {
      const guarded = await ask(new URL(template, origin).toString());
      if (refuses(guarded)) {
        control = { template, status: guarded.status };
        break;
      }
      if (ok(guarded) && similarity(answer.body, guarded.body) >= SAME) same = template;
    }
    if (control === null && same !== null) {
      row("unclear", `The target answered ${status} with the same page as it gives a visitor at ${same}, which a check stands before: it may be how this target refuses.`, { status });
      continue;
    }
    drafts.push(draftOf(candidate, url, answer, control, nowhere));
    row("opens", control ? `A visitor opens it (${status}), and the target refused a visitor at ${control.template} (${control.status}).` : `A visitor opens it (${status}). No guarded page refused a visitor to compare with.`, { status, proven: control !== null });
  }
  return { drafts, rows, requests };
}

/** For the log: the address of a row without what its query carries. */
export const rowLine = (row: VisitorRow): string => `${row.candidate.name} (${shownPath(new URL(row.candidate.template, "http://x").toString())}): ${row.detail}`;
