import type { Expectation } from "@/lib/engine/access";
import { identifiers, routeOf } from "@/lib/engine/access-parts";
import { fingerprint } from "@/lib/engine/fingerprint";
import type { SourceRoute } from "@/lib/engine/routes";
import { GROUP_OF, GROUPS, type Group, KIND_WORDS, type Kind, type SeenKind, sensitiveIn } from "@/lib/engine/sensitive";
import type { ObservationDraft, Severity } from "@/lib/engine/types";

/**
 * What a visitor who is not signed in is handed (ROADMAP.md, Phase 4A, unauthenticated data exposure):
 * personal, financial, credential and internal information in pages, API answers and files.
 *
 * Only reads, only as a visitor, and only addresses that already answered a visitor during the crawl of
 * this scan: one address for each route, each asked once. No address is guessed and no identifier is
 * changed, so nothing is enumerated. An answer is looked at in memory and then dropped. What is kept is
 * the kinds, how many different values of each, and the names of the fields. Never a value.
 *
 * That something is public is not a finding by itself. One email address on a page is meant to be
 * there. It takes a credential, or several values of one kind. And then a person says whether a
 * visitor may have it: the decision in the access table. "May open it" means no finding. Until
 * somebody has decided, the finding has low confidence and says that a decision is needed.
 *
 * No database and no network of its own: the caller passes `ask`.
 */

const TOOL = "exposure";
export const RULE = "exposure:visitor-data";

/** How many routes are asked at most. */
export const MOST_ADDRESSES = 60;
/** How many different values of one kind it takes, where the kind is not a credential. */
export const SEVERAL = 3;

export interface ExposureAnswer {
  status: number;
  contentType: string;
  body: string;
  /** The body was longer than what is read of one. */
  truncated?: boolean;
  /** Why nothing was sent, or why the answer is not the target's. */
  blocked?: string;
}

export interface ExposureInput {
  baseUrl: string;
  /** Addresses that answered a visitor during the crawl with a 2xx. */
  reached: { url: string; contentType: string }[];
  source: SourceRoute[];
  /** What a person decided for a visitor, by route. */
  rules: { route: string; expected: Expectation }[];
  ask: (url: string) => Promise<ExposureAnswer>;
}

/** One route where a visitor was handed sensitive information. */
export interface Exposed {
  route: string;
  url: string;
  status: number;
  kinds: SeenKind[];
  /** What a person decided for a visitor. Null: nobody has. */
  expected: Expectation | null;
  /** The fingerprint of the finding. Null: a person said a visitor may open it, so there is none. */
  finding: string | null;
  /** In words, for the access table. */
  detail: string;
}

export interface ExposureResult {
  drafts: ObservationDraft[];
  exposed: Exposed[];
  /** How many routes were asked. */
  asked: number;
  requests: number;
  notes: string[];
}

/** An answer that can hold a record: a page, JSON, text. Not a picture, a script or a style sheet. */
export const readable = (contentType: string) => !/^(?:image|font|audio|video)\/|javascript|ecmascript|\/css|\/pdf|zip|octet-stream|wasm/i.test(contentType);

/** The route of an address, as the access table names it. */
export function routeFor(url: string, source: SourceRoute[] = []): string {
  return routeOf(url, identifiers({ url, headers: {} }, new Set(), source));
}

/** One address for each route: answers of an API first, then by name. The same in every scan of the same site. */
export function addressesOf(reached: ExposureInput["reached"], baseUrl: string, source: SourceRoute[] = []): { route: string; url: string }[] {
  const origin = new URL(baseUrl).origin;
  const rank = (type: string) => (/json|csv|xml/i.test(type) ? 0 : 1);
  const sorted = reached.filter((one) => URL.canParse(one.url) && new URL(one.url).origin === origin && readable(one.contentType)).sort((a, b) => rank(a.contentType) - rank(b.contentType) || a.url.localeCompare(b.url));
  const byRoute = new Map<string, string>();
  for (const one of sorted) {
    const route = routeFor(one.url, source);
    if (!byRoute.has(route)) byRoute.set(route, one.url);
  }
  return [...byRoute].map(([route, url]) => ({ route, url }));
}

/** How many different kinds about a person it takes for one record to count. */
export const KINDS_OF_ONE = 3;

/**
 * The kinds that count: a credential at once, anything else from several different values on. One
 * record counts too when it says several different things about a person: an email address, a phone
 * number and an identity number together are a record of somebody, where each alone is not.
 */
export function countable(seen: SeenKind[]): SeenKind[] {
  const ofPerson = seen.filter((one) => GROUP_OF[one.kind] === "personal" || GROUP_OF[one.kind] === "financial");
  return seen.filter((one) => GROUP_OF[one.kind] === "credential" || one.count >= SEVERAL || (ofPerson.length >= KINDS_OF_ONE && ofPerson.includes(one)));
}

const SEVERITY_OF: Record<Group, Severity> = { credential: "high", financial: "high", personal: "medium", internal: "low" };
/** An identity number opens more doors than an email address does. */
const severityOf = (kinds: SeenKind[]): Severity => {
  const all = kinds.map((one) => (one.kind === "id-number" ? "high" : SEVERITY_OF[GROUP_OF[one.kind]]));
  return all.includes("high") ? "high" : all.includes("medium") ? "medium" : "low";
};

const list = (words: string[]) => (words.length <= 1 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);
const groupsOf = (kinds: SeenKind[]) => GROUPS.filter((group) => kinds.some((one) => GROUP_OF[one.kind] === group));
const counted = (one: SeenKind, atLeast: boolean) => `${atLeast ? "at least " : ""}${one.count} ${KIND_WORDS[one.kind][one.count === 1 ? 0 : 1]}`;
const fieldsLine = (kind: Kind, fields: string[]) => (fields.length > 0 ? `${KIND_WORDS[kind][1]}: in the fields ${fields.slice(0, 8).join(", ")}${fields.length > 8 ? `, and ${fields.length - 8} more` : ""}` : null);

const REMEDIATION = "Decide whether a visitor is meant to have this. If not, make the address ask who is signed in before it answers, and send only the fields that the reader needs. If a password hash or a key was handed out, treat it as known to others: make the key new and have the passwords changed.";

function draftOf(exposed: Omit<Exposed, "finding" | "detail">, origin: string, truncated: boolean): ObservationDraft {
  const { route, url, status, kinds, expected } = exposed;
  const groups = list(groupsOf(kinds));
  const what = list(kinds.map((one) => counted(one, truncated)));
  const decided = expected !== null;
  const shown = new URL(url);
  const address = `${shown.origin}${shown.pathname}`;
  return {
    tool: TOOL,
    ruleId: RULE,
    toolSeverity: null,
    fingerprint: fingerprintOf(origin, route),
    title: decided ? `A visitor who is not signed in is handed ${groups} information` : `A visitor who is not signed in is handed ${groups} information. Is it meant to be public?`,
    category: "info_leak",
    cwe: "CWE-200",
    severity: severityOf(kinds),
    severityReasons: [
      `The answer to a visitor who is not signed in holds ${what}.`,
      decided
        ? expected === "refuse"
          ? "A person decided that a visitor must not open this address, and it opens."
          : "A person decided that a visitor may open this address but must not see private values, and they are in the answer."
        : "Nobody has said whether a visitor may have this, so the confidence is low. Say it in the access table of the target: then the next scan knows.",
      "The values were counted and not kept, and none was used.",
    ],
    confidence: decided ? "high" : "low",
    location: { kind: "url", value: address, method: "GET" },
    description: `The address ${address} answered a visitor who is not signed in with ${what}.${truncated ? " Only the first part of the answer was read, so there may be more." : ""} Qaphela asked for this address once, as the crawl found it, and for no other record. Whether the values are real and still in use was not looked at.`,
    remediation: REMEDIATION,
    references: ["https://cwe.mitre.org/data/definitions/200.html", "https://owasp.org/Top10/A01_2021-Broken_Access_Control/"],
    evidence: {
      kind: "text",
      text: [`GET ${address}`, `Status: ${status}`, `Signed in: no`, `In the answer: ${what}`, ...kinds.flatMap((one) => fieldsLine(one.kind, one.fields) ?? []), "Values: not kept"].join("\n"),
    },
  };
}

export const fingerprintOf = (origin: string, route: string) => fingerprint({ kind: "url", category: "info_leak", ruleFamily: RULE, url: `${origin}${route.split("?")[0]}`, method: "GET" });

export async function checkExposure(input: ExposureInput): Promise<ExposureResult> {
  const origin = new URL(input.baseUrl).origin;
  const drafts: ObservationDraft[] = [];
  const exposed: Exposed[] = [];
  const notes: string[] = [];
  let requests = 0;
  let blocked = 0;
  let cut = 0;

  const addresses = addressesOf(input.reached, input.baseUrl, input.source);
  if (addresses.length > MOST_ADDRESSES) notes.push(`A visitor reached ${addresses.length} routes during the crawl. The first ${MOST_ADDRESSES} were looked at.`);
  const asked = addresses.slice(0, MOST_ADDRESSES);

  for (const { route, url } of asked) {
    requests++;
    const answer = await input.ask(url);
    if (answer.blocked) {
      blocked++;
      continue;
    }
    // What the crawl got may be gone, or may need a session now. Then a visitor is not handed it.
    if (answer.status < 200 || answer.status >= 300 || !readable(answer.contentType)) continue;
    if (answer.truncated) cut++;
    const kinds = countable(sensitiveIn(answer.body));
    if (kinds.length === 0) continue;
    const expected = input.rules.find((rule) => rule.route === route)?.expected ?? null;
    const found = { route, url, status: answer.status, kinds, expected };
    const what = list(kinds.map((one) => counted(one, answer.truncated === true)));
    if (expected === "allow") {
      exposed.push({ ...found, finding: null, detail: `The answer holds ${what}. A person said a visitor may open this.` });
      continue;
    }
    const draft = draftOf(found, origin, answer.truncated === true);
    drafts.push(draft);
    exposed.push({ ...found, finding: draft.fingerprint, detail: `The answer holds ${what}.` });
  }

  const allowed = exposed.filter((one) => one.finding === null).length;
  if (allowed > 0) notes.push(`${allowed} ${allowed === 1 ? "route hands" : "routes hand"} a visitor such information, and a person has said that a visitor may open ${allowed === 1 ? "it" : "them"}: ${exposed.filter((one) => one.finding === null).map((one) => one.route).slice(0, 10).join(", ")}. No finding.`);
  if (cut > 0) notes.push(`${cut} of the answers ${cut === 1 ? "was" : "were"} longer than what is read of one. What comes after the first part was not looked at.`);
  if (blocked > 0) notes.push(`${blocked} of the ${requests} requests were not answered by the target: the proxy refused them, or nothing came back. What they would have shown is not known.`);
  return { drafts, exposed, asked: asked.length, requests, notes };
}
