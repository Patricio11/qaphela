import type { Answer, Subject } from "./access";
import { collectionOf, type Identifier, type IdKind, maskedBody, type ReadRequest, shapeOf } from "./access-parts";
import { fingerprint } from "./fingerprint";
import { roleAt } from "./path-facts";
import type { Fact, ObservationDraft } from "./types";

/** How a proven access problem is written down. Pure. Says what was shown, to whom, and what was not tested. */

const TOOL = "access";

/** BOLA, BFLA and BOPLA in the OWASP API list: a record, a function, a value inside a record. */
export type LeakKind = "object" | "function" | "field";

const KIND_TEXT: Record<LeakKind, { title: string; cwe: string; what: string; fix: string; reference: string }> = {
  object: {
    title: "A record can be read by someone it does not belong to",
    cwe: "CWE-639",
    what: "The server finds the record by the identifier in the request and does not check whose it is.",
    fix: "On the server, look the record up together with its owner, so that nothing is found when it belongs to someone else, and answer 404. Do it in one place that every route for this record uses.",
    reference: "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/",
  },
  function: {
    title: "A page or function answers an account it is not meant for",
    cwe: "CWE-285",
    what: "The interface does not show this address to that reader, but the server answers it all the same. Hiding a link is not a check.",
    fix: "Check the role on the server, on every route of this area, before anything is read. Refuse by default, and let each route say who may use it.",
    reference: "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/",
  },
  field: {
    title: "An answer carries a private value to someone who should not have it",
    cwe: "CWE-213",
    what: "The address itself may be meant to be shared, but its answer includes a value that belongs to one account only.",
    fix: "List the fields each reader may see and return only those, instead of the whole record. A value the page does not display is still sent.",
    reference: "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/",
  },
};

const HARD_TO_GUESS = " The identifier is hard to guess, but identifiers leak through links, logs and other answers, so it does not replace the check.";
const ID_NOTE: Record<IdKind, string> = {
  integer: " The identifier is a counting number, so other identifiers are easy to guess. That makes the missing check easier to abuse. Hiding the numbers would not repair it.",
  name: " The identifier is a readable name, so others are easy to guess. That makes the missing check easier to abuse. Hiding the names would not repair it.",
  uuid: HARD_TO_GUESS,
  hex: HARD_TO_GUESS,
};

export interface TestedRequest extends ReadRequest {
  route: string;
  ids: Identifier[];
}

export const reader = (subject: Subject) => (subject.id === null ? "a visitor who is not signed in" : subject.role === "" ? subject.label : `${subject.label} (${subject.role})`);

export function requestText(request: ReadRequest, viewer: Subject): string {
  const url = new URL(request.url);
  return [`GET ${url.pathname}${url.search} HTTP/1.1`, `host: ${url.host}`, ...Object.entries(request.headers).map(([name, value]) => `${name}: ${value}`), viewer.id === null ? "(no session)" : `(the session of ${viewer.label})`].join("\n");
}

function common(kind: LeakKind, request: TestedRequest) {
  const text = KIND_TEXT[kind];
  const last = request.ids.at(-1);
  const param = last && last.where !== "path" ? last.at : undefined;
  return {
    tool: TOOL,
    ruleId: `access:${kind}`,
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: `access-${kind}`, url: request.route, method: "GET", param }),
    title: text.title,
    category: "access_control" as const,
    cwe: text.cwe,
    location: { kind: "url" as const, value: request.url, method: "GET", ...(param ? { param } : {}) },
    remediation: text.fix,
    references: [text.reference],
  };
}

export interface Leak {
  kind: LeakKind;
  request: TestedRequest;
  owner: Subject;
  viewer: Subject;
  answer: Answer;
  markers: string[];
  /** Routes where the same reader was refused the same record. */
  refusedAt: string[];
  /** The route was read from the source and nothing links to it. */
  unlinked: boolean;
}

const signedInAt = (url: string): Fact | null => {
  try {
    return roleAt(new URL(url).origin);
  } catch {
    return null;
  }
};

function leakFacts(...needs: (Fact | null)[]): { facts?: { needs: Fact[] } } {
  const real = needs.filter((one): one is Fact => one !== null);
  return real.length > 0 ? { facts: { needs: real } } : {};
}

export function leakDraft({ kind, request, owner, viewer, answer, markers, refusedAt, unlinked }: Leak): ObservationDraft {
  const masked = maskedBody(answer.body, markers);
  const id = request.ids.at(-1);
  const elsewhere = [...new Set(refusedAt)].filter((route) => route !== request.route);
  return {
    ...common(kind, request),
    severity: kind === "field" ? "medium" : "high",
    severityReasons: [
      viewer.id === null ? `${owner.label}'s private value was returned without signing in.` : `${owner.label}'s private value was returned to ${viewer.label}.`,
      kind === "field" ? "One value of the record is exposed, at an address that may itself be meant to be shared." : "Whoever can send the request reads what belongs to someone else.",
      "Only reading was tested. Whether the record can also be changed was not.",
    ],
    confidence: "high",
    verification: "verified",
    // To open a record by its name, the name is what a reader needs.
    // And when the reader was signed in, being signed in is needed too (`paths.ts` drops that where a visitor read it as well).
    ...leakFacts(kind === "object" && id ? { kind: "identifier" as const, value: id.value, of: collectionOf(request.route) } : null, viewer.id === null ? null : signedInAt(request.url)),
    description: [
      `${owner.label}'s private text came back to ${reader(viewer)} at ${request.route}. ${KIND_TEXT[kind].what}`,
      masked.fields.length > 0 ? ` It was in: ${masked.fields.slice(0, 8).join(", ")}.` : "",
      elsewhere.length > 0 ? ` The same record was refused at ${elsewhere.slice(0, 3).join(" and ")}, so the check exists there and is missing here.` : "",
      id && kind !== "field" ? ID_NOTE[id.kind] : "",
      unlinked ? " Nothing in the interface links to this address. It was read from the source." : "",
      " It happened twice, and a request for something that does not exist did not show the text.",
    ].join(""),
    evidence: {
      kind: "http",
      request: requestText(request, viewer),
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType}`, "", masked.text, "", `(Every value but ${owner.label}'s private text is masked and was not stored.)`].join("\n"),
      highlight: markers[0],
    },
  };
}

export interface Handed {
  /** The address whose answer holds the identifier. */
  request: TestedRequest;
  reader: Subject;
  owner: Subject;
  id: Identifier;
  /** The route that gives the record to whoever names it. */
  opens: string;
  answer: Answer;
  /** Set when the answer is itself a record that this reader opened without a right: the identifier that named it. */
  through?: Identifier;
}

/**
 * An answer gave a reader the identifier of a record that is not theirs, and that record opens for
 * whoever names it. By itself an identifier is no secret. It is a finding only beside the missing check.
 */
export function identifierDraft({ request, reader: asked, owner, id, opens, answer, through }: Handed): ObservationDraft {
  const masked = maskedBody(answer.body, [id.value]);
  const of = collectionOf(opens);
  const needs = leakFacts(through ? { kind: "identifier" as const, value: through.value, of: collectionOf(request.route) } : null, asked.id === null ? null : signedInAt(request.url));
  return {
    tool: TOOL,
    ruleId: "access:identifier",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-identifier", url: request.route, method: "GET" }),
    title: "An answer hands out the identifier that opens another account's record",
    category: "access_control",
    cwe: "CWE-200",
    location: { kind: "url", value: request.url, method: "GET" },
    severity: "low",
    severityReasons: [
      asked.id === null ? `The identifier of a record of ${owner.label} was returned without signing in.` : `The identifier of a record of ${owner.label} was returned to ${asked.label}.`,
      "An identifier is not a secret, and by itself it opens nothing.",
      `Here it is all that a reader needs: ${opens} gives the record to whoever names it.`,
    ],
    confidence: "high",
    verification: "verified",
    // It gives the identifier. It needs the record it is in, where that had to be opened first, and being signed in, where the reader was.
    facts: { gives: [{ kind: "identifier", value: id.value, of }], ...needs.facts },
    description: [
      `${request.route} returned to ${reader(asked)} the identifier of a record of ${owner.label}.`,
      masked.fields.length > 0 ? ` It was in: ${masked.fields.slice(0, 8).join(", ")}.` : "",
      ` With that identifier, ${opens} returns the record, because the server does not check whose it is. The identifier is hard to guess, so an answer like this one is where a reader gets it.`,
      through ? ` This answer is itself a record that ${reader(asked)} opened without a right (another finding), so a reader has to name that record first.` : "",
      " It happened twice, and a request for something that does not exist did not show it.",
    ].join(""),
    remediation: `Repair the missing check at ${opens} first: then the identifier opens nothing. After that, return an identifier only to who may use it, or leave it out of this answer.`,
    references: [KIND_TEXT.field.reference],
    evidence: {
      kind: "http",
      request: requestText(request, asked),
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType}`, "", masked.text, "", "(Every value but the identifier is masked and was not stored.)"].join("\n"),
      highlight: id.value,
    },
  };
}

/** How a record's owner was worked out when no private text was in the answer. */
export type OwnershipBasis = "list" | "crawl";

const BASIS_TEXT: Record<OwnershipBasis, (owner: string) => string> = {
  list: (owner) => `Its identifier was listed only in ${owner}'s own collection, and in no other account's list and not a visitor's.`,
  crawl: (owner) => `Only ${owner}'s pages linked to it, and the server gave it to ${owner} while a visitor was refused.`,
};

export interface Structural {
  request: TestedRequest;
  owner: Subject;
  viewer: Subject;
  answer: Answer;
  basis: OwnershipBasis;
  /** Whether a visitor who is not signed in was refused the same record. */
  visitorRefused: boolean;
}

/**
 * A record that carries no private text, read by an account it does not belong to. Its owner was worked
 * out from the structure of the scan, not from a marker (`basis`), so this is reported at medium
 * confidence and is not called verified. Only the field names and the masked shape are kept, never a
 * value (Rule 9).
 */
export function structuralDraft({ request, owner, viewer, answer, basis, visitorRefused }: Structural): ObservationDraft {
  const shape = shapeOf(answer.body);
  const id = request.ids.at(-1);
  return {
    ...common("object", request),
    severity: "medium",
    severityReasons: [
      viewer.id === null ? `A record of ${owner.label} was returned without signing in.` : `A record of ${owner.label} was returned to ${viewer.label}.`,
      "The record carries no private text, so whose it is was worked out from the scan, not proven by a marker. That is why the confidence is medium.",
      "Only reading was tested. Whether the record can also be changed was not.",
    ],
    confidence: "medium",
    // It needs the record's identifier, and being signed in where the reader was (`paths.ts` drops the latter where a visitor read it too).
    ...leakFacts(id ? { kind: "identifier" as const, value: id.value, of: collectionOf(request.route) } : null, viewer.id === null ? null : signedInAt(request.url)),
    description: [
      `${reader(viewer)} opened a record at ${request.route} that belongs to ${owner.label}. ${KIND_TEXT.object.what}`,
      ` ${BASIS_TEXT[basis](owner.label)}`,
      shape.fields.length > 0 ? ` The answer carried these fields: ${shape.fields.slice(0, 8).join(", ")}.` : "",
      visitorRefused ? " A visitor who is not signed in was refused the same record, so it is not public." : "",
      id ? ID_NOTE[id.kind] : "",
      " It happened twice, and a request for a record that does not exist answered differently.",
    ].join(""),
    evidence: {
      kind: "http",
      request: requestText(request, viewer),
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType}`, "", shape.text, "", "(Only the field names and the shape are kept. No value of the record was stored.)"].join("\n"),
    },
  };
}

export interface Sequential {
  /** The adjacent record that was reached: the probe at id - 1 or id + 1. */
  request: TestedRequest;
  /** The account the adjacent record belongs to. */
  owner: Subject;
  /** The account that read the adjacent record it does not own. */
  reader: Subject;
  /** The reader's answer at the adjacent identifier. */
  answer: Answer;
  /** Whether a visitor who is not signed in was also able to read the adjacent record. */
  visitorToo: boolean;
}

/**
 * A record route that uses sequential numeric identifiers, where an adjacent identifier (one less or
 * one more than a test account's own record) was reachable by an account it does not belong to. The
 * sequential numbering is a weakness amplifier, not the weakness itself: it makes a missing ownership
 * check trivial to walk. Kept low, with only the field names and the masked shape of the adjacent
 * answer as evidence (Rule 9).
 */
export function sequentialDraft({ request, owner, reader: asked, answer, visitorToo }: Sequential): ObservationDraft {
  const shape = shapeOf(answer.body);
  const of = collectionOf(request.route);
  return {
    tool: TOOL,
    ruleId: "access:sequential-id",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-sequential-id", url: request.route, method: "GET" }),
    title: "A record route uses guessable sequential identifiers, and an adjacent record was reachable",
    category: "access_control",
    cwe: "CWE-639",
    location: { kind: "url", value: request.url, method: "GET" },
    severity: "low",
    severityReasons: [
      `${request.route} identifies ${of || "a record"} by a counting number, so the next and the previous record are one step away from a test account's own.`,
      asked.id === null ? "The adjacent record was returned without signing in." : `The adjacent record was returned to ${asked.label}, who does not own it.`,
      "This is an amplifier, not the weakness on its own: it makes a missing ownership check trivial to walk. The severity stays low; where a record was read across accounts, that object-level finding carries the weight.",
    ],
    confidence: "medium",
    description: [
      `At ${request.route} the records of test accounts carry sequential numbers, one step apart. `,
      `Asking ${reader(asked)} for the identifier next to its own returned a record that belongs to ${owner.label}. `,
      visitorToo ? "A visitor who is not signed in could read it as well. " : "",
      "So an attacker who holds one identifier can reach the records around it by adding or subtracting one, with no mass enumeration needed. It happened twice, and a request for a record that does not exist answered differently.",
    ].join(""),
    remediation: "Enforce the ownership check on every record route, so a neighbouring identifier is refused. Unguessable identifiers (a random UUID) raise the cost of guessing, but they are not a substitute for the check: identifiers leak through links, logs and other answers.",
    references: [KIND_TEXT.object.reference],
    evidence: {
      kind: "http",
      request: requestText(request, asked),
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType}`, "", shape.text, "", "(Only the field names and the shape are kept. No value of the record was stored.)"].join("\n"),
    },
  };
}

export interface TenantList {
  request: TestedRequest;
  /** The parameter that names the tenant. */
  param: string;
  owner: Subject;
  viewer: Subject;
  answer: Answer;
  /** `identifiers`: records that only the owner's list named came back. `wording`: the answer reads as the owner's list and not as the reader's own. */
  proof: "identifiers" | "wording";
  /** How many identifiers of the owner's list came back. None is kept. */
  count: number;
  visitorRefused: boolean;
}

/**
 * A list that is filtered by a parameter naming a tenant, read by an account of another tenant that put
 * the first one's value in the parameter. Whose value it is was worked out from the crawl, so the
 * confidence is medium and it is not called verified. Only the field names and the masked shape are kept,
 * and no identifier of the list (Rule 9).
 */
export function tenantDraft({ request, param, owner, viewer, answer, proof, count, visitorRefused }: TenantList): ObservationDraft {
  const shape = shapeOf(answer.body);
  const byIds = proof === "identifiers";
  return {
    tool: TOOL,
    ruleId: "access:tenant-list",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: "access-tenant-list", url: request.route, method: "GET", param }),
    title: "A list filtered by a tenant parameter can be read for another tenant",
    category: "access_control",
    cwe: "CWE-639",
    location: { kind: "url", value: request.url, method: "GET", param },
    severity: byIds ? "high" : "medium",
    severityReasons: [
      viewer.id === null ? `The list of ${owner.label}'s tenant was returned without signing in.` : `The list of ${owner.label}'s tenant was returned to ${viewer.label}.`,
      byIds ? "A list holds every record of the tenant that the page shows, not one record." : "The answer was told apart by its wording alone, because it names no identifiers. That is weaker proof, so the severity is medium.",
      "Whose the value of the parameter is was worked out from the crawl, not proven by a private text. That is why the confidence is medium.",
      "Only reading was tested.",
    ],
    confidence: "medium",
    ...leakFacts(viewer.id === null ? null : signedInAt(request.url)),
    description: [
      `${reader(viewer)} asked for ${request.route} with the value of \`${param}\` that belongs to ${owner.label}, and was given that tenant's list. `,
      "The server filters the list by a value that the request names and does not check that the caller belongs to that tenant. ",
      `Only ${owner.label}'s pages linked to an address with this value. `,
      byIds
        ? `${count} record identifier(s) that ${owner.label}'s own list names came back, and none of them is in what this reader gets for a tenant that does not exist${viewer.id === null ? "" : " or for its own tenant"}. `
        : `The answer reads as ${owner.label}'s own list does, and not as what this reader gets for its own tenant or for a tenant that does not exist. `,
      visitorRefused ? "A visitor who is not signed in was refused the same list, so it is not public. " : "",
      "It happened twice.",
    ].join(""),
    remediation: `On the server, take the tenant from the session of the caller and not from \`${param}\`. Where the parameter has to stay, for an account that belongs to several tenants, check that the caller is a member of the tenant it names before anything is read, and answer 403 or an empty list otherwise. Do it in one place that every list uses.`,
    references: [KIND_TEXT.object.reference],
    evidence: {
      kind: "http",
      request: requestText(request, viewer),
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType}`, "", shape.text, "", "(Only the field names and the shape are kept. No value and no identifier of the list was stored.)"].join("\n"),
    },
  };
}

/**
 * Two accounts get one record, a visitor does not, and a person said it is not for sharing. Nothing in
 * it shows whose it is, but it cannot belong to both, so one of them reads what is not theirs.
 */
export function sharedDraft(request: TestedRequest, answer: Answer, viewer: Subject, other: Subject): ObservationDraft {
  const id = request.ids.at(-1);
  return {
    ...common("object", request),
    severity: "medium",
    severityReasons: [`${viewer.label} and ${other.label} get the same record, and a person decided that it is not meant to be shared.`, "No private text was in it, so whose record it is was not proven.", "Only reading was tested. Whether the record can also be changed was not."],
    confidence: "medium",
    description: `${reader(viewer)} and ${reader(other)} both opened the same record at ${request.route}, twice, and a visitor was refused. It can belong to one of them at most. ${KIND_TEXT.object.what}${id ? ID_NOTE[id.kind] : ""}`,
    evidence: {
      kind: "http",
      request: requestText(request, viewer),
      response: `HTTP ${answer.status}\ncontent-type: ${answer.contentType}\n\n(${answer.body.length} characters, the same as ${other.label} gets. Not stored.)`,
    },
  };
}

/** No marker here, but a person said this reader must be refused, and it got the same page as a reader who may have it. */
export function functionDraft(request: TestedRequest, answer: Answer, viewer: Subject, reference: Subject): ObservationDraft {
  const name = viewer.id === null ? "A visitor who is not signed in" : reader(viewer);
  return {
    ...common("function", request),
    severity: "medium",
    severityReasons: [`A person decided that ${viewer.id === null ? "a visitor" : viewer.label} must not open this address, and it opens.`, "No private text was in the answer, so how much it exposes is for a person to judge."],
    confidence: "medium",
    description: `${name} opened ${request.route} twice and got the same content as ${reader(reference)}. The access table says it must be refused. An address that does not exist answers differently.`,
    evidence: {
      kind: "http",
      request: requestText(request, viewer),
      response: `HTTP ${answer.status}\ncontent-type: ${answer.contentType}\n\n(${answer.body.length} characters, in the same words as ${reference.label} gets. Not stored.)`,
    },
  };
}
