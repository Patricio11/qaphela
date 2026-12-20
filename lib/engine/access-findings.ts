import type { Answer, Subject } from "./access";
import { collectionOf, type Identifier, type IdKind, maskedBody, type ReadRequest } from "./access-parts";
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

const reader = (subject: Subject) => (subject.id === null ? "a visitor who is not signed in" : subject.role === "" ? subject.label : `${subject.label} (${subject.role})`);

function requestText(request: ReadRequest, viewer: Subject): string {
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
