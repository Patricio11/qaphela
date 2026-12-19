import { type Fields, idParam, type Lookup, recipeType, recordPath, renderedAttribute, renderText, requestName, type SendType, withValues, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import type { Subject } from "./access";
import { maskedBody } from "./access-parts";
import { fingerprint } from "./fingerprint";
import type { ObservationDraft } from "./types";
import { graphqlRoot, nested } from "@/scanner-images/egress-proxy/graphql";

/** How what the write tests prove is written down. Pure. The other values of a recipe are never shown: a person may have typed anything there. */

const TOOL = "writes";
const BOLA = "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/";
const reader = (subject: Subject) => (subject.id === null ? "a visitor who is not signed in" : subject.role === "" ? subject.label : `${subject.label} (${subject.role})`);
const weakness = (viewer: Subject, signedIn: string) => (viewer.id === null ? "CWE-306" : signedIn);

/** Every GraphQL request has the same address, so what it calls there is what tells one finding from another. */
const paramOf = (idField: string | undefined, query: string | undefined) => (query ? `${graphqlRoot(query) ?? ""}.${idField ?? ""}` : idField);

/** The request as it was sent, with the id and the marker, and every other value masked. */
function requestText(method: string, url: URL, viewer: Subject, send: { type: SendType; query?: string; fields: Fields } | null, shown: Record<string, string>): string {
  const lines = [`${method} ${url.pathname}${url.search} HTTP/1.1`, `host: ${url.host}`];
  if (send) lines.push(`content-type: ${recipeType(send)}`);
  lines.push(viewer.id === null ? "(no session)" : `(the session of ${viewer.label})`);
  if (send) {
    const fields = Object.entries(withValues(send.fields, (name) => shown[name] ?? "****"));
    lines.push("", send.type === "graphql" ? JSON.stringify({ query: send.query, variables: nested(fields) }) : send.type === "json" ? JSON.stringify(Object.fromEntries(fields)) : fields.map((pair) => pair.join("=")).join("&"));
  }
  return lines.join("\n");
}

export interface Change {
  origin: string;
  action: "update" | "delete";
  recipe: WriteRecipe;
  owner: Subject;
  viewer: Subject;
  id: string;
  /** What the attempt was answered with. Said, but never used as proof. */
  status: number;
  /** For an update: the text that was written. */
  sent?: string;
  seen: { state: "there"; text: string; status: number } | { state: "gone"; status: number };
}

export function changeDraft({ origin, action, recipe, owner, viewer, id, status, sent, seen }: Change): ObservationDraft {
  const updating = action === "update";
  const { method = "", path = "" } = (updating ? recipe.update : recipe.remove) ?? {};
  const body = (updating ? recipe.update : recipe.remove?.body) ?? null;
  const idField = body?.idField;
  const param = idField ?? idParam(path) ?? undefined;
  const request = requestName(method, path, body?.query);
  const done = updating ? "changed" : "deleted";
  const who = reader(viewer);
  return {
    tool: TOOL,
    ruleId: `writes:${action}`,
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: `write-${action}`, url: path, method, param: paramOf(param, body?.query) }),
    title: `A record can be ${done} by someone it does not belong to`,
    category: "access_control",
    cwe: weakness(viewer, "CWE-639"),
    location: { kind: "url", value: origin + recordPath(path, id), method, ...(param ? { param } : {}) },
    severity: "high",
    severityReasons: [
      viewer.id === null ? `${owner.label}'s record was ${done} without signing in.` : `${viewer.label} ${done} a record that ${owner.label} had made.`,
      `Whoever can send the request can ${updating ? "overwrite" : "destroy"} what belongs to someone else.`,
    ],
    confidence: "high",
    verification: "verified",
    description: [
      `${owner.label} made a test record. ${who.charAt(0).toUpperCase()}${who.slice(1)} sent ${request} for it, and when ${owner.label} looked again the record was ${updating ? "changed" : "gone"}. It happened twice.`,
      ` The server does not check whose the record is before it is ${done}.`,
      status >= 400 ? ` It answered ${status}, as if it had refused, and did it all the same.` : "",
      param ? ` The record is named by ${param} in the ${idField ? "body" : "query string"}.` : "",
      ` If everybody is meant to ${updating ? "edit" : "delete"} this kind of record, mark the finding as accepted.`,
    ].join(""),
    remediation: `On the server, look the record up together with its owner before it is ${done}, and answer 404 when it belongs to someone else. Do it in one place that reading, changing and deleting all use.`,
    references: [BOLA],
    evidence: {
      kind: "http",
      request: requestText(method, new URL(origin + recordPath(path, id)), viewer, body, { ...(idField ? { [idField]: id } : {}), ...(sent === undefined ? {} : { [recipe.markerField]: sent }) }),
      response: [
        `HTTP ${status}`,
        "",
        `Then, as ${owner.label}, ${recipe.read.post ? "POST" : "GET"} ${recordPath(recipe.read.path, id)}:`,
        `HTTP ${seen.status}`,
        seen.state === "there" ? `${recipe.read.field}: ${seen.text}` : "(the record is gone)",
      ].join("\n"),
      ...(sent === undefined ? {} : { highlight: sent }),
    },
  };
}

export interface Read {
  origin: string;
  recipe: WriteRecipe;
  /** Null: read with GET. */
  post: Lookup | null;
  owner: Subject;
  viewer: Subject;
  marker: string;
  id: string;
  answer: { status: number; body: string; contentType: string };
}

/** The missing check that the access engine also reports (access-findings.ts), shown with a record that Qaphela made. By GET it has the same fingerprint there, so it is one finding. */
export function readDraft({ origin, recipe, post, owner, viewer, marker, id, answer }: Read): ObservationDraft {
  const method = post ? "POST" : "GET";
  const path = post?.path ?? recipe.read.path;
  const list = post !== null && post.idField === null;
  const param = (post ? post.idField : idParam(path)) ?? undefined;
  const request = requestName(method, path, post?.query);
  const masked = maskedBody(answer.body, [marker]);
  return {
    tool: TOOL,
    ruleId: list ? "writes:list" : "writes:read",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "access_control", ruleFamily: list ? "access-function" : "access-object", url: path, method, param: paramOf(param, post?.query) }),
    title: list ? "A list or search gives records to someone they do not belong to" : "A record can be read by someone it does not belong to",
    category: "access_control",
    cwe: weakness(viewer, list ? "CWE-285" : "CWE-639"),
    location: { kind: "url", value: origin + recordPath(path, id), method, ...(param ? { param } : {}) },
    severity: "high",
    severityReasons: [viewer.id === null ? `${owner.label}'s record was returned without signing in.` : `${owner.label}'s record was returned to ${viewer.label}.`, "Whoever can send the request reads what belongs to someone else."],
    confidence: "high",
    verification: "verified",
    description: [
      `${owner.label} made a test record with a random text in it. That text came back to ${reader(viewer)} at ${request}, twice.`,
      list ? " The list or search is not limited to what the reader may see." : ` The server finds the record by ${param ? `${param} in the ${post ? "body" : "query string"}` : "the identifier in the address"} and does not check whose it is. A request for a record that does not exist did not show the text.`,
      masked.fields.length > 0 ? ` It was in: ${masked.fields.slice(0, 8).join(", ")}.` : "",
      " A person said in the recipe that only the owner may read such a record.",
    ].join(""),
    remediation: list
      ? "On the server, limit the list to the records that belong to the signed-in account, whatever the request asks for."
      : "On the server, look the record up together with its owner, and answer 404 when it belongs to someone else. Do it in one place that every route for this record uses, whatever the method.",
    references: [list ? "https://owasp.org/API-Security/editions/2023/en/0xa5-broken-function-level-authorization/" : BOLA],
    evidence: {
      kind: "http",
      request: requestText(method, new URL(origin + recordPath(path, id)), viewer, post, param ? { [param]: id } : {}),
      response: [`HTTP ${answer.status}`, `content-type: ${answer.contentType}`, "", masked.text, "", "(Every value but the test record's own text is masked and was not stored.)"].join("\n"),
      highlight: marker,
    },
  };
}

export interface Rendered {
  origin: string;
  recipe: WriteRecipe;
  /** The page, as the recipe names it. */
  path: string;
  owner: Subject;
  marker: string;
  id: string;
  /** What the page answered to its owner, asked without a browser. */
  answer: { status: number; body: string; contentType: string };
  browser: string;
  /** What the script of the mark wrote to the page. */
  product: string;
}

/** The text of a record is built into a page as HTML, and a script in it ran: shown with a record that Qaphela made, in a browser. */
export function renderDraft({ origin, recipe, path, owner, marker, id, answer, browser, product }: Rendered): ObservationDraft {
  const text = renderText(marker);
  const url = new URL(origin + recordPath(path, id));
  const field = recipe.markerField;
  const asSent = answer.body.includes(text);
  return {
    tool: TOOL,
    ruleId: "writes:render",
    toolSeverity: null,
    fingerprint: fingerprint({ kind: "url", category: "xss", ruleFamily: "stored-xss", url: path, method: "GET", param: field }),
    title: "A script in the text of a record runs in the page that shows it",
    category: "xss",
    cwe: "CWE-79",
    location: { kind: "url", value: url.toString(), method: "GET", param: field },
    severity: "high",
    severityReasons: [
      `A script that ${owner.label} wrote into the field ${field} of a record ran in a browser that opened the page.`,
      "Whoever is shown such a record runs what its writer put there, with their own session: it can read what they see and act as them.",
    ],
    confidence: "high",
    verification: "verified",
    description: [
      `${owner.label} made a test record. Its field ${field} held a random text and one element with a harmless mark: a script that multiplies two numbers and writes the product to the page.`,
      ` ${owner.label} then opened ${requestName("GET", path)} in ${browser}. The page built the text into itself as HTML, the script ran, and the product was on the page.`,
      asSent ? " The answer of the server holds the text as it was sent, not escaped." : " The answer of the server does not hold the text as it was sent. A script of the page put it there.",
      " The mark showed no dialog, sent nothing and changed nothing, and the record was removed again.",
      recipe.ownerOnly ? " The recipe says that only its owner may read such a record. Then it runs for the owner, and for anybody the application shows the record to, such as an administrator." : "",
    ].join(""),
    remediation:
      "Write text into a page as text: escape it where the page is built, or use the part of the framework that does. Where HTML in this field is meant, clean it with a maintained sanitiser before it is stored or shown. A Content-Security-Policy without inline scripts is a second line, not the fix.",
    references: ["https://owasp.org/www-community/attacks/xss/#stored-xss-attacks", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"],
    evidence: {
      kind: "http",
      request: [requestText(recipe.create.method, new URL(origin + recipe.create.path), owner, recipe.create, { [field]: text }), "", `Then, as ${owner.label}:`, `GET ${url.pathname}${url.search} HTTP/1.1`, `host: ${url.host}`].join("\n"),
      response: [
        `HTTP ${answer.status}`,
        `content-type: ${answer.contentType}`,
        "",
        asSent ? text : "(The answer does not hold the text as it was sent.)",
        "",
        "(Of the answer, only the test record's own text is shown. The rest was not stored.)",
        "",
        `Then the same address in ${browser}, in a container, through the proxy, as ${owner.label}:`,
        `<html ${renderedAttribute(marker)}="${product}">`,
        `The script in the text multiplied two numbers and wrote the product to the page: ${product}. Only a script that ran can do that.`,
      ].join("\n"),
      highlight: marker,
    },
  };
}
