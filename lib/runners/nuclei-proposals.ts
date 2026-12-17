/**
 * Proposes what a person may review as one group, and never approves anything (ROADMAP, 3F, step 2).
 *
 * It looks for proof of reading and not for signs of writing. A template is put in a group only when every
 * part of it is of a kind that is known here, and everything it sends has a plain form. Whatever is not
 * understood gets no proposal, and a person has to read that template by itself.
 *
 * Pure, and the template comes in parsed, so that this needs no YAML reader while a scan runs.
 */

/** The kinds of template that can be reviewed as one, from the plainest on. */
export const GROUPS = {
  "fixed-address": "GET, HEAD or OPTIONS of written-out addresses without a query and without a word for an action. Nothing in them is an attack.",
  "plain-query": "The same, with a query of plain words and numbers.",
  "reflected-text": "GET with a piece of markup or script in the query or the path, to see whether the page repeats it.",
  "file-reading": "GET with a path that climbs out of the web folder to read a file every system has.",
} as const;
export type GroupName = keyof typeof GROUPS;
export const GROUP_NAMES = Object.keys(GROUPS) as GroupName[];

export type Proposal = { group: GroupName; requests: string[] } | { group: null; why: string };

interface Request { method: string; target: string; headers: Record<string, string>; body: string }

class NotUnderstood extends Error {}
const stop = (why: string): never => {
  throw new NotUnderstood(why);
};

const ROOT_KEYS = new Set(["id", "info", "http", "variables", "flow"]);
const REQUEST_KEYS = new Set(["method", "path", "raw", "headers", "body", "id", "stop-at-first-match", "matchers", "matchers-condition", "extractors", "host-redirects", "redirects", "max-redirects", "disable-path-automerge", "cookie-reuse", "disable-cookie", "skip-variables-check", "max-size", "read-all", "req-condition", "unsafe"]);
/** A header that only describes the client. Any other can carry a credential, an instruction or an attack. */
const PLAIN_HEADERS = new Set(["host", "user-agent", "accept", "accept-language", "accept-encoding", "connection", "cache-control", "upgrade-insecure-requests", "pragma"]);
const READING = new Set(["GET", "HEAD", "OPTIONS"]);
/** The target's own address, and text that nuclei makes up. Every other name is a value that nobody read here. */
const ADDRESS = /\{\{(?:BaseURL|RootURL|Hostname|Host|Port|Scheme)\}\}/g;
const MADE_UP = /\{\{(?:randstr(?:_\d+)?|rand_(?:base|text_alpha|text_alphanumeric|text_numeric|int)\([\d, ]*\)|to_lower\(rand_(?:base|text_alpha|text_alphanumeric)\(\d+\)\))\}\}/g;

/**
 * Words for doing something, anywhere in an address, also inside a longer word: `autoinstall` is one too. Broad on
 * purpose. A harmless address that has one is only read by a person.
 */
const ACTION = /add|apply|approv|backup|build|cancel|clean|clear|cmd|command|compil|config(?:ure|=)|confirm|connect=|convert|copy|creat|cron|debug(?:ger)?[=/]|delet|deploy|destroy|disabl|download=|drop|edit|enabl|eval|exec|export|flush|function=|generat|import|insert|install|invok|job|kill|launch|logout|signout|migrat|modif|move|new(?:[-_/]|$)|optimi[sz]|password=|ping|post(?=[-_/]|$)|process|publish|purge|push|reboot|rebuild|record|refresh|register|reload|remov|renam|repair|reset|restart|restor|resend|revok|run|save|schedul|send|set(?!tings\.)|shell|shutdown|signup|start|stop|submit|subscri|sync|task|tmp_name|toggle|trigger|uninstall|unlink|unlock|updat|upgrad|upload|wipe|writ|xp_|accept|archiv|assign|auto[-_]?login|do_?login|claim|token|onboarding|telemetry|buy|cart|chang|checkout|collect|email|follow|forgot|genpdf|get-mail|grant|invit|(?<!b)lock(?!ed|s?\.)|log_event|merge|notif|pause|pay(?!load)|purchas|reject|render|scan(?!ner)|screenshot|snapshot|switch|verif|vote/i;
/** A name in the query that tells the application what to do, whatever its value is called. */
const ASKS_FOR = /(?:^|&)(?:[\w.:-]*?(?:action|behaviou?r|cmd|function|method|methodtocall|operation|optype|task|worker|acting_return|login)|(?:[\w.:-]*[_.:-])?(?:act|api|do|func|op|opt|r|service))(?:\[[^\]]*\])*(?:=|&|$)/i;
/** A value that is packed, or that stands for somebody: what it says cannot be read from the address. */
const PACKED = /[A-Za-z0-9+/_-]{20,}={0,2}(?:&|$)|(?:^|&)[\w-]*(?:token|secret|nonce|auth|signature|pwd)=[^&]/;
const PLAIN_PATH = /^\/[\w.~/@+, -]*$/;
const PLAIN_QUERY = /^[\w.~/@+,:&=[\] -]*$/;
/** What can begin a command, code or a database statement, in any group. */
const COMMAND = /[`|;]|\$\(|\$\{|&&|<\?|<%|<!|\{\{|\}\}|#\{|%\{|%0a|%0d|[\r\n\0]|\b(?:select|union|sleep|waitfor|benchmark|extractvalue|updatexml|concat|system|passthru|popen|proc_|runtime|processbuilder|getruntime|java\.|python|perl|curl|wget|nslookup|whoami|base64|phpinfo|assert|include|require|file_put|fopen|into|outfile|dumpfile|load_file|s?printf|md5)\b/i;
const KNOWN_FILES = /(?:^|[/\\])(?:etc[/\\]passwd|windows[/\\]win\.ini|winnt[/\\]win\.ini|win\.ini|etc[/\\]hosts|web-inf[/\\]web\.xml|proc[/\\]version)$/i;

const text = (value: unknown, what: string): string => (typeof value === "string" || typeof value === "number" ? String(value) : stop(`${what} is not plain text`));
const list = (value: unknown, what: string): unknown[] => (Array.isArray(value) ? value : stop(`${what} is not a list`));
const record = (value: unknown, what: string): Record<string, unknown> => (value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, unknown>) : stop(`${what} could not be read`));

function rawRequest(raw: string): Request {
  const [head = "", ...rest] = raw.replace(/\r/g, "").replace(/^\n+/, "").split("\n\n");
  const [first = "", ...lines] = head.split("\n");
  const parts = /^([A-Z]+) (\S.*?) HTTP\/[\d.]+\s*$/.exec(first) ?? stop("a raw request has a first line that could not be read");
  const headers: Record<string, string> = {};
  for (const line of lines) {
    if (line.trim() === "") continue;
    if (line.startsWith("@")) stop("a raw request has an instruction to nuclei in it");
    const [, name, value] = /^([\w-]+):\s*(.*)$/.exec(line) ?? stop("a raw request has a header that could not be read");
    headers[name!] = value!;
  }
  return { method: parts[1]!, target: parts[2]!, headers, body: rest.join("\n\n").trim() };
}

function requestsOf(template: Record<string, unknown>): Request[] {
  const requests: Request[] = [];
  for (const entry of list(template.http, "the request list")) {
    const block = record(entry, "a request");
    const odd = Object.keys(block).find((key) => !REQUEST_KEYS.has(key));
    if (odd) stop(`it uses "${odd}"`);
    if (block.unsafe) stop("it writes its requests byte by byte");
    if ((block.raw === undefined) === (block.path === undefined)) stop("its requests could not be read");
    // A value taken out of one answer and put in the next request is not known before the template runs. Its name is refused below.
    if (block.raw !== undefined) {
      if (block.method !== undefined || block.headers !== undefined || block.body !== undefined) stop("its requests could not be read");
      for (const raw of list(block.raw, "the raw requests")) requests.push(rawRequest(text(raw, "a raw request")));
    } else {
      const headers = Object.fromEntries(Object.entries(block.headers === undefined ? {} : record(block.headers, "the headers")).map(([name, value]) => [name, text(value, "a header")]));
      for (const path of list(block.path, "the addresses")) requests.push({ method: text(block.method ?? stop("a request has no method"), "a method"), target: text(path, "an address"), headers, body: block.body === undefined ? "" : text(block.body, "a body") });
    }
  }
  return requests.length > 0 ? requests : stop("it has no request");
}

/** As a server would read it: what is encoded once or twice is read for what it is. */
function decoded(value: string): string {
  let now = value;
  for (let i = 0; i < 3; i++) {
    let next: string;
    try {
      next = decodeURIComponent(now);
    } catch {
      return stop("an address has an encoding that could not be read");
    }
    if (next === now) return now;
    now = next;
  }
  return stop("an address is encoded more than twice");
}

function groupOf(request: Request): GroupName {
  const { method, target, headers, body } = request;
  if (!READING.has(method)) stop(`it sends ${method}`);
  if (body !== "") stop("it sends a body");
  for (const [name, value] of Object.entries(headers)) {
    if (!PLAIN_HEADERS.has(name.toLowerCase())) stop(`it sends the header "${name}"`);
    if (COMMAND.test(value.replace(ADDRESS, "").replace(MADE_UP, "x").replace(/;/g, ""))) stop(`its header "${name}" is not plain`);
  }
  const ownAddress = /^(?:\{\{(?:BaseURL|RootURL)\}\}|(?:https?|\{\{Scheme\}\}):\/\/\{\{(?:Hostname|Host)\}\}(?::\{\{Port\}\})?)(?=[/?]|$)/;
  if (!target.startsWith("/") && !ownAddress.test(target)) stop("an address is not below the target's own");
  const rest = target.replace(ownAddress, "").replace(MADE_UP, "x");
  if (/\{\{|\}\}|§/.test(rest)) stop("an address holds a value that is filled in while it runs");
  if (rest.includes("#")) stop("an address holds a fragment");
  const address = decoded(rest === "" ? "/" : rest.startsWith("/") ? rest : `/${rest}`);
  const action = ACTION.exec(address.replace(/\/(?:wp-content|wp-includes|wp-admin|wp-json)\//gi, "/"));
  if (action) stop(`an address has "${action[0]}" in it`);
  const at = address.indexOf("?");
  const [path, query] = at < 0 ? [address, ""] : [address.slice(0, at), address.slice(at + 1)];
  // A redirect or a call by the target's own server: the address does not tell which, and the second one reaches a third party.
  const outside = /https?:|[/\\]{2,}|\b(?:interact\.sh|oast\.|example\.|evil\.|localhost|127\.|169\.254\.)/i;
  if (outside.test(query) || outside.test(path.slice(0, 2)) || /interact\.sh|oast\./i.test(path)) stop("an address names another site, and the target could call it");
  if (ASKS_FOR.test(query)) stop("its query asks for an action by name");
  if (query.split("&").some((part) => PACKED.test(part) && !part.includes("..") && !/[<>]/.test(part) && !KNOWN_FILES.test(part))) stop("its query holds a packed value or a credential");
  if (PLAIN_PATH.test(path) && !path.includes("..") && !path.includes("//")) {
    if (query === "") return "fixed-address";
    if (PLAIN_QUERY.test(query) && !query.includes("..") && !COMMAND.test(query)) return "plain-query";
  }
  if (COMMAND.test(address)) stop("an address has something in it that could be a command, code or a database statement");
  if (/\.\.[/\\]/.test(address)) {
    const climbs = address.split(/[?&=]/).filter((part) => part.includes(".."));
    if (climbs.every((part) => KNOWN_FILES.test(part)) && !/[<>'"(){}*]/.test(address)) return "file-reading";
    return stop("it climbs to a file that is not one of the usual ones");
  }
  if (/<[a-z/]|on(?:error|load|mouseover|focus)\s*=/i.test(address)) {
    if (/alert|confirm|prompt|document\.domain|<h\d|<img|<svg|<script/i.test(address)) return "reflected-text";
  }
  return stop("an address has a form that is not known");
}

/** `template`: the parsed YAML file. */
export function propose(template: unknown): Proposal {
  try {
    const root = record(template, "the template");
    const odd = Object.keys(root).find((key) => !ROOT_KEYS.has(key));
    if (odd) stop(`it uses "${odd}"`);
    // Only "these requests, in this order". Anything else in a flow is a program.
    if (root.flow !== undefined && !/^\s*http\(\d+\)(?:\s*(?:&&|\|\|)\s*http\(\d+\))*\s*$/.test(text(root.flow, "the flow"))) stop("its flow is a program");
    const requests = requestsOf(root);
    const groups = requests.map(groupOf);
    return { group: GROUP_NAMES[Math.max(...groups.map((one) => GROUP_NAMES.indexOf(one)))]!, requests: requests.map((one) => `${one.method} ${one.target}`) };
  } catch (error) {
    if (error instanceof NotUnderstood) return { group: null, why: error.message };
    throw error;
  }
}
