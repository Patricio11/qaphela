import type { SourceChange } from "@/scanner-images/egress-proxy/guard";
import type { SourceFile, SourceRoute } from "./routes";

/**
 * Which routes change something when they are only opened, read from the source of a Next.js app. The
 * source is read as text, and never run.
 *
 * It starts at what answers a GET and follows the functions that are called from there, also into other
 * files. It looks for a write to a database, a PUT, PATCH or DELETE to another system, and a message that
 * is sent. It is a reader and no compiler: what it finds is a good reason not to open a route, and what it
 * does not find proves nothing. The scan page says so.
 */

/** Opens a file that another one imports. Null: it is not in the repository, such as a package, or it cannot be read. */
export type LoadImport = (specifier: string, from: string) => Promise<SourceFile | null>;

const MAX_DEPTH = 5;
/** Pieces of code looked at for one route. */
const MAX_PIECES = 150;

/** `code`: comments and the insides of texts are spaces. `text`: only the comments are. Both as long as the original, so a place in one is the same place in the other. */
export interface Masked {
  code: string;
  text: string;
}

export function maskSource(source: string): Masked {
  const code = source.split("");
  const text = [...code];
  const blank = (from: number, to: number, comment: boolean) => {
    for (let i = from; i < to && i < code.length; i++) {
      if (code[i] === "\n") continue;
      code[i] = " ";
      if (comment) text[i] = " ";
    }
  };
  /** For every open `${`, how many braces are open inside it. */
  const holes: number[] = [];
  let i = 0;
  const template = () => {
    const from = i;
    while (i < source.length) {
      if (source[i] === "\\") i += 2;
      else if (source[i] === "`") {
        blank(from, i, false);
        return void i++;
      } else if (source.startsWith("${", i)) {
        blank(from, i + 1, false);
        holes.push(0);
        // The brace stays in `code`, and so does the one that closes it.
        return void (i += 2);
      } else i++;
    }
    blank(from, i, false);
  };
  let before = "";
  while (i < source.length) {
    const c = source[i] ?? "";
    if (source.startsWith("//", i)) {
      const from = i;
      while (i < source.length && source[i] !== "\n") i++;
      blank(from, i, true);
      continue;
    }
    if (source.startsWith("/*", i)) {
      const end = source.indexOf("*/", i + 2);
      const to = end < 0 ? source.length : end + 2;
      blank(i, to, true);
      i = to;
      continue;
    }
    if (c === "/" && /[(,=:[!&|?{};\n]/.test(before || "\n")) {
      // A regular expression, which may hold a quote or a brace.
      const match = /^\/(?:[^/\\[\n]|\\.|\[(?:[^\]\\\n]|\\.)*\])+\//.exec(source.slice(i, i + 1000));
      if (match) {
        blank(i + 1, i + match[0].length - 1, false);
        i += match[0].length;
        before = "/";
        continue;
      }
    }
    // The apostrophe of "don't" in the words of a page opens no text.
    const apostrophe = c === "'" && /\w/.test(source[i - 1] ?? "") && /\w/.test(source[i + 1] ?? "") && !/\b(?:return|case|typeof|in|of|from|import|default)$/.test(source.slice(Math.max(0, i - 10), i));
    if ((c === '"' || c === "'") && !apostrophe) {
      const from = ++i;
      // A text does not go past its line, so an apostrophe in a page's own words spoils one line at most.
      while (i < source.length && source[i] !== c && source[i] !== "\n") i += source[i] === "\\" ? 2 : 1;
      blank(from, i, false);
      i++;
    } else if (c === "`") {
      i++;
      template();
    } else {
      const hole = holes.length - 1;
      if (hole >= 0 && c === "{") holes[hole] = (holes[hole] ?? 0) + 1;
      if (hole >= 0 && c === "}") {
        if (holes[hole] === 0) {
          holes.pop();
          i++;
          template();
          continue;
        }
        holes[hole] = (holes[hole] ?? 0) - 1;
      }
      i++;
    }
    if (/\S/.test(c)) before = c;
  }
  return { code: code.join(""), text: text.join("") };
}

/** Where the bracket at `at` is closed, or the end. */
function closing(code: string, at: number): number {
  let depth = 0;
  for (let i = at; i < code.length; i++) {
    if ("({[".includes(code[i] ?? "")) depth++;
    else if (")}]".includes(code[i] ?? "") && --depth === 0) return i + 1;
  }
  return code.length;
}

const TOP = /(?:export|async|function|const|let|var|class|abstract|type|interface|enum|import|declare|module)\b/y;
const NAMED = /^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:async\s+)?(?:function\s*\*?|class|const|let|var)\s+([\w$]+)/;

interface Module {
  file: string;
  client: boolean;
  /** Declarations at the top of the file, by name. `default` is what the file exports by default. */
  pieces: Map<string, Masked>;
  imports: Map<string, { from: string; name: string }>;
  exports: Map<string, { from: string | null; name: string }>;
  /** `export * from`. */
  all: string[];
}

function cut(masked: Masked, from: number, to: number): Masked {
  return { code: masked.code.slice(from, to), text: masked.text.slice(from, to) };
}

/** Functions inside a page that run when a form is sent, and not when the page is opened. */
function withoutActions(masked: Masked): Masked {
  let { code, text } = masked;
  for (const match of masked.text.matchAll(/\{\s*["']use server["']/g)) {
    const end = closing(code, match.index);
    const spaces = " ".repeat(Math.max(0, end - match.index - 2));
    code = `${code.slice(0, match.index + 1)}${spaces}${code.slice(match.index + 1 + spaces.length)}`;
    text = `${text.slice(0, match.index + 1)}${spaces}${text.slice(match.index + 1 + spaces.length)}`;
  }
  return { code, text };
}

const names = (inside: string): [string, string][] =>
  inside.split(",").flatMap((one): [string, string][] => {
    const [name = "", as = name] = one.replace(/^\s*type\s+/, "").trim().split(/\s+as\s+/);
    return name === "" ? [] : [[name, as]];
  });

export function readModule(file: SourceFile): Module {
  const masked = withoutActions(maskSource(file.text));
  const { code, text } = masked;
  const mod: Module = { file: file.path, client: /^\s*["']use client["']/.test(text), pieces: new Map(), imports: new Map(), exports: new Map(), all: [] };
  const starts: number[] = [];
  let depth = 0;
  for (let i = 0; i < code.length; i++) {
    if (depth === 0 && (i === 0 || code[i - 1] === "\n" || code[i - 1] === ";")) {
      TOP.lastIndex = i;
      if (TOP.test(code)) starts.push(i);
    }
    if ("({[".includes(code[i] ?? "")) depth++;
    else if (")}]".includes(code[i] ?? "")) depth = Math.max(0, depth - 1);
  }
  for (const [n, start] of starts.entries()) {
    const piece = cut(masked, start, starts[n + 1] ?? code.length);
    const from = /\bfrom\s*["']([^"'\n]+)["']/.exec(piece.text)?.[1] ?? null;
    if (/^import\b/.test(piece.code)) {
      if (from === null || /^import\s+type\b/.test(piece.code)) continue;
      const clause = piece.code.slice(6, piece.code.lastIndexOf("from"));
      for (const [name, as] of names(/\{([^}]*)\}/.exec(clause)?.[1] ?? "")) mod.imports.set(as, { from, name });
      const whole = /\*\s*as\s+([\w$]+)/.exec(clause)?.[1];
      if (whole) mod.imports.set(whole, { from, name: "*" });
      const plain = /^\s*([\w$]+)/.exec(clause)?.[1];
      if (plain) mod.imports.set(plain, { from, name: "default" });
      continue;
    }
    const listed = /^export\s*\{([^}]*)\}/.exec(piece.code)?.[1];
    if (listed !== undefined) {
      for (const [name, as] of names(listed)) mod.exports.set(as, { from, name });
      continue;
    }
    if (/^export\s*\*/.test(piece.code)) {
      if (from !== null) mod.all.push(from);
      continue;
    }
    const name = NAMED.exec(piece.code)?.[1];
    if (name) mod.pieces.set(name, piece);
    if (/^export\s+default\b/.test(piece.code)) {
      const alias = /^export\s+default\s+([\w$]+)\s*;?\s*$/.exec(piece.code)?.[1];
      if (alias) mod.exports.set("default", { from: null, name: alias });
      else mod.pieces.set("default", piece);
    }
    // `export const { GET, POST } = handlers`
    const taken = /^export\s+const\s*\{([^}]*)\}/.exec(piece.code)?.[1];
    if (taken) for (const [given] of names(taken.replace(/:/g, " as "))) mod.pieces.set(given, piece);
  }
  return mod;
}

const STORES = String.raw`\b(?:trx?|tx|[\w$]*(?:prisma|db|database|knex|repo|repository|collection|supabase|mongo|entitymanager|stripe))\b`;
const CHAIN = String.raw`(?:\s{0,40}[?!]?\.\s{0,40}[\w$]{1,60}(?:\s{0,4}\([^()]{0,400}\))?){0,6}?`;
const WRITES = "insert|insertInto|insertMany|update|updateTable|updateMany|upsert|delete|deleteFrom|deleteMany|create|createMany|createManyAndReturn|save|remove|destroy|truncate|increment|decrement|merge|cancel|capture|confirm|\\$executeRaw|\\$executeRawUnsafe";
const DIRECT: RegExp[] = [
  new RegExp(`${STORES}${CHAIN}\\s{0,40}[?!]?\\.\\s{0,40}(?:${WRITES})\\s{0,4}[(\`]`, "gi"),
  /\b[\w$]+\s{0,40}\.\s{0,40}(?:deleteOne|updateOne|insertOne|replaceOne|bulkWrite|findOneAndDelete|findOneAndUpdate|findOneAndReplace|findByIdAndDelete|findByIdAndUpdate|findByIdAndRemove|createMany|updateMany|deleteMany|upsert)\s{0,4}\(/g,
  /\b[\w$]+\s{0,4}\.\s{0,4}save\s{0,4}\(\s{0,4}\)/g,
  /\b(?:axios|got|ky)\s{0,4}\.\s{0,4}(?:delete|put|patch)\s{0,4}\(/g,
  /\b[\w$]*(?:resend|mailer|transporter|sendgrid|sgmail|mailgun|twilio)\b(?:\s{0,4}\.\s{0,4}[\w$]{1,40}){0,3}?\s{0,4}\.\s{0,4}(?:send|sendMail|create)\s{0,4}\(/gi,
];
const LOGS = /^(?:log|logs|auditlog|auditlogs|accesslog|accesslogs|audit|audits|metric|metrics|analytics|telemetry|visit|visits|pageview|pageviews)$/;
const SESSIONS = /^sessions?$/;
/** Many applications add a line to a log, or move the end of the session, on every visit. That is not what the guard is for. Anything taken out of a log still is. */
function everyVisit(verb: string, table: string): boolean {
  const words = table.replace(/([a-z])([A-Z])/g, "$1 $2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
  const last = words.at(-1) ?? "";
  return (/^(?:insert|create|save)/i.test(verb) && (LOGS.test(last) || LOGS.test(words.slice(-2).join("")))) || (/^update/i.test(verb) && SESSIONS.test(last));
}
const HTTP = /\bmethod\s{0,4}:\s{0,4}["'`](PUT|PATCH|DELETE)["'`]/g;
/** What comes after the name of a table. "Delete from your list" is a sentence. */
const AFTER_TABLE = /^\s*(?:$|[(;"'`)]|(?:values|select|where|set|using|cascade|returning|default)\b)/i;
const SQL = /\b(?:INSERT\s+INTO|DELETE\s+FROM|TRUNCATE\s+TABLE|DROP\s+TABLE|insert\s+into|delete\s+from|truncate\s+table|drop\s+table)\b|\bUPDATE\s+[\w."]{1,80}\s+SET\b|\bupdate\s+[\w."]{1,80}\s+set\b/g;
/** Functions whose own code cannot be read go by their name. */
const VERB = /^(?:delete|destroy|cancel|revoke|refund|purge|archive|deactivate|suspend|approve|reject|withdraw|charge|capture|send(?:Mail|Email|Sms|Message|Notification|Invite|Invitation|Reminder))(?=[A-Z]|$)/;
const HARMLESS = /(?:Cookie|Cookies|Header|Headers|Param|Params|Cache|Key|Keys|Prop|Props|Query|AnimationFrame|IdleCallback)$/;
const sounds = (name: string) => VERB.test(name) && !HARMLESS.test(name) && !/^(?:delete|cancel|destroy|reject|archive|capture|approve|charge)$/.test(name);

/** A write in this piece of code itself, as short text, or null. Only names of functions and tables come back, never a value. */
function direct(piece: Masked): string | null {
  for (const pattern of DIRECT) {
    for (const match of piece.code.matchAll(pattern)) {
      const given = /^\s*([\w$.]+)\s*[,)]/.exec(piece.code.slice(match.index + match[0].length))?.[1];
      const parts = match[0].replace(/\([^()]*\)/g, "").replace(/[\s(`?!]/g, "").split(".");
      const verb = parts.at(-1) ?? "";
      // `db.insert(auditLogs)` and `prisma.auditLog.create(...)`.
      if (everyVisit(verb, given ?? "") || everyVisit(verb, parts.at(-2) ?? "")) continue;
      return parts.join(".").slice(0, 80);
    }
  }
  const http = [...piece.text.matchAll(HTTP)].find((match) => piece.code.startsWith("method", match.index));
  if (http) return `a ${http[1]} to another system`;
  for (const match of piece.text.matchAll(SQL)) {
    // Inside a text, where `code` has only spaces: a page may well say "delete from your basket".
    if (piece.code.slice(match.index, match.index + match[0].length).trim() !== "") continue;
    const verb = match[0].split(/\s+/)[0]?.toUpperCase() ?? "";
    const rest = piece.text.slice(match.index + match[0].length);
    const named = /^\s*(?:if\s+exists\s+)?["`]?([\w.]+|\$\{[^}]*\})["`]?/i.exec(rest);
    if (verb !== "UPDATE" && (!named || !AFTER_TABLE.test(rest.slice(named[0].length)))) continue;
    const table = verb === "UPDATE" ? (match[0].split(/\s+/)[1] ?? "") : (named?.[1] ?? "");
    if (!everyVisit(verb, table)) return `SQL ${verb}`;
  }
  return null;
}

/** The method of an object or a class, by its name. Null: it is not written there as one. */
function methodOf(piece: Masked, name: string): Masked | null {
  const pattern = new RegExp(`(?:^|[\\s{,;])(?:(?:public|private|protected|static|async|get)\\s+)*${name.replace(/\$/g, "\\$")}\\s*(?:=\\s*|:\\s*)?(?:async\\s*)?(?:function\\s*)?(\\()`, "g");
  for (const match of piece.code.matchAll(pattern)) {
    const after = closing(piece.code, match.index + match[0].length - 1);
    const rest = piece.code.slice(after, after + 400);
    const open = /^\s*(?::(?:[^;{}=]|\{[^{}]*\}(?=\s*[>|[])){0,200})?(?:=>\s*)?\{/.exec(rest);
    if (open) return cut(piece, match.index, closing(piece.code, after + open[0].length - 1));
    const short = /^\s*(?::[^;{}=]{0,100})?=>/.exec(rest);
    if (!short) continue;
    // `list: () => read(), remove: ...`: up to the comma or bracket that ends it.
    let end = after + short[0].length;
    for (let depth = 0; end < piece.code.length; end++) {
      const c = piece.code[end] ?? "";
      if ("({[".includes(c)) depth++;
      else if ((")}]".includes(c) && --depth < 0) || (depth === 0 && ",;".includes(c))) break;
    }
    return cut(piece, match.index, end);
  }
  return null;
}

/** In a `pages/api` handler one function takes every method. What is left is what a GET comes to. */
function onlyGet(piece: Masked): Masked {
  let { code, text } = piece;
  const drop = (from: number, to: number) => {
    const spaces = " ".repeat(Math.max(0, to - from));
    code = code.slice(0, from) + spaces + code.slice(to);
    text = text.slice(0, from) + spaces + text.slice(to);
  };
  // `if (req.method !== "POST") return ...` at the start: a GET goes no further.
  const gate = /\bif\s*\(\s*[\w.]*method\s*!==?\s*["'](\w+)["']\s*\)\s*(?:\{[^{}]{0,300}\breturn\b|return\b|throw\b)/.exec(text);
  if (gate && !/^(GET|HEAD)$/i.test(gate[1] ?? "")) drop(gate.index, code.length);
  // `if (req.method === "GET") { ... } else { ... }`
  for (const match of text.matchAll(/\bif\s*\(\s*[\w.]*method\s*===?\s*["'](?:GET|HEAD)["']\s*\)\s*\{/g)) {
    const end = closing(code, match.index + match[0].length - 1);
    const other = /^\s*else\s*\{/.exec(code.slice(end));
    if (other) drop(end, closing(code, end + other[0].length - 1));
  }
  for (const match of text.matchAll(/\bif\s*\(\s*[\w.]*method\s*===?\s*["'](\w+)["']\s*\)\s*/g)) {
    if (/^(GET|HEAD)$/i.test(match[1] ?? "")) continue;
    const at = match.index + match[0].length;
    drop(at, code[at] === "{" ? closing(code, at) : at + (/^[^;\n]*/.exec(code.slice(at))?.[0].length ?? 0));
  }
  for (const match of text.matchAll(/\bcase\s*["'](POST|PUT|PATCH|DELETE)["']\s*:/g)) {
    const end = /\b(?:case\s*["']|default\s*:)/.exec(text.slice(match.index + match[0].length));
    drop(match.index, end ? match.index + match[0].length + end.index : code.length);
  }
  return { code, text };
}

const KEYWORDS = new Set("if for while switch catch function return typeof await new super import require constructor".split(" "));

/** Made by another function and not written out, as in `export const GET = withUser(show)`: then the names in it are what runs. */
const made = (piece: Masked) => !/=>|\bfunction\b|\bclass\b/.test(piece.code);

class Reader {
  private readonly load: LoadImport;
  private readonly modules = new Map<string, Module>();
  private seen = new Set<string>();
  private byMethod = false;

  constructor(load: LoadImport) {
    this.load = load;
  }

  mod(file: SourceFile): Module {
    const known = this.modules.get(file.path) ?? readModule(file);
    this.modules.set(file.path, known);
    return known;
  }

  /** The piece of code behind a name, in this file or in the one it comes from. */
  private async find(mod: Module, name: string, exported = false, depth = 0): Promise<{ mod: Module; piece: Masked } | null> {
    if (depth > MAX_DEPTH) return null;
    const through = async (from: string, as: string) => {
      const file = await this.load(from, mod.file);
      return file ? this.find(this.mod(file), as, true, depth + 1) : null;
    };
    const given = exported || !mod.pieces.has(name) ? mod.exports.get(name) : undefined;
    if (given) return given.from === null ? this.find(mod, given.name, false, depth + 1) : through(given.from, given.name);
    const piece = mod.pieces.get(name);
    if (piece) return { mod, piece };
    const imported = mod.imports.get(name);
    if (imported) return through(imported.from, imported.name);
    for (const from of exported ? mod.all : []) {
      const found = await through(from, name);
      if (found) return found;
    }
    return null;
  }

  /** `byMethod`: one function takes every method, as in `pages/api`. */
  async reason(mod: Module, root: string, byMethod = false): Promise<string | null> {
    this.seen = new Set();
    this.byMethod = byMethod;
    const start = await this.find(mod, root, true);
    return start ? this.follow(start.mod, start.piece, 0, made(start.piece), null) : null;
  }

  /** `mentions`: every name in it counts, and not only what it calls. `self`: the class or object that the piece is a method of. */
  private async follow(mod: Module, whole: Masked, depth: number, mentions: boolean, self: Masked | null): Promise<string | null> {
    // What only a browser runs does not happen when the address is opened.
    if (mod.client) return null;
    const piece = this.byMethod ? onlyGet(whole) : whole;
    const own = direct(piece);
    if (own) return `${own} in ${mod.file}`;
    const visit = async (next: Module, found: Masked, what: string, all: boolean, of: Masked | null) => {
      const key = `${next.file} ${what}`;
      if (depth >= MAX_DEPTH || this.seen.size >= MAX_PIECES || this.seen.has(key)) return null;
      this.seen.add(key);
      return this.follow(next, found, depth + 1, all, of);
    };

    // A function that is called, and a component that is drawn.
    for (const match of piece.code.matchAll(mentions ? /(?<![.\w$])([\w$]+)\b/g : /(?<![.\w$])([\w$]+)\s{0,40}(?:<[\w\s,.[\]|]{1,80}>\s{0,40})?\(|(?<![\w$)\]])<([A-Z][\w$]*)/g)) {
      const name = match[1] ?? match[2] ?? "";
      if (KEYWORDS.has(name) || /\bfunction\s*\*?\s*$/.test(piece.code.slice(Math.max(0, match.index - 12), match.index))) continue;
      const found = await this.find(mod, name);
      if (found && found.piece !== whole) {
        const why = await visit(found.mod, found.piece, name, made(found.piece), null);
        if (why) return why;
      } else if (!found && sounds(name)) return `${name} in ${mod.file}`;
    }
    for (const match of piece.code.matchAll(/(?<![.\w$])([\w$]+)\s*[?!]?\.\s*([\w$]+)\s*\(/g)) {
      const [, object = "", method = ""] = match;
      const imported = mod.imports.get(object);
      let why: string | null = null;
      let known = false;
      if (imported?.name === "*") {
        const file = await this.load(imported.from, mod.file);
        const found = file ? await this.find(this.mod(file), method, true) : null;
        known = found !== null;
        if (found) why = await visit(found.mod, found.piece, method, made(found.piece), null);
      } else {
        const found = object === "this" ? (self ? { mod, piece: self } : null) : await this.find(mod, object);
        // `const orders = new OrderService()`: the method is in the class.
        const kind = found && object !== "this" ? /=\s*new\s+([\w$]+)/.exec(found.piece.code)?.[1] : undefined;
        const home = (kind && found ? await this.find(found.mod, kind) : null) ?? found;
        const inside = home && methodOf(home.piece, method);
        known = Boolean(inside);
        if (home && inside) why = await visit(home.mod, inside, `${kind ?? object}.${method}`, false, home.piece);
      }
      why ??= !known && sounds(method) ? `${object}.${method} in ${mod.file}` : null;
      if (why) return why;
    }
    return null;
  }
}

/** Is the first route chosen before the second where both fit? The application takes a fixed name before `{id}`, and that before "anything". */
function before(a: SourceRoute, b: SourceRoute): boolean {
  const [left, right] = [a, b].map((one) => one.template.split("/").filter(Boolean));
  const rank = (route: SourceRoute, parts: string[], i: number) => (i >= parts.length ? -1 : !parts[i]?.startsWith("{") ? 0 : route.rest && i === parts.length - 1 ? 2 : 1);
  // Without a "rest", an address has exactly as many parts as its route.
  if (!a.rest && !b.rest && left?.length !== right?.length) return false;
  for (let i = 0; i < Math.max(left?.length ?? 0, right?.length ?? 0); i++) {
    const [one, other] = [rank(a, left ?? [], i), rank(b, right ?? [], i)];
    if (one !== other) return one < other;
    // Two fixed names that differ: no address fits both.
    if (one === 0 && left?.[i] !== right?.[i]) return false;
  }
  return false;
}

export interface ChangingRoute {
  route: SourceRoute;
  /** What changes something and in which file, such as `db.delete in lib/orders.ts`. */
  why: string;
}

/** The routes that change something on a GET. `files`: the route files with their text, by path. */
export async function changingRoutes(routes: SourceRoute[], files: Map<string, SourceFile>, load: LoadImport): Promise<ChangingRoute[]> {
  const reader = new Reader(load);
  const found: ChangingRoute[] = [];
  for (const route of routes) {
    const file = files.get(route.file);
    if (!file || file.text === "") continue;
    const mod = reader.mod(file);
    const inPages = /^(?:src\/)?pages\//.test(route.file);
    let why: string | null = null;
    if (route.kind === "handler" && inPages) why = await reader.reason(mod, "default", true);
    else if (route.kind === "handler") why = route.methods.includes("GET") ? await reader.reason(mod, "GET") : null;
    else if (inPages) why = await reader.reason(mod, "getServerSideProps");
    else if (!mod.client) why = (await reader.reason(mod, "default")) ?? (await reader.reason(mod, "generateMetadata"));
    if (why) found.push({ route, why });
  }
  return found;
}

const MOST_EXCEPT = 50;

/** What the proxy is told: each route with the ones that the application would choose before it. */
export function guardedRoutes(changing: ChangingRoute[], routes: SourceRoute[]): SourceChange[] {
  const guarded = new Set(changing.map((one) => one.route.template));
  const pattern = ({ template, rest }: SourceRoute) => ({ route: template, ...(rest ? { rest } : {}) });
  return changing.map(({ route, why }) => {
    const except = routes.filter((other) => !guarded.has(other.template) && before(other, route)).map(pattern).slice(0, MOST_EXCEPT);
    return { ...pattern(route), why, ...(except.length > 0 ? { except } : {}) };
  });
}

/**
 * The proxy gets its settings in one environment variable, which Linux limits to 128 KB. What is left out
 * first only makes the guard stricter. A list that still does not fit stops the scan: never run it half guarded.
 */
export function fitChanges(changes: SourceChange[], limit = 90_000): SourceChange[] {
  const fits = (list: SourceChange[]) => Buffer.byteLength(JSON.stringify(list)) <= limit;
  if (fits(changes)) return changes;
  const strict = changes.map(({ route, rest, why }) => ({ route, why, ...(rest ? { rest } : {}) }));
  if (fits(strict)) return strict;
  const short = strict.map((one) => ({ ...one, why: "see the scan page" }));
  if (fits(short)) return short;
  throw new Error(`The source has ${changes.length} routes that change something when they are opened. That is more than the proxy can be given, so the scan was not started.`);
}
