import { type RoutePattern, type SourceChange, sourceReason } from "@/scanner-images/egress-proxy/guard";
import type { SourceFile, SourceRoute } from "./routes";
import { ledTo, matcherOf, type PathPattern, type Rewrites } from "./source-paths";
import { closing, cut, type Masked, maskSource, methodOf } from "./source-text";

/**
 * Which routes change something when they are only opened, read from the source of a Next.js app. The
 * source is read as text, and never run.
 *
 * It starts at what answers a GET, the layouts around a page and the middleware before it, and follows the
 * functions that are called from there, also into other files. It looks for a write to a database, a PUT, PATCH or DELETE to another system, and a message that
 * is sent. Installed packages are followed as well, as far as their code can be read. It is a reader and no compiler: what it finds is a good reason not to open a route, and what it
 * does not find proves nothing. The scan page says so.
 */

/** Opens a file that another one imports. Null: it is not there, is a package that goes by the names of what is called in it, or cannot be read. */
export type LoadImport = (specifier: string, from: string) => Promise<SourceFile | null>;

/** Files that only pass a name on. */
const MAX_HOPS = 20;
/** Pieces of code looked at for one route. Where there are more, the scan page says so. */
export const MAX_PIECES = 5000;

/** The same inside installed packages, for one route. A library can be endless. */
export const MAX_PACKAGE_PIECES = 1500;
/** The installed package that a file belongs to, or null: it is the application's own. */
export function packageOf(file: string): string | null {
  const at = file.lastIndexOf("node_modules/");
  return at < 0 ? null : (/^(?:@[^/]+\/)?[^/]+/.exec(file.slice(at + 13))?.[0] ?? null);
}

const TOP = /(?:export|async|function|const|let|var|class|abstract|type|interface|enum|import|declare|module)\b/y;
/** What a compiled file starts a statement with as well. */
const TOP_COMPILED = /(?:export|async|function|const|let|var|class|module|exports|Object|__export|__exportStar|tslib_\d+)\b/y;
const NAMED = /^(?:export\s+)?(?:default\s+)?(?:abstract\s+)?(?:async\s+)?(?:function\s*\*?|class|const|let|var)\s+([\w$]+)/;

interface Module {
  file: string;
  /** See `packageOf`. */
  pkg: string | null;
  client: boolean;
  /** Declarations at the top of the file, by name. `default` is what the file exports by default. */
  pieces: Map<string, Masked>;
  imports: Map<string, { from: string; name: string }>;
  exports: Map<string, { from: string | null; name: string }>;
  /** `export * from`. */
  all: string[];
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

/** `(0, orders_1.touch)(id)` is how a compiler writes `touch(id)`. As long as it was. */
function withoutWraps(masked: Masked): Masked {
  let { code, text } = masked;
  for (const match of masked.code.matchAll(/\(0,\s*([\w$]+(?:\.[\w$]+)?)\)(?=\s*\()/g)) {
    const name = match[1] ?? "";
    const plain = ` ${name}`.padEnd(match[0].length);
    code = code.slice(0, match.index) + plain + code.slice(match.index + plain.length);
    text = text.slice(0, match.index) + plain + text.slice(match.index + plain.length);
  }
  return { code, text };
}

/** One statement of a compiled file (CommonJS): what it takes in and what it gives out. False: it is neither. */
function readCompiled(mod: Module, piece: Masked): boolean {
  const { text } = piece;
  const taken = /^(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*(?:[\w$.]+\s*\(\s*){0,2}require\s*\(\s*["']([^"'\n]+)["']\s*\)(?:\s*\.\s*([\w$]+))?/.exec(text);
  if (taken) {
    const from = taken[3] ?? "";
    if (taken[1]) mod.imports.set(taken[1], { from, name: taken[4] ?? "*" });
    for (const [name, as] of names((taken[2] ?? "").replace(/:/g, " as "))) mod.imports.set(as, { from, name });
    return true;
  }
  /** `orders_1.touch`, `touch`: where what is given out comes from. */
  const give = (as: string, what: string) => {
    const [object = "", name] = what.split(".");
    const imported = name === undefined ? undefined : mod.imports.get(object);
    if (name === undefined) mod.exports.set(as, { from: null, name: object });
    else if (imported?.name === "*") mod.exports.set(as, { from: imported.from, name });
  };
  const all = /^(?:[\w$]+\.)?__exportStar\s*\(\s*require\s*\(\s*["']([^"'\n]+)["']/.exec(text)?.[1] ?? /^module\.exports\s*=\s*require\s*\(\s*["']([^"'\n]+)["']\s*\)\s*;?\s*$/.exec(text)?.[1];
  if (all) return mod.all.push(all) > 0;
  const getter = /^Object\.defineProperty\s*\(\s*(?:module\.)?exports\s*,\s*["']([\w$]+)["'][\s\S]*?\breturn\s+([\w$]+(?:\.[\w$]+)?)/.exec(text);
  if (getter) return (give(getter[1] ?? "", getter[2] ?? ""), true);
  if (/^__export\s*\(/.test(text)) {
    for (const match of text.matchAll(/([\w$]+)\s*:\s*\(\)\s*=>\s*([\w$]+)/g)) give(match[1] ?? "", match[2] ?? "");
    return true;
  }
  const named = /^(?:module\.)?exports\.([\w$]+)\s*=\s*/.exec(text);
  if (named) {
    const rest = text.slice(named[0].length).trim().replace(/;$/, "");
    if (/\bvoid 0$/.test(rest)) return true;
    if (/^[\w$]+(?:\.[\w$]+)?$/.test(rest)) give(named[1] ?? "", rest);
    else if (!mod.pieces.has(named[1] ?? "")) mod.pieces.set(named[1] ?? "", piece);
    return true;
  }
  const whole = /^module\.exports\s*=\s*/.exec(text);
  if (!whole) return /^Object\b/.test(text);
  const rest = text.slice(whole[0].length).trim().replace(/;$/, "");
  if (/^[\w$]+$/.test(rest)) give("default", rest);
  else mod.pieces.set("default", piece);
  if (rest.startsWith("{")) for (const match of rest.matchAll(/[{,]\s*([\w$]+)\s*(?::\s*([\w$]+)\s*)?(?=[,}])/g)) give(match[1] ?? "", match[2] ?? match[1] ?? "");
  return true;
}

export function readModule(file: SourceFile): Module {
  const pkg = packageOf(file.path);
  const read = maskSource(file.text);
  const masked = withoutActions(pkg === null ? read : withoutWraps(read));
  const top = pkg === null ? TOP : TOP_COMPILED;
  const { code, text } = masked;
  const mod: Module = { file: file.path, pkg, client: /^\s*["']use client["']/.test(text), pieces: new Map(), imports: new Map(), exports: new Map(), all: [] };
  const starts: number[] = [];
  let depth = 0;
  for (let i = 0; i < code.length; i++) {
    if (depth === 0 && (i === 0 || code[i - 1] === "\n" || code[i - 1] === ";" || (pkg !== null && code[i - 1] === "}"))) {
      top.lastIndex = i;
      if (top.test(code)) starts.push(i);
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
    const space = /^export\s*\*\s*as\s+([\w$]+)/.exec(piece.code)?.[1];
    if (space && from !== null) {
      mod.imports.set(space, { from, name: "*" });
      mod.exports.set(space, { from: null, name: space });
      continue;
    }
    if (/^export\s*\*/.test(piece.code)) {
      if (from !== null) mod.all.push(from);
      continue;
    }
    if (pkg !== null && !/^export\b/.test(piece.code) && readCompiled(mod, piece)) continue;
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
/** In a library, `collection.delete()` and `context.save()` are mostly about memory. There only what says by itself that it leaves the process counts. */
const IN_PACKAGE: RegExp[] = [new RegExp(`\\b[\\w$]*(?:prisma|db|database|knex)\\b${CHAIN}\\s{0,40}[?!]?\\.\\s{0,40}(?:insert|insertInto|insertMany|update|updateTable|updateMany|upsert|delete|deleteFrom|deleteMany|create|createMany|createManyAndReturn|truncate|increment|decrement|\\$executeRaw|\\$executeRawUnsafe)\\s{0,4}[(\`]`, "gi"), ...DIRECT.filter((_one, n) => n !== 0 && n !== 2)];
const LOGS = /^(?:log|logs|auditlog|auditlogs|accesslog|accesslogs|audit|audits|metric|metrics|analytics|telemetry|visit|visits|pageview|pageviews)$/;
const SESSIONS = /^sessions?$/;
/** Many applications add a line to a log, or move the end of the session, on every visit. That is not what the guard is for. Anything taken out of a log still is. */
export function everyVisit(verb: string, table: string): boolean {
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
export const sounds = (name: string) => VERB.test(name) && !HARMLESS.test(name) && !/^(?:delete|cancel|destroy|reject|archive|capture|approve|charge)$/.test(name);

const DATABASE = /(?:^|[a-z])(?:trx?|tx|db|database|knex)$/i;

export interface Own {
  /** As short text. Only names of functions and tables, never a value. */
  writes: string[];
  /** Writes that are let through: see `everyVisit`. */
  passed: string[];
}

/** Writes in SQL that is written out. Gives back where they stand. */
export function addSql(piece: Masked, own: Own): Set<number> {
  const sql = new Set<number>();
  for (const match of piece.text.matchAll(SQL)) {
    // Inside a text, where `code` has only spaces: a page may well say "delete from your basket".
    if (piece.code.slice(match.index, match.index + match[0].length).trim() !== "") continue;
    const verb = match[0].split(/\s+/)[0]?.toUpperCase() ?? "";
    const rest = piece.text.slice(match.index + match[0].length, match.index + match[0].length + 400);
    const named = /^\s*(?:if\s+exists\s+)?["`]?([\w.]+|\$\{[^}]*\})["`]?/i.exec(rest);
    if (verb !== "UPDATE" && (!named || !AFTER_TABLE.test(rest.slice(named[0].length)))) continue;
    const table = (verb === "UPDATE" ? (match[0].split(/\s+/)[1] ?? "") : (named?.[1] ?? "")).replace(/["`]/g, "");
    const name = /^\$\{\s*([\w$.]+)\s*\}$/.exec(table)?.[1] ?? table;
    sql.add(match.index);
    own[everyVisit(verb, name) ? "passed" : "writes"].push(`SQL ${verb}${/^[\w$.]+$/.test(name) ? ` ${name}` : ""}`);
  }
  return sql;
}

/** The names that a file takes from iron-session. */
const fromIronSession = (mod: Module): boolean => [...mod.imports.values()].some((one) => /^iron-session(?:\/|$)/.test(one.from));

/**
 * `session.save()` of iron-session writes the cookie of the caller, and nothing that anybody else reads. It is known
 * by where the session comes from: `req.session`, what `getIronSession()` gave in this piece of code, or a name with
 * "session" in it in a file that imports iron-session. Any other `save()` is a write.
 */
function ownSession(piece: Masked, mod: Module | undefined, at: number, object: string): boolean {
  if (object === "session" && /\b(?:req|request)\s*[?!]?\.\s*$/.test(piece.code.slice(Math.max(0, at - 20), at))) return true;
  if (new RegExp(String.raw`(?:const|let|var)\s+${object.replace(/\$/g, "\\$")}\s*=\s*(?:await\s+)?getIronSession\b`).test(piece.code)) return true;
  return mod !== undefined && /session/i.test(object) && fromIronSession(mod);
}

/** The writes in this piece of code itself. `mod`: the file it stands in, where that is known. */
function direct(piece: Masked, patterns = DIRECT, mod?: Module): Own {
  const own: Own = { writes: [], passed: [] };
  const sql = addSql(piece, own);
  // Two patterns can see the same call.
  const ends = new Set<number>();
  for (const pattern of patterns) {
    for (const match of piece.code.matchAll(pattern)) {
      const end = match.index + match[0].length;
      if (ends.has(end)) continue;
      ends.add(end);
      const given = /^\s*["'`]?([\w$.]+)["'`]?\s*[,)]/.exec(piece.text.slice(end, end + 200))?.[1];
      const parts = match[0].replace(/\([^()]*\)/g, "").replace(/[\s(`?!]/g, "").split(".");
      const verb = parts.at(-1) ?? "";
      if (verb === "save" && parts.length === 2 && ownSession(piece, mod, match.index, parts[0] ?? "")) {
        own.passed.push(`${parts[0]}.save`);
        continue;
      }
      // The SQL in it was read above, and says more than this does.
      if (verb.startsWith("$executeRaw") && [...sql].some((at) => at >= end && /^[\s"'`]*$/.test(piece.text.slice(end, at)))) continue;
      // `db.insert(auditLogs)` and `prisma.auditLog.create(...)`.
      const table = parts.length === 2 && DATABASE.test(parts[0] ?? "") ? given : undefined;
      const passed = everyVisit(verb, given ?? "") || everyVisit(verb, parts.at(-2) ?? "");
      own[passed ? "passed" : "writes"].push(`${parts.join(".").slice(0, 80)}${table ? `(${table.slice(0, 60)})` : ""}`);
    }
  }
  for (const match of piece.text.matchAll(HTTP)) if (piece.code.startsWith("method", match.index)) own.writes.push(`a ${match[1]} to another system`);
  return own;
}

const ADDS = /^(?:insert|insertInto|insertOne|insertMany|create|createMany|createManyAndReturn|update|updateTable|updateOne|updateMany|upsert|save|increment|decrement|findOneAndUpdate|findByIdAndUpdate)$/;
/** The same in Laravel. `restore` and `sync` are not among them: they undo or take away. */
const LARAVEL_ADDS = /^(?:insertOrIgnore|insertGetId|insertUsing|updateOrCreate|updateOrInsert|updateExistingPivot|firstOrCreate|createOrFirst|createOrUpdate|(?:force)?create(?:Many)?(?:Quietly)?|(?:save|update)(?:Quietly|OrFail)|saveMany(?:Quietly)?|(?:in|de)crement(?:Quietly|Each)|touch(?:Quietly)?|push|syncWithoutDetaching|attach|markAsRead|markAsUnread)$/;

/** The same in Yii. */
const YII_ADDS = /^(?:updateAttributes|updateAll|updateCounters|updateAllCounters|batchInsert)$/;

/** A program that the app starts, by the PHP function that starts it. */
const STARTS_PROGRAM = /^(?:exec|shell_exec|system|passthru|proc_open|popen)$/i;

/**
 * May a person allow this write on a visit? A new row or a changed one, such as a counter. And a program
 * that the app starts at the place the person names: what it does cannot be read here, so the person who
 * owns the target reads the code and says so in the reason (decided with the owner on 2026-12-23: a page
 * that only minifies its own script was held shut, and with it every record page of the app).
 * Never what takes something away, pays, sends a message or changes another system (Rule 7).
 */
export function mayAllow(write: string): boolean {
  const what = write.replace(/ in .*$/, "");
  if (STARTS_PROGRAM.test(what)) return true;
  if (what.startsWith("SQL ")) return /^SQL (?:INSERT|UPDATE) [\w$.]+$/.test(what);
  const parts = what.replace(/\([^()]*\)$/, "").split(/\.|::|->/);
  const verb = parts.at(-1) ?? "";
  return parts.length > 1 && (ADDS.test(verb) || LARAVEL_ADDS.test(verb) || YII_ADDS.test(verb)) && !/^payment: |stripe|resend|mail|transporter|sendgrid|twilio/i.test(what);
}

/**
 * The settings of a sign-in library (Auth.js, Better Auth) hold code that runs when somebody signs in or
 * registers. It stands beside what runs on every visit, and is left out where the route is not the sign-in.
 */
function withoutSignIn(piece: Masked): Masked {
  if (!/\b(?:NextAuth\w*|betterAuth\w*|AuthOptions|AuthConfig)\b/.test(piece.code)) return piece;
  let { code, text } = piece;
  for (const match of piece.code.matchAll(/(?<![.\w$])(?:signIn|signOut|authorize|events|databaseHooks|createUser|linkAccount|sendVerificationRequest|sendVerificationEmail|sendResetPassword)\s*(?=[:(])/g)) {
    let end = match.index + match[0].length;
    for (let depth = 0; end < code.length; end++) {
      const c = piece.code[end] ?? "";
      if ("({[".includes(c)) depth++;
      else if ((")}]".includes(c) && --depth < 0) || (depth === 0 && ",;".includes(c))) break;
    }
    const spaces = " ".repeat(end - match.index);
    code = code.slice(0, match.index) + spaces + code.slice(end);
    text = text.slice(0, match.index) + spaces + text.slice(end);
  }
  return { code, text };
}

/** The methods of a request that send something. Only these count: `order.method === "card"` asks for no request at all. */
const SENDS = "POST|PUT|PATCH|DELETE";
/** `req.method === "POST"`, also the other way round, and nothing else in it. */
const ASKS_SENT = new RegExp(String.raw`^\s*(?:[\w$.?]*\bmethod\s*===?\s*["'](?:${SENDS})["']|["'](?:${SENDS})["']\s*===?\s*[\w$.?]*\bmethod)\s*$`);

/** The parts of a condition between one operator, at its own depth. */
function partsOf(code: string, operator: "&&" | "||"): { at: number; end: number }[] {
  const out: { at: number; end: number }[] = [];
  let [depth, from] = [0, 0];
  for (let i = 0; i < code.length; i++) {
    const c = code[i] ?? "";
    if ("({[".includes(c)) depth++;
    else if (")}]".includes(c)) depth--;
    else if (depth === 0 && code.startsWith(operator, i)) {
      out.push({ at: from, end: i });
      from = i + 2;
      i++;
    }
  }
  return [...out, { at: from, end: code.length }];
}

/** Is this condition never true for a request that only reads? Every way to make it true asks for a method that sends something. */
function onlySent(code: string, text: string): boolean {
  if (/\?(?!\.)/.test(code)) return false;
  return partsOf(code, "||").every(({ at, end }) => partsOf(code.slice(at, end), "&&").some((part) => ASKS_SENT.test(text.slice(at + part.at, at + part.end))));
}

/**
 * Where one function takes every method, as a `pages/api` handler, `getServerSideProps` of a page that shows
 * and saves its form, and the middleware: what is left is what a request that only reads comes to. A branch
 * is left out only where the code asks for a method that sends something. A branch for GET leaves its
 * `else` in: a HEAD and an OPTIONS request are let through by the proxy too, and reach it.
 */
function onlyGet(piece: Masked): Masked {
  let { code, text } = piece;
  const drop = (from: number, to: number) => {
    const spaces = " ".repeat(Math.max(0, to - from));
    code = code.slice(0, from) + spaces + code.slice(to);
    text = text.slice(0, from) + spaces + text.slice(to);
  };
  // `if (req.method !== "POST") return ...` at the start: a GET goes no further.
  const gate = new RegExp(String.raw`\bif\s*\(\s*[\w$.?]*\bmethod\s*!==?\s*["'](?:${SENDS})["']\s*\)\s*(?:\{[^{}]{0,300}\breturn\b|return\b|throw\b)`).exec(piece.text);
  // Only at the top of the function: inside another branch it would not stop every GET.
  const above = gate ? piece.code.slice(0, gate.index) : "";
  if (gate && piece.code.startsWith("if", gate.index) && above.split("{").length - above.split("}").length === 1) drop(gate.index, code.length);
  for (const match of piece.code.matchAll(/(?<![\w$.])if\s*\(/g)) {
    const open = match.index + match[0].length - 1;
    const end = closing(piece.code, open);
    if (!onlySent(piece.code.slice(open + 1, end - 1), piece.text.slice(open + 1, end - 1))) continue;
    const at = end + (/^\s*/.exec(piece.code.slice(end))?.[0].length ?? 0);
    drop(at, piece.code[at] === "{" ? closing(piece.code, at) : at + (/^[^;\n]*/.exec(piece.code.slice(at))?.[0].length ?? 0));
  }
  // `req.method === "POST" && (await save())`
  for (const match of piece.text.matchAll(new RegExp(String.raw`(?<![\w$.?])[\w$.?]*\bmethod\s*===?\s*["'](?:${SENDS})["']\s*&&`, "g"))) {
    if (!/^[\w$.?]*method/.test(piece.code.slice(match.index))) continue;
    let to = match.index + match[0].length;
    for (let depth = 0; to < piece.code.length; to++) {
      const c = piece.code[to] ?? "";
      if ("({[".includes(c)) depth++;
      else if ((")}]".includes(c) && --depth < 0) || (depth === 0 && (",;:\n".includes(c) || piece.code.startsWith("||", to) || (c === "?" && piece.code[to + 1] !== ".")))) break;
    }
    drop(match.index + match[0].length, to);
  }
  // `switch (req.method) { case "POST": ... }`, where nothing before the case falls into it.
  for (const match of piece.text.matchAll(new RegExp(String.raw`\bcase\s*["'](?:${SENDS})["']\s*:`, "g"))) {
    if (!piece.code.startsWith("case", match.index)) continue;
    const before = piece.code.slice(0, match.index);
    const asked = before.lastIndexOf("switch");
    const open = asked < 0 ? -1 : before.indexOf("(", asked);
    const shut = open < 0 ? -1 : closing(before, open);
    if (open < 0 || !/(?:^|[\s.(])method\s*(?:\??\.\s*toUpperCase\s*\(\s*\)\s*)?$/.test(before.slice(open + 1, shut - 1).trimEnd())) continue;
    const trimmed = before.trimEnd();
    const first = /^\s*\{\s*$/.test(before.slice(shut));
    const last = trimmed.replace(/;$/, "");
    let from = last.length;
    for (let depth = 0; from > 0; from--) {
      const c = last[from - 1] ?? "";
      if (")}]".includes(c)) depth++;
      else if ("({[".includes(c) && --depth < 0) break;
      else if (depth === 0 && ";:".includes(c)) break;
    }
    if (!first && !(trimmed.endsWith(";") && /^\s*(?:return|break|throw|continue)\b/.test(last.slice(from)))) continue;
    const next = /\b(?:case\b|default\s*:)/.exec(piece.code.slice(match.index + match[0].length));
    // No further than the end of the switch: what comes after it runs for a HEAD request too.
    const body = piece.code.indexOf("{", shut);
    const until = closing(piece.code, body) - 1;
    drop(match.index, Math.min(next ? match.index + match[0].length + next.index : until, until));
  }
  return { code, text };
}

const KEYWORDS = new Set("if for while switch catch function return typeof await new super import require constructor".split(" "));

/** Made by another function and not written out, as in `export const GET = withUser(show)`: then the names in it are what runs. */
const made = (piece: Masked) => !/=>|\bfunction\b|\bclass\b/.test(piece.code);

/** One function, class or method that a route comes to. */
interface Step {
  mod: Module;
  piece: Masked;
  /** What it is called by where it was first come to. For the way to a write only. */
  name: string;
  /** Every name in it counts, and not only what it calls. */
  mentions: boolean;
  /** The class or object that it is a method of. */
  self: Masked | null;
  read: Map<string, Promise<Own & { next: Step[] }>>;
}

/** `byMethod`: one function takes every method, as in `pages/api`. `signIn`: the route is where people sign in. */
interface Mode {
  byMethod?: boolean;
  signIn?: boolean;
}

/** What a route does when it is opened. `cut`: there was more code than is followed. */
export interface Visit {
  writes: string[];
  passed: string[];
  cut: boolean;
  /** For a write that is not in the first piece of code: the way there, one function after the other. Absent: there is none. */
  trails?: Trails;
}

/** By the write, as it is in `writes`. */
export type Trails = Record<string, string[]>;

/** No way is told with more steps than this: the first and the last of it are kept. */
export const MOST_STEPS = 10;

/** The way to a piece of code, from where the route starts. `from`: for each piece, the one that led to it first. */
export function wayTo<T>(last: T, from: ReadonlyMap<T, T>, label: (one: T) => string): string[] {
  const way: string[] = [];
  const seen = new Set<T>();
  for (let one: T | undefined = last; one !== undefined && !seen.has(one); one = from.get(one)) {
    seen.add(one);
    const said = label(one);
    if (way[0] !== said) way.unshift(said);
  }
  return way.length <= MOST_STEPS ? way : [...way.slice(0, MOST_STEPS / 2), `${way.length - MOST_STEPS} more`, ...way.slice(-MOST_STEPS / 2)];
}

/** The ways of two readings together. The first that was found stays. */
export function joinTrails(...all: (Trails | undefined)[]): { trails?: Trails } {
  const trails: Trails = {};
  for (const one of all) for (const [write, way] of Object.entries(one ?? {})) trails[write] ??= way;
  return Object.keys(trails).length > 0 ? { trails } : {};
}

export const NOTHING: Visit = { writes: [], passed: [], cut: false };

export class Reader {
  private readonly load: LoadImport;
  private readonly most: number;
  private readonly modules = new Map<string, Module>();
  /** By the piece itself and the name of the method in it, so that two names for one function are one, and two functions under one name are two. */
  private readonly steps = new Map<Masked, Map<string, Step>>();
  /** Installed packages in which something is called that could not be found, or that went on for too long. */
  readonly lost = new Set<string>();

  constructor(load: LoadImport, most = MAX_PIECES) {
    this.load = load;
    this.most = most;
  }

  mod(file: SourceFile): Module {
    const known = this.modules.get(file.path) ?? readModule(file);
    this.modules.set(file.path, known);
    return known;
  }

  private step(mod: Module, piece: Masked, method = "", name = method): Step | null {
    const known = this.steps.get(piece) ?? new Map<string, Step>();
    this.steps.set(piece, known);
    const before = known.get(method);
    if (before) return before;
    const inside = method === "" ? piece : methodOf(piece, method);
    if (!inside) return null;
    const step: Step = { mod, piece: inside, name, mentions: method === "" && made(piece), self: method === "" ? null : piece, read: new Map() };
    known.set(method, step);
    return step;
  }

  /** The piece of code behind a name, in this file or in the one it comes from. */
  private async find(mod: Module, name: string, exported = false, hops = 0): Promise<{ mod: Module; piece: Masked } | null> {
    if (hops > MAX_HOPS) return null;
    const through = async (from: string, as: string) => {
      const file = await this.load(from, mod.file);
      return file ? this.find(this.mod(file), as, true, hops + 1) : null;
    };
    const given = exported || !mod.pieces.has(name) ? mod.exports.get(name) : undefined;
    if (given) return given.from === null ? this.find(mod, given.name, false, hops + 1) : through(given.from, given.name);
    const piece = mod.pieces.get(name);
    if (piece) return { mod, piece };
    const imported = mod.imports.get(name);
    // A whole module that is called as one function.
    if (imported) return through(imported.from, imported.name === "*" ? "default" : imported.name);
    for (const from of exported ? mod.all : []) {
      const found = await through(from, name);
      if (found) return found;
    }
    // `module.exports = { touch(id) { ... } }`
    const whole = mod.pkg !== null && exported && name !== "default" ? mod.pieces.get("default") : undefined;
    const inside = whole && methodOf(whole, name);
    if (!inside) return null;
    // Kept, so that it is one piece however often it is asked for.
    mod.pieces.set(name, inside);
    return { mod, piece: inside };
  }

  /** The module that a name stands for as a whole: `import * as orders`, also when another file passes it on. */
  private async whole(mod: Module, name: string, exported = false, hops = 0): Promise<Module | null> {
    if (hops > MAX_HOPS || (!exported && mod.pieces.has(name))) return null;
    const given = exported ? mod.exports.get(name) : undefined;
    if (given?.from === null) return this.whole(mod, given.name, false, hops + 1);
    const next = given ?? (exported ? undefined : mod.imports.get(name));
    const file = next?.from ? await this.load(next.from, mod.file) : null;
    if (next && file) return next.name === "*" ? this.mod(file) : this.whole(this.mod(file), next.name, true, hops + 1);
    for (const from of exported ? mod.all : []) {
      const passed = await this.load(from, mod.file);
      const found = passed && (await this.whole(this.mod(passed), name, true, hops + 1));
      if (found) return found;
    }
    return null;
  }

  /** Everything that runs from one function of a file. `method`: from that method of it. */
  async visit(mod: Module, root: string, mode: Mode = {}, method = ""): Promise<Visit> {
    const start = await this.find(mod, root, true);
    const first = start && this.step(start.mod, start.piece, method, method || root);
    if (!first) return NOTHING;
    const [writes, passed] = [new Set<string>(), new Set<string>()];
    let cut = false;
    const from = new Map<Step, Step>();
    const trails: Trails = {};
    const label = (one: Step) => {
      const place = one.mod.pkg === null ? one.mod.file : `the package ${one.mod.pkg}`;
      return one.name === "" || one.name === "default" ? place : `${one.name} in ${place}`;
    };
    // The nearest code first. A set takes what is added while it is gone through.
    const steps = new Set([first]);
    let inPackages = 0;
    for (const step of steps) {
      const read = await this.read(step, mode);
      for (const one of read.writes) {
        if (!writes.has(one) && step !== first) trails[one] = wayTo(step, from, label);
        writes.add(one);
      }
      for (const one of read.passed) passed.add(one);
      for (const next of read.next) {
        if (steps.has(next)) continue;
        if (next.mod.pkg !== null) {
          if (inPackages >= MAX_PACKAGE_PIECES) this.lost.add(next.mod.pkg);
          else if (steps.add(next)) inPackages++;
        } else if (steps.size - inPackages >= this.most) cut = true;
        else steps.add(next);
        if (steps.has(next)) from.set(next, step);
      }
    }
    return { writes: [...writes], passed: [...passed], cut, ...joinTrails(trails) };
  }

  /** Each piece is read once, however many routes come to it. */
  private read(step: Step, mode: Mode): Promise<Own & { next: Step[] }> {
    const key = `${mode.byMethod ?? false} ${mode.signIn ?? false}`;
    const known = step.read.get(key) ?? this.readStep(step, mode);
    step.read.set(key, known);
    return known;
  }

  private async readStep({ mod, piece: whole, mentions, self }: Step, mode: Mode): Promise<Own & { next: Step[] }> {
    // What only a browser runs does not happen when the address is opened.
    if (mod.client) return { writes: [], passed: [], next: [] };
    const signing = mode.signIn ? whole : withoutSignIn(whole);
    const piece = mode.byMethod ? onlyGet(signing) : signing;
    const own = direct(piece, mod.pkg === null ? DIRECT : IN_PACKAGE, mod);
    const place = mod.pkg === null ? mod.file : `the package ${mod.pkg}`;
    const writes = own.writes.map((one) => `${one} in ${place}`);
    /** Something in a package that is called and was not found, although the package could be opened. */
    const missed = async (name: string) => {
      const from = mod.imports.get(name)?.from;
      const pkg = from === undefined ? null : packageOf((await this.load(from, mod.file))?.path ?? "");
      if (pkg !== null) this.lost.add(pkg);
    };
    /** A name counts where the code behind it cannot be read, and also where it is in a package: not everything in there is understood. */
    const byName = (name: string, found: boolean, outside: boolean) => mod.pkg === null && (!found || outside) && sounds(name);
    const next: Step[] = [];
    const follow = (step: Step | null) => {
      if (step) next.push(step);
      return step !== null;
    };

    // A function that is called, and a component that is drawn.
    const called = new Set<string>();
    for (const match of piece.code.matchAll(mentions ? /(?<![.\w$])([\w$]+)\b/g : /(?<![.\w$])([\w$]+)\s{0,40}(?:<[\w\s,.[\]|]{1,80}>\s{0,40})?\(|(?<![\w$)\]])<([A-Z][\w$]*)/g)) {
      const name = match[1] ?? match[2] ?? "";
      if (called.has(name) || KEYWORDS.has(name) || /\bfunction\s*\*?\s*$/.test(piece.code.slice(Math.max(0, match.index - 12), match.index))) continue;
      called.add(name);
      const found = await this.find(mod, name);
      // Making an object of a package's class runs its constructor, and not all of its methods.
      if (found) follow(this.step(found.mod, found.piece, found.mod.pkg !== null && /^(?:export\s+)?(?:default\s+)?(?:(?:const|let|var)\s+[\w$]+\s*=\s*)?class\b/.test(found.piece.code) ? "constructor" : "", name));
      // `z` in `z.object()` is a whole module, and what is called of it is looked at below.
      else if (!(mentions && (await this.whole(mod, name)))) await missed(name);
      if (byName(name, found !== null, (found?.mod.pkg ?? null) !== null)) writes.push(`${name} in ${place}`);
    }
    const asked = new Set<string>();
    for (const match of piece.code.matchAll(/(?<![.\w$])([\w$]+)\s*[?!]?\.\s*([\w$]+)\s*\(/g)) {
      const [, object = "", method = ""] = match;
      if (asked.has(`${object}.${method}`)) continue;
      asked.add(`${object}.${method}`);
      const imported = mod.imports.get(object);
      let known = false;
      let outside = false;
      const ofModule = async (home: Module | null) => {
        const found = home && (await this.find(home, method, true));
        outside = (found?.mod.pkg ?? null) !== null;
        return found !== null && follow(this.step(found.mod, found.piece, "", method));
      };
      const space = imported ? await this.whole(mod, object) : null;
      if (imported?.name === "*" || space) known = await ofModule(space);
      else {
        const found = object === "this" ? (self ? { mod, piece: self } : null) : await this.find(mod, object);
        // `const orders = new OrderService()`: the method is in the class.
        const kind = found && object !== "this" ? /=\s*new\s+([\w$]+)/.exec(found.piece.code)?.[1] : undefined;
        const home = (kind && found ? await this.find(found.mod, kind) : null) ?? found;
        known = home !== null && follow(this.step(home.mod, home.piece, method, `${kind ?? object}.${method}`));
        outside = (home?.mod.pkg ?? null) !== null;
        // `import orders from "orders"` is the whole of a package that has no default.
        const file = !known && imported?.name === "default" ? await this.load(imported.from, mod.file) : null;
        if (file && packageOf(file.path) !== null) known = await ofModule(this.mod(file));
      }
      if (!known && imported) await missed(object);
      if (byName(method, known, outside)) writes.push(`${object}.${method} in ${place}`);
    }
    return { writes, passed: own.passed.map((one) => `${one} in ${place}`), next };
  }
}

/** Is the first route chosen before the second where both fit? The application takes a fixed name before `{id}`, and that before "anything". */
function before(a: Pick<SourceRoute, "template" | "rest">, b: Pick<SourceRoute, "template" | "rest">): boolean {
  const [left, right] = [a, b].map((one) => one.template.split("/").filter(Boolean));
  const rank = (route: Pick<SourceRoute, "rest">, parts: string[], i: number) => (i >= parts.length ? -1 : !parts[i]?.startsWith("{") ? 0 : route.rest && i === parts.length - 1 ? 2 : 1);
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

/** Code that runs when an address is opened: a route's own, or one that routes share, such as a layout or the middleware. */
export interface Place extends Visit {
  /** The route as `/orders/{id}`, or the file where routes share it. */
  place: string;
  file: string;
  /** The routes it runs for. */
  routes: SourceRoute[];
  /** Middleware runs for addresses that are no route as well. */
  patterns?: PathPattern[];
}

const SHARED = ["layout", "template"];
const PAGES = /^(?:src\/)?pages\//;

/** Every place whose code was read, with what it does on a GET. `files`: the files of the route trees by path, the routes' own with their text. */
export async function readPlaces(routes: SourceRoute[], files: Map<string, SourceFile>, load: LoadImport, basePath = "", reader = new Reader(load)): Promise<Place[]> {
  const found = new Map<string, Place>();
  const add = (place: string, file: string, route: SourceRoute | null, ...visits: Visit[]) => {
    const one: Place = found.get(place) ?? { place, file, routes: [], writes: [], passed: [], cut: false };
    found.set(place, one);
    if (route && !one.routes.includes(route)) one.routes.push(route);
    for (const visit of visits) {
      one.writes = [...new Set([...one.writes, ...visit.writes])];
      one.passed = [...new Set([...one.passed, ...visit.passed])];
      one.cut ||= visit.cut;
      Object.assign(one, joinTrails(one.trails, visit.trails));
    }
    return one;
  };
  /** A page of `pages/` runs in the browser too, so only what the server alone runs counts. */
  // `getServerSideProps` takes every method: a page that shows and saves its form asks there which one it is.
  const onServer = async (mod: Module) => [await reader.visit(mod, "getServerSideProps", { byMethod: true }), await reader.visit(mod, "default", { byMethod: true }, "getInitialProps")];
  const drawn = async (mod: Module) => [await reader.visit(mod, "default"), await reader.visit(mod, "generateMetadata")];
  const shared = new Map<string, Promise<Visit[] | null>>();
  /** Null: there is no such file. */
  const readShared = (file: string, inPages: boolean) => {
    const read = async () => {
      const known = files.has(file) ? await load(`./${file.split("/").at(-1) ?? ""}`, file) : null;
      return known ? (inPages ? onServer : drawn)(reader.mod(known)) : null;
    };
    const visits = shared.get(file) ?? read();
    shared.set(file, visits);
    return visits;
  };

  for (const route of routes) {
    const file = files.get(route.file);
    const inPages = PAGES.test(route.file);
    if (file && file.text !== "") {
      const mod = reader.mod(file);
      const signIn = /(?:^|\/)auth\/\[\.\.\.|\[\.\.\.nextauth\]/i.test(route.file);
      if (route.kind === "handler" && inPages) add(route.template, route.file, route, await reader.visit(mod, "default", { byMethod: true, signIn }));
      else if (route.kind === "handler") add(route.template, route.file, route, ...(route.methods.includes("GET") ? [await reader.visit(mod, "GET", { signIn })] : []));
      else add(route.template, route.file, route, ...(inPages ? await onServer(mod) : await drawn(mod)));
    }
    if (route.kind !== "page") continue;
    const folders = route.file.split("/").slice(0, -1);
    const root = folders.indexOf(inPages ? "pages" : "app") + 1;
    const above = inPages ? ["_app", "_document"].map((name) => `${folders.slice(0, root).join("/")}/${name}`) : folders.slice(root - 1).flatMap((_folder, i) => SHARED.map((name) => `${folders.slice(0, root + i).join("/")}/${name}`));
    for (const name of above) {
      for (const extension of [".tsx", ".jsx", ".js", ".ts"]) {
        const visits = await readShared(name + extension, inPages);
        if (visits) add(name + extension, name + extension, route, ...visits);
      }
    }
  }

  // Next.js 16 calls it proxy.ts.
  for (const [name, folder] of ["middleware", "proxy"].flatMap((one) => [[one, ""], [one, "src/"]] as const)) {
    const file = routes.length > 0 ? await load(`./${name}`, `${folder}x.ts`) : null;
    if (!file || !new RegExp(`^${folder}${name}\\.[a-z]+$`).test(file.path)) continue;
    const mod = reader.mod(file);
    const patterns = matcherOf(mod.pieces.get("config"), basePath);
    const place = add(file.path, file.path, null, await reader.visit(mod, name, { byMethod: true }), await reader.visit(mod, "default", { byMethod: true }));
    place.patterns = patterns;
    const covers = patterns.map((one) => ({ ...one, why: "" }));
    place.routes = routes.filter((route) => sourceReason(covers, route.template) !== null);
  }
  shareCommon(found, (place, file, visit, route) => add(place, file, route, visit));
  return [...found.values()];
}

/** A write that more routes than this come to is listed once. */
const MOST_APART = 10;

/**
 * One function that many routes come to is one decision, and not one for each route: it is listed by its file,
 * with the number of routes, and a person allows it there once. The way to it is told from the first of them.
 */
export function shareCommon(places: Map<string, Place>, add: (place: string, file: string, visit: Visit, route: SourceRoute) => unknown): void {
  const common = new Map<string, Place[]>();
  for (const place of places.values()) if (place.place !== place.file) for (const write of place.writes) common.set(write, [...(common.get(write) ?? []), place]);
  for (const [write, at] of common) {
    if (at.length <= MOST_APART) continue;
    const file = write.slice(write.lastIndexOf(" in ") + 4);
    for (const place of at) {
      const way = place.trails?.[write];
      for (const route of place.routes) add(file, file, { writes: [write], passed: [], cut: false, ...(way ? { trails: { [write]: way } } : {}) }, route);
      place.writes = place.writes.filter((one) => one !== write);
      if (place.trails) delete place.trails[write];
    }
  }
}

/** What a person allowed on a visit: these writes at this place, and no others. */
export interface Allowance {
  place: string;
  writes: string[];
  reason: string;
}

/** An allowance counts only while the source does there what the person saw, and nothing else. */
export const isAllowed = ({ place, writes }: Pick<Place, "place" | "writes">, allowances: Allowance[]): boolean =>
  writes.length > 0 && writes.every(mayAllow) && allowances.some((one) => one.place === place && writes.every((write) => one.writes.includes(write)));

/**
 * Level 2: does a write reach outside the application? A message to somebody, or a request to another system,
 * such as a payment provider. Null: it stays inside, as a row that is saved does. By the name of what is called,
 * so it is a reason to keep a route shut and no proof that another one is harmless.
 */
export function leavesBy(write: string): "message" | "system" | null {
  // A write is told with the file that it stands in.
  const what = write.replace(/ in \S+$/, "");
  if (/to another system$/.test(what) || what.startsWith("payment: ")) return "system";
  const verb = (what.split(/::|->/).at(-1) ?? "").replace(/\(.*$/, "");
  if (/^(?:mail|send|sendMultiple)$/i.test(verb) || /^send(?:Mail|Email|Sms|Message|Notification|Invite|Invitation|Reminder)(?=[A-Z]|$)/.test(verb)) return "message";
  return null;
}

export const sayWrites = (writes: string[]): string => (writes.length > 3 ? `${writes.slice(0, 3).join(", ")} and ${writes.length - 3} more` : writes.join(", "));

const MOST_EXCEPT = 50;

/**
 * What the proxy is told. Each route comes with the ones that the application would choose before it, and
 * with the addresses that a rewrite leads there. `refused`: the places with a write that is not allowed.
 * `wins`: how the application chooses between two routes that fit.
 */
export function guardFor(refused: Place[], routes: SourceRoute[], rewrites: Rewrites, wins: (a: SourceRoute, b: SourceRoute) => boolean = before): { changes: SourceChange[]; why: Map<SourceRoute, string> } {
  const said = new Map<SourceRoute, string[]>();
  for (const place of refused) for (const route of place.routes) said.set(route, [...new Set([...(said.get(route) ?? []), ...place.writes])]);
  const why = new Map([...said].map(([route, writes]) => [route, sayWrites(writes)]));
  const guarded = new Map<string, SourceRoute>();
  for (const route of routes) if (why.has(route) && !guarded.has(route.template)) guarded.set(route.template, route);
  const pattern = ({ template, rest }: SourceRoute): RoutePattern => ({ route: template, ...(rest ? { rest } : {}) });
  const exceptFor = (one: SourceRoute, files = false) => {
    const except = routes.filter((other) => !guarded.has(other.template) && !(files && other.template.includes("{")) && wins(other, one)).map(pattern).slice(0, MOST_EXCEPT);
    return except.length > 0 ? { except } : {};
  };
  const named = ({ query, unless }: SourceRoute) => ({ ...(query ? { query } : {}), ...(unless ? { unless } : {}) });
  const own = [...guarded.values()].map((route): SourceChange => ({ ...pattern(route), ...named(route), why: why.get(route) ?? "", ...exceptFor(route) }));
  const led = rewrites.list.flatMap((rewrite) =>
    own.flatMap((change): SourceChange[] => {
      const from = ledTo(rewrite, change);
      // Only an address without a changing part is sure to come before a rewrite.
      return from ? [{ ...from, why: change.why, ...(rewrites.first ? {} : exceptFor({ template: from.route, methods: [], file: "", kind: "page", ...(from.rest ? { rest: from.rest } : {}) }, true)) }] : [];
    }),
  );
  const everywhere = refused.flatMap((place) => (place.patterns ?? []).map((one): SourceChange => ({ ...one, why: sayWrites(place.writes) })));
  return { changes: [...own, ...led, ...everywhere], why };
}

/** The longest list that is sent to the proxy at all, by a command (`placeChanges`). */
export const MOST_BY_COMMAND = 4_000_000;

/**
 * How the list reaches the proxy. One that fits goes in its settings, as it always did. A longer one, as of an
 * application whose base controller writes on most pages, goes whole by a command once the proxy listens, and the
 * settings then say that a list is still to come: until it has, the proxy opens nothing. So a scan of such an
 * application runs on the routes that only read, and is never half guarded.
 */
export function placeChanges(changes: SourceChange[]): { inSettings: SourceChange[]; later: SourceChange[] | null } {
  try {
    return { inSettings: fitChanges(changes), later: null };
  } catch (error) {
    if (Buffer.byteLength(JSON.stringify(changes)) > MOST_BY_COMMAND) throw error;
    return { inSettings: [], later: changes };
  }
}

/**
 * The proxy gets its settings in one environment variable, which Linux limits to 128 KB. What is left out
 * first only makes the guard stricter. A list that still does not fit stops the scan: never run it half guarded.
 */
export function fitChanges(changes: SourceChange[], limit = 90_000): SourceChange[] {
  const fits = (list: SourceChange[]) => Buffer.byteLength(JSON.stringify(list)) <= limit;
  if (fits(changes)) return changes;
  // `query` stays: without it, pages that a parameter names would be opened.
  const strict = changes.map(({ route, rest, query, why }) => ({ route, why, ...(rest ? { rest } : {}), ...(query ? { query } : {}) }));
  if (fits(strict)) return strict;
  const short = strict.map((one) => ({ ...one, why: "see the scan page" }));
  if (fits(short)) return short;
  throw new Error(`The source has ${changes.length} routes that change something when they are opened. That is more than the proxy can be given, so the scan was not started.`);
}
