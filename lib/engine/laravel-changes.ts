import type { GuardedRoute } from "./laravel-gap";
import { type Handler, laravelRoutes, type LaravelRoute } from "./laravel-routes";
import { argsOf, fullName, itemsOf, literal, maskBlade, type PhpClass, type PhpFile, PhpIndex, type PhpMethod } from "./php-source";
import type { SourceFile, SourceRoute } from "./routes";
import { addSql, everyVisit, MAX_PIECES, NOTHING, type Own, type Place, sounds, type Visit } from "./source-changes";
import { EVERYWHERE } from "./source-paths";
import { closing, cut, type Masked } from "./source-text";

/**
 * Which routes of a Laravel app change something when they are only opened. The source is read as text,
 * and never run.
 *
 * It starts at what answers a GET, with the middleware before it and the service providers that start the
 * app, and follows what is called from there: methods of injected services, parents and traits, jobs,
 * listeners, form requests, resources and Blade views. What it finds is a good reason not to open a route.
 * What it does not find proves nothing. The scan page says so.
 */

const EMPTY: Masked = { code: "", text: "" };
/** The installed package that a file belongs to, or null: it is the application's own. */
export const phpPackageOf = (file: string): string | null => /^vendor\/([^/]+\/[^/]+)\//.exec(file)?.[1] ?? null;

/** Methods that write through Eloquent or the query builder, on whatever they are called. */
const WRITES = new Set(
  "save saveQuietly saveOrFail update updateQuietly updateOrFail updateOrCreate updateOrInsert insert insertOrIgnore insertGetId insertUsing upsert create createQuietly createOrFirst createOrUpdate createMany createManyQuietly forceCreate forceCreateQuietly firstOrCreate saveMany saveManyQuietly delete deleteQuietly deleteOrFail forceDelete forceDeleteQuietly destroy forceDestroy truncate increment incrementQuietly incrementEach decrement decrementQuietly decrementEach touch touchQuietly restore restoreQuietly syncWithoutDetaching syncWithPivotValues updateExistingPivot markAsRead markAsUnread markEmailAsVerified charge refund capture cancel cancelNow cancelNowAndInvoice swap swapAndInvoice invoiceFor invoicePrice payInvoice notify notifyNow sendNow sendEmailVerificationNotification sendPasswordResetNotification sendResetLink createToken assignRole removeRole syncRoles givePermissionTo revokePermissionTo syncPermissions toMediaCollection clearMediaCollection createAsStripeCustomer createOrGetStripeCustomer"
    .split(" ")
    .map((one) => one.toLowerCase()),
);
/** The same, but only on a relation, as in `$user->roles()->sync(...)`. */
const ON_RELATION = /^(?:sync|attach|detach|toggle)$/i;
/** They keep nothing that outlives a visit, or only a cache. */
const HARMLESS = /^(?:cache|session|cookie|carbon\w*|date|datetime\w*|request|response|validator|log|arr|str|collection|config|view|route|url|hash|crypt|ratelimiter|redirect|lang|app|gate|context|factory|redis|image|pdf|excel|paginator|lengthawarepaginator|closure|reflection\w*|uuid|ulid|number|blade|vite|inertia|feature)$/i;
/** The same as a variable, a property or a function. An app may well have a model that it calls `$view` or `$image`. */
const HARMLESS_VALUE = /^(?:cache|session|cookies?|request|response|validator|carbon|collection|collect|now|today|datetime|redis|paginator|limiter|redirect|config|app|zip)$/i;
const HARMLESS_TYPE = /^(?:Illuminate\\(?:Cache|Contracts\\Cache|Http\\(?!Client)|Session|Contracts\\Session|Contracts\\View|View|Support\\(?:Carbon|Collection|Str|Arr|Stringable|Fluent|MessageBag)|Validation|Routing|Pagination)|Carbon\\|Symfony\\Component\\(?:HttpFoundation|Finder|DomCrawler|Mime|Uid)|GuzzleHttp\\(?:Psr7|HandlerStack|Promise)|Psr\\(?:Log|SimpleCache|Http)|Monolog\\|DateTime|Closure$|Intervention\\)/i;
const DISK = /^(?:storage|file|files|filesystem|disk)$/i;
const DISK_WRITES = /^(?:put|putFile|putFileAs|delete|deleteDirectory|deleteDirectories|cleanDirectory|move|moveDirectory|append|prepend|replace|copy|copyDirectory|writeStream)$/i;
const CLIENT = /http|client|guzzle|api$/i;
const MAILS = /mail|notif|sms|twilio|vonage|whatsapp|telegram|slack/i;
const FUNCTIONS = /^(?:unlink|rmdir|rename|file_put_contents|mail|exec|shell_exec|system|passthru|proc_open|popen|broadcast)$/i;
/** A call with one of these sends a job, an event or a command on its way. */
const SENDS_ON = /^(?:dispatch\w*|event|chain|batch|bulk|push\w*|later\w*|until|fire|run|handle|execute|make)$/i;
const DISPATCHES = /\b(?:event|dispatch\w*|chain|batch|later|bulk|push|until)\s*\(/i;
/** Names that so many classes have that a name alone tells nothing. */
const PLAIN = /^(?:get|set|is|has|to|with|where|order|group|load|find|first|last|for|from|on|by|of|as|in|scope|boot|register|validated?|json|assert)(?:[A-Z]\w*)?$/;

/** `$viewModel->deleteUrl()` only names what can be done. */
const NAMES_IT = /(?:Url|Uri|Href|Route|Action|Title|Label|Text|Reason|Refusal|Description|Line|Button|Icon|At)$|^deleteFileAfterSend$/;
/** A function that is given to one of these is kept for later. */
const KEPT = /(?:->|::)\s*(?:on[A-Z]\w*|retrieved|creating|created|updating|updated|saving|saved|deleting|deleted|trashed|restoring|restored|forceDeleting|forceDeleted|replicating|listen|macro|define|extend|resolving|observe)\s*\($/;

/** Branches for other methods than GET, where one function takes them all. */
function onlyGet(piece: Masked): Masked {
  let { code, text } = piece;
  const drop = (from: number, to: number) => {
    const spaces = " ".repeat(Math.max(0, to - from));
    code = code.slice(0, from) + spaces + code.slice(to);
    text = text.slice(0, from) + spaces + text.slice(to);
  };
  const isGet = (name = "") => /^(?:GET|HEAD)$/i.test(name);
  const asked = String.raw`(?:\$?\w+(?:\(\))?\s*->\s*isMethod\s*\(\s*['"](\w+)['"]\s*\)|\$?\w+(?:\(\))?\s*->\s*(?:method|getMethod)\s*\(\s*\)\s*===?\s*['"](\w+)['"])`;
  const other = String.raw`(?:!\s*\$?\w+(?:\(\))?\s*->\s*isMethod\s*\(\s*['"](\w+)['"]\s*\)|\$?\w+(?:\(\))?\s*->\s*(?:method|getMethod)\s*\(\s*\)\s*!==?\s*['"](\w+)['"])`;
  // `if (! $request->isMethod('post')) { return ...; }`: a GET goes no further.
  const gate = new RegExp(String.raw`\bif\s*\(\s*${other}\s*\)\s*\{[^{}]{0,400}\b(?:return|throw|abort)\b`).exec(text);
  if (gate && !isGet(gate[1] ?? gate[2])) drop(gate.index + gate[0].length + Math.max(0, code.slice(gate.index + gate[0].length).indexOf("}")), code.lastIndexOf("}"));
  for (const match of text.matchAll(new RegExp(String.raw`\bif\s*\(\s*${asked}\s*\)\s*\{`, "g"))) {
    const open = match.index + match[0].length - 1;
    const end = closing(code, open);
    if (!isGet(match[1] ?? match[2])) drop(open + 1, end - 1);
    else {
      const otherwise = /^\s*else\s*\{/.exec(code.slice(end));
      if (otherwise) drop(end, closing(code, end + otherwise[0].length - 1));
    }
  }
  return { code, text };
}

/** Does this stand in the brackets of such a call, as an argument of its own? */
function argumentOf(code: string, at: number, call: RegExp): boolean {
  let i = at - 1;
  for (let depth = 0; i >= 0 && at - i < 2000; i--) {
    if (")]}".includes(code[i] ?? " ")) depth++;
    else if ("([{".includes(code[i] ?? " ") && --depth < 0) break;
  }
  return call.test(code.slice(Math.max(0, i - 80), i + 1));
}

/** Functions without a name. In a service provider they are kept for later, and do not run when the app starts. */
export function withoutClosures(piece: Masked, only?: RegExp): Masked {
  let { code, text } = piece;
  for (const match of piece.code.matchAll(/(?<![\w$>:])(?:function\s*&?\s*\(|fn\s*&?\s*\()/g)) {
    if (code[match.index] === " " || (only && !argumentOf(code, match.index, only))) continue;
    const after = closing(code, match.index + match[0].length - 1);
    let end = after;
    if (match[0].startsWith("function")) end = closing(code, after + Math.max(0, code.slice(after).indexOf("{")));
    else {
      for (let depth = 0; end < code.length; end++) {
        const c = code[end] ?? "";
        if ("({[".includes(c)) depth++;
        else if ((")}]".includes(c) && --depth < 0) || (depth === 0 && ",;".includes(c))) break;
      }
    }
    const spaces = " ".repeat(end - match.index);
    code = code.slice(0, match.index) + spaces + code.slice(end);
    text = text.slice(0, match.index) + spaces + text.slice(end);
  }
  return { code, text };
}

export interface Call {
  /** What it is called on, as it is written: `$this->orders`, `Order::query()->where(...)`. Empty for a function. */
  on: string;
  onText: string;
  name: string;
  args: Masked;
  at: number;
}

/** Where the expression that ends before `at` begins. */
export function startOf(code: string, at: number): number {
  let i = at;
  for (;;) {
    while (i > 0 && /\s/.test(code[i - 1] ?? "")) i--;
    while (i > 0 && ")]".includes(code[i - 1] ?? " ")) {
      let depth = 0;
      do {
        i--;
        if (")]}".includes(code[i] ?? " ")) depth++;
        else if ("([{".includes(code[i] ?? " ")) depth--;
      } while (i > 0 && depth > 0);
      while (i > 0 && /\s/.test(code[i - 1] ?? "")) i--;
    }
    // A word that stands before a bracket and is no function: the expression is what is in the brackets.
    const word = /(?:\$|\\)?[\w\\]*$/.exec(code.slice(Math.max(0, i - 200), i))?.[0] ?? "";
    if (/^(?:return|echo|if|while|and|or|new|yield|throw|print|match|fn|foreach|clone|switch)$/i.test(word)) return i;
    i -= word.length;
    const before = /(?:\?->|->|::)\s*$/.exec(code.slice(Math.max(0, i - 100), i))?.[0];
    if (!before) return i;
    i -= before.length;
  }
}

function callsIn(piece: Masked): Call[] {
  const found: Call[] = [];
  for (const match of piece.code.matchAll(/(\?->|->|::)\s*(\w+)\s*\(|(?<![\w$>:\\])(\\?[a-zA-Z_]\w*)\s*\(/g)) {
    const open = match.index + match[0].length - 1;
    const args = cut(piece, open + 1, closing(piece.code, open) - 1);
    if (match[3]) {
      if (!/\b(?:function|new)\s*&?\s*$/.test(piece.code.slice(Math.max(0, match.index - 20), match.index))) found.push({ on: "", onText: "", name: match[3].replace(/^\\/, ""), args, at: match.index });
      continue;
    }
    const from = startOf(piece.code, match.index);
    found.push({ on: piece.code.slice(from, match.index).trim() + (match[1] === "::" ? "::" : ""), onText: piece.text.slice(from, match.index), name: match[2] ?? "", args, at: match.index });
  }
  return found;
}

/** The names in an expression, without what is in its brackets: `$user`, `roles()`. */
export function partsOf(on: string): string[] {
  let depth = 0;
  let flat = "";
  for (const c of on) {
    if (c === "(" || c === "[") {
      if (depth++ === 0) flat += c === "(" ? "()" : "";
    } else if (c === ")" || c === "]") depth--;
    else if (depth === 0) flat += c;
  }
  return flat.split(/\?->|->|::/).map((one) => one.trim()).filter(Boolean);
}

/** `before`: middleware. `start`: a service provider, which mostly tells packages what to do later. */
export type Mode = "route" | "before" | "start";

export interface Step {
  file: PhpFile;
  piece: Masked;
  /** What `$this` is, which may be a class that extends the one that the method stands in. */
  self?: PhpClass | undefined;
  /** The class that the method is written in, for `parent::`. */
  owner?: PhpClass | undefined;
}

/** What a call is made on, for a framework that adds to the rules: see `special`. */
export interface Called extends Call {
  step: Step;
  piece: Masked;
  mode: Mode;
  parts: string[];
  /** The classes that it may be called on, by name. */
  names: string[];
  isStatic: boolean;
  /** It stands in an installed package. */
  outside: boolean;
  own: Own;
  said: (verb: string, table?: string) => string;
  write: (verb: string, table: string, said: string) => void;
  follow: (steps: Step[]) => boolean;
  typeOf: (on: string) => { names: string[]; itself: boolean };
  /** A job, by its class: what it does is followed. */
  sentOn: (name: string) => boolean;
}

/** Reads what PHP code does. The rules are Laravel's, and another framework adds its own (yii-changes.ts). */
export class LaravelReader {
  protected readonly index: PhpIndex;
  protected readonly views: Map<string, SourceFile>;
  private readonly most: number;
  private readonly steps = new Map<Masked, Map<PhpClass | undefined, Step>>();
  private readonly done = new Map<string, Map<Step, Own & { next: Step[] }>>();
  private readonly blades = new Map<string, Step>();
  private readonly types = new Map<PhpClass, Map<string, string[]>>();
  private readonly starts = new Map<PhpMethod, Masked>();

  /** Level 2: read as when a form is sent. No branch is left out, and a request to another system counts whatever its method. */
  protected readonly sent: boolean;

  constructor(index: PhpIndex, views: Map<string, SourceFile>, most = MAX_PIECES, sent = false) {
    this.index = index;
    this.views = views;
    this.most = most;
    this.sent = sent;
  }

  step(file: PhpFile, piece: Masked, self?: PhpClass, owner = self): Step {
    const known = this.steps.get(piece) ?? new Map<PhpClass | undefined, Step>();
    this.steps.set(piece, known);
    const step = known.get(self) ?? { file, piece, self, owner };
    known.set(self, step);
    return step;
  }

  /** A method with its parameters, whose types say what is called in it. */
  private whole({ params, body }: PhpMethod): Masked {
    return { code: `(${params.code}) ${body?.code ?? ""}`, text: `(${params.text}) ${body?.text ?? ""}` };
  }

  /** The steps behind a method of a class. Of an interface: of every class that fills it in. */
  methods(one: PhpClass | undefined, name: string): Step[] {
    if (!one) return [];
    const own = this.index.method(one, name);
    const found = own ? [{ one, own }] : this.index.fillers(one).flatMap((child) => {
      const filled = child.methods.get(name.toLowerCase());
      return filled?.body ? [{ one: child, own: { owner: child, method: filled } }] : [];
    });
    return found.map(({ one: self, own: { owner, method } }) => {
      const piece = this.starts.get(method) ?? this.whole(method);
      this.starts.set(method, piece);
      return this.step(owner.file, piece, self, owner);
    });
  }

  view(name: string): Step[] {
    const plain = name.replace(/^.*::/, "").replace(/\./g, "/");
    const file = plain === "" ? undefined : (this.views.get(`resources/views/${plain}.blade.php`) ?? this.views.get(`resources/views/${plain}.php`));
    if (!file) return [];
    const known = this.blades.get(file.path);
    if (known) return [known];
    const masked = maskBlade(file.text);
    const step = this.step({ path: file.path, masked, namespace: "", imports: new Map(), classes: [], functions: new Map() }, masked);
    this.blades.set(file.path, step);
    return [step];
  }

  /** What a template draws: other templates, and components with a class of their own. */
  protected drawn(file: string): Step[] {
    const text = (this.views.get(file)?.text ?? "").replace(/\{\{--[\s\S]*?--\}\}/g, "");
    const next: Step[] = [];
    for (const match of text.matchAll(/@(?:extends|include|includeIf|component|each)\s*\(\s*['"]([\w.\-:/]+)['"]|@include(?:When|Unless)\s*\([^'"]*,\s*['"]([\w.\-:/]+)['"]/g)) next.push(...this.view(match[1] ?? match[2] ?? ""));
    const studly = (name: string) => name.split(".").map((part) => part.split("-").map((word) => word.charAt(0).toUpperCase() + word.slice(1)).join("")).join("\\");
    for (const match of text.matchAll(/<x-([\w.-]+)/g)) {
      next.push(...this.view(`components.${match[1]}`), ...this.view(`components.${match[1]}.index`));
      const one = this.index.find(`App\\View\\Components\\${studly(match[1] ?? "")}`);
      next.push(...this.methods(one, "__construct"), ...this.methods(one, "render"));
    }
    for (const match of text.matchAll(/<livewire:([\w.-]+)|@livewire\s*\(\s*['"]([\w.-]+)['"]/g)) {
      const name = studly(match[1] ?? match[2] ?? "");
      next.push(...this.component(this.index.find(`App\\Livewire\\${name}`) ?? this.index.find(`App\\Http\\Livewire\\${name}`)), ...this.view(`livewire.${match[1] ?? match[2]}`));
    }
    return next;
  }

  /** A Livewire component, as it runs when its page is opened. */
  component(one: PhpClass | undefined): Step[] {
    return ["boot", "mount", "booted", "render", "with"].flatMap((name) => this.methods(one, name));
  }

  /** Types of the properties of a class and of what it extends. */
  private typesOf(one: PhpClass): Map<string, string[]> {
    const known = this.types.get(one);
    if (known) return known;
    const found = new Map<string, string[]>();
    this.types.set(one, found);
    for (const each of [...this.index.family(one)].reverse()) {
      for (const [name, types] of this.typed(each.body, each.file)) found.set(name, types);
      for (const match of each.body.code.matchAll(/\$this\s*->\s*(\w+)\s*=\s*(?:new\s+([\w\\]+)|(?:app|resolve)\s*\(\s*([\w\\]+)\s*::\s*class)/g)) found.set(match[1] ?? "", [fullName(each.file, match[2] ?? match[3] ?? "")]);
      for (const match of each.body.code.matchAll(/\$this\s*->\s*(\w+)\s*=\s*\$(\w+)\s*;/g)) {
        const types = found.get(match[2] ?? "");
        if (types && !found.has(match[1] ?? "")) found.set(match[1] ?? "", types);
      }
    }
    return found;
  }

  /** `Order $order`, of parameters and properties. */
  private typed(piece: Masked, file: PhpFile): Map<string, string[]> {
    const found = new Map<string, string[]>();
    for (const match of piece.code.matchAll(/(?<![\w$\\])\??([A-Z\\][\w\\|&]*)\s+&?\s*(?:\.\.\.)?\$(\w+)/g)) found.set(match[2] ?? "", (match[1] ?? "").split(/[|&]/).map((name) => fullName(file, name)));
    return found;
  }

  private locals({ piece, file }: Step): Map<string, string[]> {
    const found = this.typed(piece, file);
    for (const match of piece.code.matchAll(/\$(\w+)\s*=\s*(?:\(\s*)?(?:new\s+([\w\\]+)|(?:app|resolve)\s*\(\s*([\w\\]+)\s*::\s*class|([A-Z\\][\w\\]*)\s*::\s*\w+\s*\()/g)) {
      const name = match[2] ?? match[3] ?? match[4] ?? "";
      found.set(match[1] ?? "", [...(found.get(match[1] ?? "") ?? []), fullName(file, name)]);
    }
    return found;
  }

  /** The users of the app, whatever their model is called. */
  protected users(): string[] {
    return [...this.index.classes.values()].filter((one) => /\\User$/.test(`\\${one.name}`) && one.kind === "class").map((one) => one.name);
  }

  /** The code as a GET comes to it. */
  protected prepare(step: Step): Masked {
    return this.sent ? step.piece : onlyGet(step.piece);
  }

  /** What an expression is, where the framework knows more than the code says. */
  protected typeBy(parts: string[], text: string): { names: string[]; itself: boolean } | null {
    void [parts, text];
    return null;
  }

  /** What else runs because of a call, whatever it does itself. */
  protected also(call: Called): Step[] {
    void call;
    return [];
  }

  /** A call that the framework has rules of its own for. True: nothing more is asked about it. */
  protected special(call: Called): boolean {
    void call;
    return false;
  }

  /** The methods that run when a job is taken from the queue, and when an object is made. */
  protected readonly jobMethods: string[] = ["handle"];
  protected readonly madeMethods: string[] = ["__construct"];

  /** Everything that runs from these steps. */
  visit(first: Step[], mode: Mode = "route"): Visit {
    if (first.length === 0) return NOTHING;
    const [writes, passed] = [new Set<string>(), new Set<string>()];
    let cutShort = false;
    const steps = new Set(first);
    for (const step of steps) {
      const read = this.read(step, mode);
      for (const one of read.writes) writes.add(one);
      for (const one of read.passed) passed.add(one);
      for (const next of read.next) {
        if (steps.has(next)) continue;
        if (steps.size >= this.most) cutShort = true;
        else steps.add(next);
      }
    }
    return { writes: [...writes], passed: [...passed], cut: cutShort };
  }

  private read(step: Step, mode: Mode): Own & { next: Step[] } {
    const known = this.done.get(mode) ?? new Map<Step, Own & { next: Step[] }>();
    this.done.set(mode, known);
    const read = known.get(step) ?? this.readStep(step, mode);
    known.set(step, read);
    return read;
  }

  private readStep(step: Step, mode: Mode): Own & { next: Step[] } {
    const { file, self, owner } = step;
    const piece = withoutClosures(this.prepare(step), KEPT);
    const own: Own = { writes: [], passed: [] };
    const next: Step[] = [];
    if (this.views.has(file.path)) next.push(...this.drawn(file.path));
    const sql = addSql(piece, own);
    const locals = this.locals({ ...step, piece });
    const write = (verb: string, table: string, said: string) => void own[everyVisit(verb, table) ? "passed" : "writes"].push(said);
    const outside = phpPackageOf(file.path) !== null;
    /** True when the application's own code answers. What is in a package is followed, and still goes by its name as well. */
    const follow = (steps: Step[]) => {
      next.push(...steps);
      return steps.some((one) => phpPackageOf(one.file.path) === null);
    };
    const tells = (name: string) => !outside && mode !== "start" && sounds(name) && !NAMES_IT.test(name);
    const short = (name: string) => name.split("\\").at(-1) ?? name;

    /** What an expression may be: the classes by name, and whether the last part of it is that object itself. */
    const typeOf = (on: string, onText = on): { names: string[]; itself: boolean } => {
      const parts = partsOf(on);
      const known = this.typeBy(parts, onText);
      if (known) return known;
      const root = parts[0] ?? "";
      const made = /^\(?\s*new\s+([\w\\]+)/.exec(on)?.[1] ?? /^(?:app|resolve)\s*\(\s*([\w\\]+)\s*::\s*class/.exec(on)?.[1];
      if (made) return { names: [fullName(file, made)], itself: parts.length === 1 };
      const user = parts.findLastIndex((one) => /^(?:user|currentUser)\(\)$/i.test(one));
      if (user >= 0) return { names: this.users(), itself: user === parts.length - 1 };
      if (root === "$this") {
        if (parts.length === 1) return { names: self ? [self.name] : [], itself: true };
        const types = self ? this.typesOf(self).get((parts[1] ?? "").replace("()", "")) : undefined;
        return { names: types ?? [], itself: parts.length === 2 };
      }
      if (root.startsWith("$")) {
        const types = locals.get(root.slice(1));
        return { names: types ?? (/^\$(?:user|me|currentUser)$/.test(root) ? this.users() : []), itself: parts.length === 1 };
      }
      if (/^(?:self|static)$/.test(root)) return { names: self ? [self.name] : [], itself: parts.length === 1 };
      if (root === "parent") return { names: owner?.parent ? [owner.parent] : [], itself: parts.length === 1 };
      if (/^[A-Z\\]/.test(root) && !root.endsWith(")")) return { names: [fullName(file, root)], itself: parts.length === 1 };
      return { names: [], itself: false };
    };

    /** A job runs, an event reaches its listeners. */
    const sentOn = (name: string): boolean => {
      const one = this.index.find(name);
      const listeners = [...this.index.having("handle"), ...this.index.having("__invoke")].filter((each) => {
        const method = each.methods.get("handle") ?? each.methods.get("__invoke");
        return method !== undefined && [...this.typed(method.params, each.file).values()].flat().some((type) => type.toLowerCase() === name.toLowerCase());
      });
      return [...this.jobMethods.map((each) => follow(this.methods(one, each))), ...listeners.map((each) => follow(this.methods(each, each.methods.has("handle") ? "handle" : "__invoke")))].includes(true) || one !== undefined;
    };

    for (const { on, onText, name, args, at } of callsIn(piece)) {
      const lower = name.toLowerCase();
      if (on === "") {
        const helper = this.index.functions.get(lower);
        if (helper) follow([this.step(helper.file, this.helper(helper.method))]);
        else if (lower === "view") follow([...args.text.matchAll(/^\s*['"]([\w.\-:/]+)['"]/g)].flatMap((match) => this.view(match[1] ?? "")));
        // A library writes and removes files of its own, mostly temporary ones.
        else if ((outside ? /^mail$/i : FUNCTIONS).test(name) && !/^\s*['"]php:/.test(args.text)) own.writes.push(name);
        else if (this.sent && /^(?:curl_exec|curl_multi_exec|fsockopen|pfsockopen|stream_socket_client)$/i.test(name)) own.writes.push("a request to another system");
        else if (tells(name)) own.writes.push(name);
        continue;
      }
      const parts = partsOf(on);
      const { names, itself } = typeOf(on, onText);
      const found = names.flatMap((one) => this.index.find(one) ?? []);
      const classes = found.filter((one) => phpPackageOf(one.file.path) === null);
      const root = short(parts[0] ?? "").replace("()", "");
      const last = (parts.at(-1) ?? "").replace(/^\$/, "").replace("()", "");
      const isStatic = on.endsWith("::");
      const said = (verb: string, table = "") => {
        if (/^(?:self|static)$/.test(parts[0] ?? "") && self) return `${short(self.name)}::${verb}`;
        const made = /^\(?\s*new\s+([\w\\]+)/.exec(on)?.[1];
        const shown = made ? short(made) : parts.length === 1 ? short(parts[0] ?? "") : /^[A-Z\\]/.test(parts[0] ?? "") ? short(parts[0] ?? "") : `${parts[0]}->${last}`;
        const paid = /stripe|paypal|braintree|adyen|paystack|payfast|\bnewSubscription\b/i.test([on, ...names].join(" "));
        return `${paid ? "payment: " : ""}${shown.replace(/\(\)/g, "").replace(/[^\w$>:\-]/g, "").slice(0, 60)}${isStatic || /^[A-Z\\]/.test(parts[0] ?? "") ? "::" : "->"}${verb}${table ? `(${table.slice(0, 60)})` : ""}`;
      };

      const called: Called = { on, onText, name, args, at, step, piece, mode, parts, names, isStatic, outside, own, said, write, follow, typeOf, sentOn };
      follow(this.also(called));

      // The app's own code, if it has this method. What it does there is what counts.
      let known = false;
      for (const one of found) {
        if (follow(this.methods(one, name))) known = true;
        else if (follow(this.methods(one, `scope${name}`))) known = true;
        else if (/Facade$/.test(one.parent ?? "")) {
          const behind = /([\w\\]+)\s*::\s*class/.exec(one.methods.get("getfacadeaccessor")?.body?.code ?? "")?.[1];
          if (behind && follow(this.methods(this.index.find(fullName(one.file, behind)), name))) known = true;
        }
      }
      if (known && itself) continue;
      if (this.special(called)) continue;
      if (isStatic && SENDS_ON.test(name) && classes[0] && sentOn(classes[0].name)) continue;
      if (SENDS_ON.test(name) && /^(?:Artisan|Process)$/.test(root)) {
        own.writes.push(`${root}::${name}`);
        continue;
      }
      if (/^(?:Artisan|Process|Schema)$/.test(root)) {
        if (/^(?:call|queue|start|pipe|create|drop\w*|table|rename)$/i.test(name)) own.writes.push(`${root}::${name}`);
        continue;
      }
      if (lower === "view" || (root === "View" && /^(?:make|first)$/i.test(name))) follow([...args.text.matchAll(/^\s*['"]([\w.\-:/]+)['"]/g)].flatMap((match) => this.view(match[1] ?? "")));
      if (isStatic && /^(?:collection|make)$/.test(name) && classes[0]) follow(this.methods(classes[0], "toArray"));
      if (lower === "call") for (const match of args.code.matchAll(/([\w\\]+)\s*::\s*class/g)) follow(this.methods(this.index.find(fullName(file, match[1] ?? "")), "__invoke"));

      // Signing in and out. In middleware it is for an account that may not go on, and not for every visit.
      if (/^(?:Auth|auth|guard)$/i.test(root) || /^guard$/i.test(last)) {
        if (/^(?:login|loginUsingId|logout|logoutOtherDevices|logoutCurrentDevice)$/i.test(name) && mode === "route") own.writes.push(`Auth::${name}`);
        if (parts.every((one) => !/^user\(\)$/i.test(one))) continue;
      }
      if (/^(?:invalidate|flush)$/i.test(name) && /session/i.test(on)) {
        if (mode === "route") own.writes.push(`session->${name}`);
        continue;
      }

      const http = root === "Http" || names.some((one) => /^GuzzleHttp\\/i.test(one)) || CLIENT.test(last);
      if (http && /^(?:put|patch|delete)$/i.test(name)) {
        own.writes.push(`a ${name.toUpperCase()} to another system`);
        continue;
      }
      if (http && /^(?:request|send|requestAsync)$/i.test(name)) {
        const method = /^\s*['"](PUT|PATCH|DELETE)['"]/i.exec(args.text)?.[1];
        if (method) own.writes.push(`a ${method.toUpperCase()} to another system`);
        else if (this.sent && !/^\s*['"](?:GET|HEAD)['"]/i.test(args.text)) own.writes.push("a request to another system");
        continue;
      }
      if (http && this.sent && /^(?:post|postAsync|postJson|asForm)$/i.test(name)) {
        own.writes.push("a POST to another system");
        continue;
      }
      if (this.sent && /^(?:__soapCall|__call)$/.test(name) && /soap/i.test([on, ...names].join(" "))) {
        own.writes.push("a request to another system");
        continue;
      }
      if (/^(?:Storage|File)$/.test(root) || parts.some((one) => one === "disk()") || DISK.test(last)) {
        if (DISK_WRITES.test(name)) own.writes.push(said(name));
        if (!WRITES.has(lower) || /^(?:Storage|File)$/.test(root)) continue;
        if (DISK_WRITES.test(name)) continue;
      }
      if ((/^(?:Mail|Notification)$/.test(root) || MAILS.test(last) || MAILS.test(root)) && /^(?:send|sendNow|queue|later|raw|html|plain|create)$/i.test(name)) {
        own.writes.push(`${short(root).replace(/^\$/, "")}::send`);
        continue;
      }
      const raw = /^(?:statement|unprepared|affectingStatement)$/i.test(name);
      if (root === "DB" || /^(?:db|database|connection|pdo)$/i.test(last)) {
        if (raw || /^(?:insert|update|delete|exec)$/i.test(name)) {
          const inside = [...sql].some((where) => where > at && where < at + name.length + args.code.length + 20);
          const table = /\btable\s*\(\s*['"]([\w.]+)['"]/.exec(onText)?.[1];
          if (inside || (raw && /^[^'"]*['"]\s*(?:select|set|show|pragma|analyze|explain|with)\b/i.test(args.text))) continue;
          write(name, table ?? "", `DB::${name}${table ? `(${table})` : ""}`);
          continue;
        }
      }
      // A model is saved by `push()`, and a list gets an item by `push($item)`.
      const verb = WRITES.has(lower) || (ON_RELATION.test(name) && parts.length > 1 && (parts.at(-1) ?? "").endsWith("()")) || (lower === "push" && args.code.trim() === "" && !isStatic);
      // In a package, `$this->files->delete()` is mostly about something in memory. There it has to be known what is written.
      if (verb && outside && !isStatic && names.length === 0 && root !== "DB") continue;
      if (verb) {
        const changesUser = parts.some((one) => /^user\(\)$/i.test(one));
        const named = isStatic || /^[A-Z\\]/.test(parts[0] ?? "");
        // A class without a namespace that is not in the repository is one of PHP itself.
        const foreign = names[0] ?? "";
        const harmless = !changesUser && (named ? classes.length === 0 && (HARMLESS.test(root) || HARMLESS_TYPE.test(foreign) || (lower === "create" && !foreign.includes("\\"))) : HARMLESS_VALUE.test(last) || HARMLESS_VALUE.test(root.replace(/^\$/, "")) || (itself && names.length > 0 && names.every((one) => HARMLESS_TYPE.test(one))));
        if (harmless) continue;
        const table = /\btable\s*\(\s*['"]([\w.]+)['"]/.exec(onText)?.[1];
        // `AuditLog::create()`, `$user->sessions()->update()`, `$visit->save()`.
        const kept = table ?? (/^[A-Z]/.test(root) ? root : itself && names.length === 1 ? short(names[0] ?? "") : last);
        write(name, kept, root === "DB" && table ? `DB::${name}(${table})` : said(name));
        continue;
      }
      if (known) continue;
      if (tells(name)) own.writes.push(said(name));
      // What it is called on is not known. A name of more than one word that only a few classes have still says enough.
      else if (!outside && names.length === 0 && /^[a-z]+[A-Z]/.test(name) && !PLAIN.test(name)) {
        const having = this.index.having(name).filter((one) => one.kind !== "interface");
        if (having.length <= 3) for (const one of having) follow(this.methods(one, name));
      }
    }

    for (const match of piece.code.matchAll(/\bnew\s+([A-Z\\][\w\\]*)/g)) {
      const full = fullName(file, match[1] ?? "");
      const one = this.index.find(full);
      const before = piece.code.slice(0, match.index);
      if (DISPATCHES.test(before.slice(Math.max(before.lastIndexOf(";"), before.lastIndexOf("{"), before.length - 300) + 1))) sentOn(full);
      if (/^Symfony\\Component\\Process\\/.test(full)) own.writes.push("Process::run");
      if (!one) continue;
      follow(this.madeMethods.flatMap((each) => this.methods(one, each)));
      if (this.index.ancestors(one).some((name) => /JsonResource|ResourceCollection|Responsable|View\\Component/.test(name))) follow(["toArray", "toResponse", "render"].flatMap((name) => this.methods(one, name)));
    }
    // `[$this, 'method']`, handed to something that calls it.
    if (mode !== "start") for (const match of piece.text.matchAll(/\[\s*(\$this|([\w\\]+)\s*::\s*class)\s*,\s*['"](\w+)['"]\s*\]/g)) follow(this.methods(match[2] ? this.index.find(fullName(file, match[2])) : self, match[3] ?? ""));
    for (const match of piece.text.matchAll(/CURLOPT_CUSTOMREQUEST\s*(?:,|=>)\s*['"](PUT|PATCH|DELETE)['"]/g)) own.writes.push(`a ${match[1]} to another system`);
    // A form request checks and prepares what came in before the method runs.
    for (const name of [...this.typed({ code: piece.code.slice(0, closing(piece.code, 0)), text: "" }, file).values()].flat()) {
      const one = this.index.find(name);
      if (one && this.index.ancestors(one).some((each) => /FormRequest$/.test(each))) follow(["authorize", "prepareForValidation", "rules", "withValidator", "passedValidation"].flatMap((each) => this.methods(one, each)));
    }
    const home = phpPackageOf(file.path);
    const placed = (list: string[]) => [...new Set(list)].map((one) => `${one} in ${home === null ? file.path : `the package ${home}`}`);
    return { writes: placed(own.writes), passed: placed(own.passed), next };
  }

  private helper(method: PhpMethod): Masked {
    const piece = this.starts.get(method) ?? this.whole(method);
    this.starts.set(method, piece);
    return piece;
  }
}

/** Middleware by its short names and groups, and what runs on every request. */
function middlewareOf(index: PhpIndex): { named: Map<string, string[]>; always: string[] } {
  const named = new Map<string, string[]>();
  const always: string[] = [];
  const put = (name: string, list: string[]) => void named.set(name, [...(named.get(name) ?? []), ...list]);
  const listed = (value: Masked, file: PhpFile): string[] => [
    ...[...value.code.matchAll(/([\w\\]+)\s*::\s*class\b/g)].map((match) => fullName(file, match[1] ?? "")),
    ...[...value.text.matchAll(/['"]([\w.\-\\]+)(?::[^'"]*)?['"]/g)].map((match) => (match[1] ?? "").replace(/\\\\/g, "\\").replace(/^\\/, "")),
  ];
  for (const file of index.files.values()) {
    for (const one of file.classes) {
      if (!index.ancestors(one).some((name) => /Foundation\\Http\\Kernel$/.test(name))) continue;
      for (const match of one.body.code.matchAll(/\$(middleware|middlewareGroups|routeMiddleware|middlewareAliases)\s*=\s*(?=\[|array)/g)) {
        const value = cut(one.body, match.index + match[0].length, one.body.code.length);
        const whole = cut(value, 0, closing(value.code, value.code.search(/[[(]/)));
        if (match[1] === "middleware") always.push(...listed(whole, file));
        else for (const item of itemsOf(whole) ?? []) put(literal(item.key) ?? "", listed(item.value, file));
      }
    }
  }
  const boot = index.files.get("bootstrap/app.php");
  for (const match of boot?.masked.code.matchAll(/->\s*(append|prepend|use|replace|web|api|group|appendToGroup|prependToGroup|alias)\s*\(/g) ?? []) {
    if (!boot) break;
    const from = match.index + match[0].length;
    const inside = cut(boot.masked, from, closing(boot.masked.code, from - 1) - 1);
    const args = argsOf(inside).filter((one) => !/^\s*remove\s*:/.test(one.code));
    const rest = args.flatMap((one) => listed(one, boot));
    if (/^(?:append|prepend|use|replace)$/.test(match[1] ?? "")) always.push(...rest);
    else if (/^(?:web|api)$/.test(match[1] ?? "")) put(match[1] ?? "", rest);
    else if (match[1] === "alias") for (const item of itemsOf(args[0] ?? EMPTY) ?? []) put(literal(item.key) ?? "", listed(item.value, boot));
    else put(literal(args[0]) ?? "", rest);
  }
  return { named, always };
}

export interface LaravelSource {
  routes: SourceRoute[];
  places: Place[];
  /** Whether the app would choose the first route before the second, where both fit an address. */
  wins: (a: SourceRoute, b: SourceRoute) => boolean;
  /** Route definitions that could not be understood. */
  missed: string[];
  /** Routes that a class answers which is not in the repository. */
  elsewhere: number;
  /** Installed packages whose code was followed. */
  packagesRead: string[];
  /** Every route as it is defined, with the middleware that stands before its handler (laravel-gap.ts). */
  guarded: GuardedRoute[];
}

/** A write that more routes than this come to is listed once. */
const MOST_APART = 10;

/** One function that many routes come to is one decision, and not one for each route: it is listed by its file. */
export function shareCommon(places: Map<string, Place>, add: (place: string, file: string, visit: Visit, route: SourceRoute) => unknown): void {
  const common = new Map<string, Place[]>();
  for (const place of places.values()) if (place.place !== place.file) for (const write of place.writes) common.set(write, [...(common.get(write) ?? []), place]);
  for (const [write, at] of common) {
    if (at.length <= MOST_APART) continue;
    const file = write.slice(write.lastIndexOf(" in ") + 4);
    for (const place of at) {
      for (const route of place.routes) add(file, file, { writes: [write], passed: [], cut: false }, route);
      place.writes = place.writes.filter((one) => one !== write);
    }
  }
}

/** Can one address fit both? */
export function meet(a: SourceRoute, b: SourceRoute): boolean {
  const [left = [], right = []] = [a, b].map((one) => one.template.split("/").filter(Boolean));
  const [fixedLeft, fixedRight] = [a.rest ? left.length - 1 : left.length, b.rest ? right.length - 1 : right.length];
  if (!a.rest && !b.rest && left.length !== right.length) return false;
  if ((!a.rest && left.length < fixedRight) || (!b.rest && right.length < fixedLeft)) return false;
  for (let i = 0; i < Math.min(fixedLeft, fixedRight); i++) if (!left[i]?.startsWith("{") && !right[i]?.startsWith("{") && left[i] !== right[i]) return false;
  return true;
}

/** `php`: the files of the app, without packages. `views`: its templates. `installed`: the classes of its packages, by name in lower case. */
export function readLaravel(php: SourceFile[], views: Map<string, SourceFile>, installed?: Map<string, SourceFile>, most?: number): LaravelSource {
  const index = new PhpIndex(php, installed);
  const reader = new LaravelReader(index, views, most);
  const { routes: defined, missed } = laravelRoutes(index);
  const { named, always } = middlewareOf(index);

  /** Groups can hold short names, and those stand for classes. */
  const classesBehind = (name: string, seen = new Set<string>()): string[] => {
    if (seen.has(name)) return [];
    seen.add(name);
    const behind = named.get(name);
    return behind ? behind.flatMap((one) => classesBehind(one, seen)) : [name];
  };

  const start = (handler: Handler): Step[] => {
    if (handler.kind === "closure") return [reader.step(handler.file, handler.code)];
    if (handler.kind === "view") return [...reader.view(handler.name), ...(handler.name.startsWith("livewire.") ? reader.view(handler.name.slice(9)) : [])];
    if (handler.kind !== "method") return [];
    const one = index.find(handler.cls);
    const found = reader.methods(one, handler.method);
    return [...reader.methods(one, "__construct"), ...(found.length > 0 || handler.method !== "__invoke" ? found : reader.component(one))];
  };
  /** Middleware that a controller asks for itself. */
  const ofController = (handler: Handler): string[] => {
    const one = handler.kind === "method" ? index.find(handler.cls) : undefined;
    return [...index.family(one)].flatMap((each) =>
      ["__construct", "middleware"].flatMap((name) => {
        const body = each.methods.get(name)?.body;
        if (!body) return [];
        const parts = name === "middleware" ? [body] : [...body.code.matchAll(/->\s*middleware\s*\(/g)].map((match) => cut(body, match.index + match[0].length, closing(body.code, match.index + match[0].length - 1)));
        return parts.flatMap((part) => [...[...part.code.matchAll(/([\w\\]+)\s*::\s*class\b/g)].map((match) => fullName(each.file, match[1] ?? "")), ...[...part.text.matchAll(/['"]([\w.\-]+)(?::[^'"]*)?['"]/g)].map((match) => match[1] ?? "")]);
      }),
    );
  };

  /** Where a handler is written, with the code that could ask who the caller is. */
  const texts = new Map(php.map((file) => [file.path, file.text]));
  const lineAt = (text: string, at: number) => text.slice(0, Math.max(0, at)).split("\n").length;
  const written = (handler: Handler): GuardedRoute["handler"] => {
    const where = (file: PhpFile, at: number, name: string, code: string, requests: string[]) => {
      const line = lineAt(file.masked.code, at);
      const snippet = (texts.get(file.path) ?? file.masked.text).split(/\r?\n/).slice(line - 1, line + 7).join("\n");
      return { name, file: file.path, line, snippet, code, requests };
    };
    if (handler.kind === "closure") return where(handler.file, handler.file.masked.code.indexOf(handler.code.code), "a closure", handler.code.code, []);
    if (handler.kind !== "method") return null;
    const cls = index.find(handler.cls);
    if (!cls || !texts.has(cls.file.path)) return null;
    const family = [...index.family(cls)];
    const owner = family.find((each) => each.methods.get(handler.method.toLowerCase())?.body);
    const method = owner?.methods.get(handler.method.toLowerCase());
    if (!owner || !method?.body) return null;
    const requests = [...method.params.code.matchAll(/([\w\\]+)\s+\$\w+/g)].flatMap((match) => {
      const taken = index.find(fullName(owner.file, match[1] ?? ""));
      const body = [...index.family(taken)].map((each) => each.methods.get("authorize")?.body).find(Boolean);
      return body ? [body.code] : [];
    });
    const made = family.map((each) => each.methods.get("__construct")?.body?.code ?? "").join("\n");
    const at = new RegExp(`\\bfunction\\s+${handler.method.replace(/\W/g, "")}\\s*\\(`, "i").exec(owner.file.masked.code)?.index ?? 0;
    return where(owner.file, at, `${cls.name}@${handler.method}`, `${method.body.code}\n${made}`, requests);
  };
  const everywhere = always.flatMap((each) => classesBehind(each));
  const guarded = defined
    .filter((one) => one.handler.kind === "method" || one.handler.kind === "closure")
    .map((one): GuardedRoute => {
      const own = [...one.middleware, ...ofController(one.handler)];
      return { template: one.template, methods: one.methods, file: one.file, middleware: [...new Set([...own, ...own.flatMap((each) => classesBehind(each)), ...everywhere])], handler: written(one.handler) };
    });

  const merged = new Map<string, { route: SourceRoute; gets: LaravelRoute[] }>();
  let elsewhere = 0;
  for (const one of defined) {
    const key = `${one.template} ${one.rest ?? ""}`;
    const page = one.handler.kind === "view" || (one.methods.length === 1 && one.methods[0] === "GET" && one.middleware.includes("web"));
    const known = merged.get(key) ?? { route: { template: one.template, methods: [], file: one.file, kind: page ? "page" : "handler", ...(one.rest ? { rest: one.rest } : {}) }, gets: [] };
    merged.set(key, known);
    known.route.methods = [...new Set([...known.route.methods, ...one.methods])];
    if (!one.methods.includes("GET")) continue;
    if (known.gets.length === 0) known.route.file = one.file;
    known.gets.push(one);
    if (one.handler.kind === "method" && !index.find(one.handler.cls)) elsewhere++;
  }

  const places = new Map<string, Place>();
  const add = (place: string, file: string, visit: Visit, route: SourceRoute | null): Place => {
    const one = places.get(place) ?? { place, file, routes: [], writes: [], passed: [], cut: false };
    places.set(place, one);
    if (route && !one.routes.includes(route)) one.routes.push(route);
    one.writes = [...new Set([...one.writes, ...visit.writes])];
    one.passed = [...new Set([...one.passed, ...visit.passed])];
    one.cut ||= visit.cut;
    return one;
  };
  const gates = new Map<PhpClass, Visit>();
  const before = (one: PhpClass): Visit => {
    const visit = gates.get(one) ?? reader.visit(["__construct", "handle", "terminate", "share"].flatMap((name) => reader.methods(one, name)), "before");
    gates.set(one, visit);
    return visit;
  };
  const opened = [...merged.values()].filter(({ gets }) => gets.length > 0);
  for (const { route, gets } of opened) {
    for (const one of gets) {
      add(route.template, one.file, reader.visit(start(one.handler)), route);
      for (const name of [...one.middleware, ...ofController(one.handler)].flatMap((each) => classesBehind(each))) {
        const gate = index.find(name);
        if (gate) add(gate.file.path, gate.file.path, before(gate), route);
      }
    }
  }
  if (opened.length > 0) {
    const everyRoute = (file: string, visit: Visit) => {
      const place = add(file, file, visit, null);
      place.patterns = [EVERYWHERE];
      place.routes = opened.map(({ route }) => route);
    };
    for (const name of new Set(always.flatMap((one) => classesBehind(one)))) {
      const gate = index.find(name);
      if (gate) everyRoute(gate.file.path, before(gate));
    }
    for (const one of index.classes.values()) {
      if (one.kind !== "class" || !index.ancestors(one).some((name) => /Support\\(?:[\w\\]+\\)?\w*ServiceProvider$/.test(name))) continue;
      const started = ["register", "boot"].flatMap((name) => reader.methods(one, name)).map((step) => reader.step(step.file, withoutClosures(step.piece), step.self, step.owner));
      const visit = reader.visit(started, "start");
      if (visit.writes.length > 0 || visit.passed.length > 0 || visit.cut) everyRoute(one.file.path, visit);
    }
  }

  shareCommon(places, add);

  const gets = new Map(opened.map(({ route, gets: list }) => [route, list]));
  return {
    routes: [...merged.values()].map(({ route }) => route).sort((a, b) => a.template.localeCompare(b.template)),
    places: [...places.values()],
    wins: (a, b) => {
      const [first, second] = [gets.get(a), gets.get(b)];
      const [one] = first ?? [];
      // Only a route that is sure to be there, and sure to fit, takes an address away from another.
      return one !== undefined && second !== undefined && first?.length === 1 && one.sure && second.every((other) => other.root === one.root && one.order < other.order) && meet(a, b);
    },
    missed,
    elsewhere,
    packagesRead: [...new Set(index.packageFiles.flatMap((file) => phpPackageOf(file) ?? []))],
    guarded,
  };
}
