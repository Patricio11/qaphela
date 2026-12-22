import path from "node:path";
import { type Called, LaravelReader, meet, phpPackageOf, shareCommon, startOf, type Step } from "./laravel-changes";
import { argsOf, fullName, literal, type PhpClass, PhpIndex, readPhp } from "./php-source";
import type { SourceFile, SourceRoute } from "./routes";
import { leavesBy, MAX_PIECES, type Place, type Visit } from "./source-changes";
import { EVERYWHERE } from "./source-paths";
import { closing, cut, type Masked } from "./source-text";
import { type YiiGuarded, yiiGuarded } from "./yii-gap";
import { idOf, propertyOf, type YiiAction, type YiiAddress, yiiApp } from "./yii-routes";

/**
 * Which pages of a Yii 2 app change something when they are only opened. It reads PHP by the rules that
 * Laravel apps are read by, and adds what Yii does its own way: components, records, commands, views,
 * widgets, filters, and forms that one action both shows and saves.
 */

// ---------------------------------------------------------------- what a GET comes to

/** The parts of an expression between one operator, at its own depth. */
function partsBy(piece: Masked, operator: RegExp): { at: number; end: number }[] {
  const out: { at: number; end: number }[] = [];
  let [depth, from] = [0, 0];
  const each = new RegExp(operator.source, "iy");
  for (let i = 0; i < piece.code.length; i++) {
    const c = piece.code[i] ?? "";
    if ("({[".includes(c)) depth++;
    else if (")}]".includes(c)) depth--;
    if (depth !== 0) continue;
    each.lastIndex = i;
    const found = each.exec(piece.code);
    if (!found) continue;
    out.push({ at: from, end: i });
    i += found[0].length - 1;
    from = i + 1;
  }
  return [...out, { at: from, end: piece.code.length }];
}
const AND = /&&|(?<![\w$>])and\b/;
const OR = /\|\||(?<![\w$>])(?:or|xor)\b|\?\?|\?(?!->|:)|\?:/;

const trimmed = (piece: Masked): Masked => {
  const from = piece.code.search(/\S/);
  let one = from < 0 ? { code: "", text: "" } : cut(piece, from, piece.code.trimEnd().length);
  while (one.code.startsWith("(") && closing(one.code, 0) === one.code.length) one = trimmed(cut(one, 1, one.code.length - 1));
  return one;
};
/** Names, arrows and brackets, and no operator: one expression that is called on and on. */
const isChain = (code: string) => /^[\w$\\:()\s]*$/.test(code.replace(/\?->|->/g, ""));

/** Is this what came in with a POST, and so empty on a GET? */
function isPostData(piece: Masked, posted: Set<string>): boolean {
  const one = trimmed(piece);
  if (/^\$_POST\b(?:\s*\[[^\]]*\])*$/.test(one.code)) return true;
  const name = /^\$(\w+)(?:\s*\[[^\]]*\])*$/.exec(one.code)?.[1];
  if (name !== undefined) return posted.has(name);
  const call = /(?:->|::)\s*(?:post|getBodyParams?|bodyParams)\b\s*(\()?/.exec(one.code);
  if (!call || !isChain(one.code.slice(0, call.index)) || !/request|\$req\b/i.test(one.code.slice(0, call.index))) return false;
  if (!call[1]) return one.code.length === call.index + call[0].length;
  const open = call.index + call[0].length - 1;
  // With a second argument it gives that one back.
  return closing(one.code, open) === one.code.length && argsOf(cut(one, open + 1, one.code.length - 1)).length < 2;
}

/** Is this false on a GET, whatever else is true? */
/** Is `load()` Yii's own? For all of the code, or asked of what it is called on. */
export type Loads = boolean | ((on: string) => boolean);

function isPosted(piece: Masked, posted: Set<string>, loads: Loads): boolean {
  const given = /^\$\w+\s*=(?!=)/.exec(trimmed(piece).code);
  const one = given ? trimmed(cut(trimmed(piece), given[0].length, trimmed(piece).code.length)) : trimmed(piece);
  if (isPostData(one, posted)) return true;
  const asked = /->\s*(?:is(?:Post|Put|Patch|Delete)|getIs(?:Post|Put|Patch|Delete)\s*\(\s*\))$/.exec(one.code);
  if (asked) return isChain(one.code.slice(0, asked.index));
  const method = /->\s*(?:method|getMethod\s*\(\s*\))\s*={2,3}\s*/.exec(one.code);
  if (method) return isChain(one.code.slice(0, method.index)) && /^['"](?:POST|PUT|PATCH|DELETE)['"]$/i.test(one.text.slice(method.index + method[0].length));
  const isSet = /^(?:isset|!\s*empty|count)\s*\(/.exec(one.code);
  if (isSet) {
    const open = isSet[0].length - 1;
    return closing(one.code, open) === one.code.length && argsOf(cut(one, open + 1, one.code.length - 1)).some((each) => isPostData(each, posted));
  }
  // `load()` takes nothing from an empty form and says so.
  const load = loads ? /(?:->|::)\s*(load|loadMultiple)\s*\(/.exec(one.code) : null;
  if (!load || !isChain(one.code.slice(0, load.index))) return false;
  if (typeof loads === "function" && !loads(one.code.slice(0, load.index).trim())) return false;
  const open = load.index + load[0].length - 1;
  const args = argsOf(cut(one, open + 1, closing(one.code, open) - 1));
  const data = args[load[1] === "load" ? 0 : 1];
  return closing(one.code, open) === one.code.length && data !== undefined && isPostData(data, posted);
}

/** Does this block always leave the function, at its own depth? `by`: the words that count. */
function leaves(code: string, by = /^(?:return|throw|exit|die)\b/): boolean {
  const inner = code.startsWith("{") ? code.slice(1, -1) : code;
  let depth = 0;
  for (let i = 0; i < inner.length; i++) {
    const c = inner[i] ?? "";
    if ("({[".includes(c)) depth++;
    else if (")}]".includes(c)) depth--;
    else if (depth === 0 && by.test(inner.slice(i, i + 8)) && /(?:^|[;}])\s*$/.test(inner.slice(0, i))) return true;
  }
  return false;
}

/** The code without what only a sent form comes to: most pages with a form show and save it in one action. `loads`: `load()` is Yii's own, for all of it or by what it is called on. `stops`: told when a GET always ends here with an error. */
export function withoutPosts(piece: Masked, loads: Loads = true, stops?: () => void): Masked {
  let { code, text } = piece;
  const drop = (from: number, to: number) => {
    if (to <= from) return;
    code = code.slice(0, from) + piece.code.slice(from, to).replace(/[^\n]/g, " ") + code.slice(to);
    text = text.slice(0, from) + piece.code.slice(from, to).replace(/[^\n]/g, " ") + text.slice(to);
  };
  const posted = new Set<string>();
  const given = [...piece.code.matchAll(/\$(\w+)\s*=(?![=>])\s*([^;]*);/g)];
  for (const one of given) {
    const name = one[1] ?? "";
    const from = one.index + one[0].length - 1 - (one[2] ?? "").length;
    // Set once, and never changed in another way.
    if (piece.code.match(new RegExp(String.raw`(?:\$${name}\s*(?:\[[^\]]*\]\s*)*(?:[.+*/\-|&?]{0,2}=(?![=>])|\+\+|--)|&\s*\$${name}\b)`, "g"))?.length === 1 && isPostData(cut(piece, from, from + (one[2] ?? "").length), new Set())) posted.add(name);
  }
  const is = (one: Masked) => isPosted(one, posted, loads);

  for (const match of piece.code.matchAll(/(?<![\w$>])(?:else\s*)?if\s*\(/g)) {
    const open = match.index + match[0].length - 1;
    const end = closing(piece.code, open);
    const condition = cut(piece, open + 1, end - 1);
    const start = end + (/^\s*/.exec(piece.code.slice(end))?.[0].length ?? 0);
    if (piece.code[start] === ":") continue;
    const after = piece.code[start] === "{" ? closing(piece.code, start) : start + (/^[^;]*;?/.exec(piece.code.slice(start))?.[0].length ?? 0);
    const either = partsBy(condition, OR);
    const first = either[0];
    if (either.length === 1 && first) {
      const all = partsBy(condition, AND);
      const dead = all.findIndex(({ at, end: to }) => is(cut(condition, at, to)));
      if (dead >= 0) {
        drop(open + 1 + (all[dead]?.end ?? 0), end - 1);
        drop(start, after);
        continue;
      }
    }
    // `if (!$request->isPost) { return ...; }`: a GET goes no further.
    const always = !/\?/.test(condition.code.replace(/\?->/g, "")) && !/(?<![\w$>])xor\b/i.test(condition.code) && either.some(({ at, end: to }) => {
      const one = trimmed(cut(condition, at, to));
      if (partsBy(one, AND).length > 1) return false;
      if (/^empty\s*\(/.test(one.code)) return closing(one.code, one.code.indexOf("(")) === one.code.length && isPostData(cut(one, one.code.indexOf("(") + 1, one.code.length - 1), posted);
      const other = /->\s*(?:method|getMethod\s*\(\s*\))\s*!={1,2}\s*/.exec(one.code);
      if (other) return isChain(one.code.slice(0, other.index)) && /^['"](?:POST|PUT|PATCH|DELETE)['"]$/i.test(one.text.slice(other.index + other[0].length));
      return one.code.startsWith("!") && !one.code.startsWith("!=") && is(cut(one, 1, one.code.length));
    });
    if (!always || match[0].startsWith("else") || !leaves(piece.code.slice(start, after))) continue;
    let depth = 0;
    let to = after;
    for (; to < piece.code.length; to++) {
      const c = piece.code[to] ?? "";
      if ("({[".includes(c)) depth++;
      else if (")}]".includes(c) && --depth < 0) break;
    }
    drop(after, to);
    const outer = piece.code.slice(0, match.index);
    if (outer.split("{").length - outer.split("}").length === 1 && leaves(piece.code.slice(start, after), /^(?:throw|exit|die)\b/)) stops?.();
  }
  // `return $model->load($post) && $model->save();`
  for (const match of piece.code.matchAll(/(?:->|::)\s*(?:load|loadMultiple)\s*\(|->\s*(?:is(?:Post|Put|Patch|Delete)\b|getIs(?:Post|Put|Patch|Delete)\s*\()/g)) {
    const end = match[0].endsWith("(") ? closing(piece.code, match.index + match[0].length - 1) : match.index + match[0].length;
    const from = startOf(piece.code, match.index);
    const and = /^\s*(?:&&|and\b)/i.exec(piece.code.slice(end));
    if (!and || /!\s*$/.test(piece.code.slice(0, from)) || !is(cut(piece, from, end))) continue;
    const rest = cut(piece, end + and[0].length, piece.code.length);
    let to = 0;
    for (let depth = 0; to < rest.code.length; to++) {
      const c = rest.code[to] ?? "";
      if ("({[".includes(c)) depth++;
      else if (")}]".includes(c)) {
        if (--depth < 0) break;
      } else if (depth === 0 && (",;:".includes(c) || rest.code.startsWith("||", to) || (c === "?" && rest.code[to + 1] !== "-") || /^(?:or|xor)\b/i.test(rest.code.slice(to, to + 4)))) {
        if (c === ":" && (rest.code[to + 1] === ":" || rest.code[to - 1] === ":")) continue;
        if (/[a-z]/i.test(c) && /[\w$>]/.test(rest.code[to - 1] ?? "")) continue;
        break;
      }
    }
    drop(end + and[0].length, end + and[0].length + to);
  }
  return { code, text };
}

// ---------------------------------------------------------------- the reader

/** `Yii::$app`, as it is written while the code is read. The same length, so that code and text stay side by side. */
const APP = "$yii";
const padded = (short: string) => (whole: string) => short.padEnd(whole.length);
const both = (piece: Masked, pattern: RegExp, by: (whole: string) => string): Masked => {
  let { code, text } = piece;
  for (const match of piece.code.matchAll(pattern)) {
    const put = by(match[0]);
    code = code.slice(0, match.index) + put + code.slice(match.index + put.length);
    text = text.slice(0, match.index) + put + text.slice(match.index + put.length);
  }
  return { code, text };
};
const said = (write: string) => write.replace(/\$yii\b/g, "Yii::$app");

const RENDERS = /^(?:render|renderPartial|renderAjax|renderFile|renderContent|beginContent)$/;
/** Writes of a record that Laravel's do not have. `link` and `unlink` are asked for apart. */
const RECORD = /^(?:updateAttributes|updateAll|updateCounters|updateAllCounters|deleteAll|unlinkAll|saveAs|softDelete)$/;
const COMMAND = /^(?:insert|batchInsert|upsert|update|delete|truncateTable|createTable|renameTable|dropTable|addColumn|dropColumn|renameColumn|alterColumn|addPrimaryKey|dropPrimaryKey|addForeignKey|dropForeignKey|createIndex|dropIndex|resetSequence|executeResetSequence|createView|dropView)$/;
const RIGHTS = /^(?:assign|revoke|revokeAll|add|update|remove|removeAll|removeAllPermissions|removeAllRoles|removeAllRules|removeAllAssignments|addChild|removeChild|removeChildren)$/;

class YiiReader extends LaravelReader {
  protected override readonly jobMethods = ["handle", "execute"];
  protected override readonly madeMethods = ["__construct", "init"];
  private readonly components: Map<string, string[]>;
  private readonly identities: string[];
  private readonly apps: string[];
  /** Classes with a `load()` of their own that does not ask Yii's. What it says on a GET is not known. */
  private readonly ownLoad: string[];
  private readonly pages = new Map<string, Step>();

  constructor(index: PhpIndex, views: Map<string, SourceFile>, about: { components: Map<string, string[]>; identities: string[]; apps: string[] }, most = MAX_PIECES, sent = false) {
    super(index, views, most, sent);
    this.components = about.components;
    this.identities = about.identities;
    this.apps = about.apps;
    this.ownLoad = index.having("load").filter((one) => !/\bparent\s*::\s*load\b/.test(one.methods.get("load")?.body?.code ?? "parent::load")).map((one) => one.name.split("\\").at(-1) ?? "");
  }

  protected override prepare(step: Step): Masked {
    const plain = both(both(super.prepare(step), /\\?\bYii\s*::\s*\$app\b/g, padded(APP)), /\\?\bYii\s*::\s*(?:createObject|\$container\s*->\s*get)(?=\s*\(\s*[\w\\]+\s*::\s*class)/g, padded("resolve"));
    // When a form is sent, what stands behind `load()` and `isPost` runs.
    if (this.sent) return plain;
    // Such a class counts where it is named: in this file, or in what its class comes from.
    const piece = this.untilRefused(plain, step.self);
    const files = new Set([step.file, ...[...this.index.family(step.self)].map((one) => one.file)]);
    const anywhere = !this.ownLoad.some((name) => [...files].some((file) => new RegExp(`\\b${name}\\b`).test(file.masked.code)));
    if (anywhere) return withoutPosts(piece, true);
    // One such class in a file says nothing of a form that is made here from another class: `$model = new LoginForm()`.
    const own = new Set(this.ownLoad);
    return withoutPosts(piece, (on) => {
      const name = /^\$(\w+)$/.exec(on)?.[1];
      const given = name ? [...piece.code.matchAll(new RegExp(String.raw`\$${name}\s*=(?![=>])\s*([^;]*);`, "g"))] : [];
      return (
        given.length > 0 &&
        given.every((one) => {
          const made = /^(?:\(\s*)?new\s+([\w\\]+)/.exec((one[1] ?? "").trim())?.[1];
          const found = made ? this.index.find(fullName(step.file, made)) : undefined;
          return found !== undefined && phpPackageOf(found.file.path) === null && ![...this.index.family(found)].some((each) => own.has(each.name.split("\\").at(-1) ?? ""));
        })
      );
    });
  }

  /** `$this->forcePostRequest();`, a method of the app's own that ends a GET with an error. What comes after it in the block is left out. */
  private untilRefused(piece: Masked, self: PhpClass | undefined): Masked {
    if (!self) return piece;
    for (const match of piece.code.matchAll(/[;{}]\s*\$this\s*->\s*(\w+)\s*\(\s*\)\s*;/g)) {
      const body = this.index.method(self, match[1] ?? "")?.method.body;
      if (!body || !this.endsGet(body)) continue;
      const from = match.index + match[0].length;
      let to = from;
      for (let depth = 0; to < piece.code.length; to++) {
        const c = piece.code[to] ?? "";
        if ("({[".includes(c)) depth++;
        else if (")}]".includes(c) && --depth < 0) break;
      }
      const spaces = " ".repeat(to - from);
      return { code: piece.code.slice(0, from) + spaces + piece.code.slice(to), text: piece.text.slice(0, from) + spaces + piece.text.slice(to) };
    }
    return piece;
  }
  private readonly ends = new Map<Masked, boolean>();
  private endsGet(body: Masked): boolean {
    const known = this.ends.get(body);
    if (known !== undefined) return known;
    let found = false;
    withoutPosts(both(body, /\\?\bYii\s*::\s*\$app\b/g, padded(APP)), false, () => (found = true));
    this.ends.set(body, found);
    return found;
  }

  protected override users(): string[] {
    return this.identities.length > 0 ? this.identities : super.users();
  }

  protected override typeBy(parts: string[], text: string): { names: string[]; itself: boolean } | null {
    const at = parts.findLastIndex((one) => /^(?:identity|getIdentity\(\))$/.test(one));
    if (at > 0) return { names: this.users(), itself: at === parts.length - 1 };
    if (parts[0] !== APP) return null;
    const asked = parts[1] === "get()" ? /->\s*get\s*\(\s*['"](\w+)['"]/.exec(text)?.[1] : parts[1];
    return { names: this.components.get(asked ?? "") ?? [], itself: parts.length === 2 };
  }

  /** A view file. PHP, with a view as `$this`. */
  page(file: string): Step[] {
    const source = this.views.get(file);
    if (!source) return [];
    const known = this.pages.get(file);
    if (known) return [known];
    const read = readPhp(source);
    const step = this.step(read, read.masked);
    this.pages.set(file, step);
    return [step];
  }
  protected override drawn(): Step[] {
    return [];
  }

  /** What draws a view stands in: the folder of its views, and the application or module that it belongs to. */
  private homeOf({ self, file }: Step): { views: string; base: string } {
    const at = self?.file.path ?? file.path;
    if (this.views.has(file.path)) return { views: path.posix.dirname(file.path), base: /^(.*?)(?:^|\/)views\//.exec(file.path)?.[1] ?? "" };
    const controller = /^(.*?)(?:^|\/)controllers\/(.*\/)?(\w+?)Controller\.php$/.exec(at);
    if (!controller) return { views: path.posix.join(path.posix.dirname(at), "views"), base: path.posix.dirname(at) };
    const base = controller[1] ?? "";
    return { views: path.posix.join(base, "views", controller[2] ?? "", idOf(controller[3] ?? "")), base };
  }

  private viewIn(name: string, step: Step, layout = false): Step[] {
    const { views, base } = this.homeOf(step);
    const roots = [base, ...this.apps];
    const alias = /^@(\w+)\/(.*)$/.exec(name);
    const plain = name.replace(/^\/+/, "");
    const places = alias
      ? [...(alias[1] === "app" ? roots.map((root) => path.posix.join(root, alias[2] ?? "")) : [path.posix.join(alias[1] ?? "", alias[2] ?? "")])]
      : name.startsWith("//")
        ? this.apps.map((root) => path.posix.join(root, "views", plain))
        : name.startsWith("/")
          ? roots.map((root) => path.posix.join(root, "views", plain))
          : layout
            ? this.upFrom(base).map((root) => path.posix.join(root, "views/layouts", plain))
            : [path.posix.join(views, plain)];
    return places.map((one) => (/\.\w+$/.test(one) ? one : `${one}.php`)).filter((one) => this.views.has(one)).slice(0, alias || name.startsWith("/") ? 10 : 1).flatMap((one) => this.page(one));
  }

  private upFrom(base: string): string[] {
    const out = [base];
    for (let at = base; at !== "" && at !== "."; ) {
      at = path.posix.dirname(at);
      out.push(at === "." ? "" : at);
    }
    return out;
  }

  /** The frame around a page of a controller. */
  private layoutOf(step: Step): Step[] {
    const { self, piece } = step;
    if (!self || !/(?:^|\/)controllers\//.test(self.file.path)) return [];
    if ([...this.index.family(self)].some((one) => /\$layout\s*=\s*false\b/.test(one.body.code))) return [];
    const own = [propertyOf(this.index, self, "layout") ?? "main", ...[...piece.text.matchAll(/\$this\s*->\s*layout\s*=\s*['"]([^'"]+)['"]/g)].map((match) => match[1] ?? "")];
    return own.flatMap((name) => this.viewIn(name, step, true));
  }

  protected override also({ name, args, isStatic, names, step, parts }: Called): Step[] {
    const first = literal(argsOf(args)[0]);
    if (RENDERS.test(name) && !isStatic) {
      const view = first !== null && name !== "renderContent" ? this.viewIn(first, step) : [];
      return [...view, ...(/^(?:render|renderContent)$/.test(name) && parts[0] === "$this" ? this.layoutOf(step) : [])];
    }
    const found = names.flatMap((one) => this.index.find(one) ?? []);
    if (isStatic && /^(?:widget|begin)$/.test(name)) return found.flatMap((one) => ["__construct", "init", "run"].flatMap((each) => this.methods(one, each)));
    if (name === "runAction" && parts[0] === "$this" && step.self && first && /^[\w-]+$/.test(first)) return this.methods(step.self, `action${first.replace(/-/g, "")}`);
    // A component starts when it is first asked for.
    if (parts[0] === APP) return found.flatMap((one) => this.methods(one, "init"));
    return [];
  }

  protected override special({ name, args, parts, names, isStatic, mode, outside, own, step, onText, piece, said: say, write, typeOf, sentOn }: Called): boolean {
    if (RENDERS.test(name) && !isStatic) return true;
    const chain = parts.map((one) => one.replace("()", ""));
    const last = chain.at(-1) ?? "";
    const isApp = chain[0] === APP;
    const first = argsOf(args)[0];

    if (isApp && chain[1] === "user" && chain.length === 2) {
      if (/^(?:login|loginByAccessToken|logout|switchIdentity)$/.test(name)) {
        if (mode === "route") own.writes.push(`Auth::${name}`);
        return true;
      }
    }
    // The session is the caller's own: what is set in it or cleared from it changes nothing for anybody else.
    if (isApp && chain[1] === "session" && chain.length === 2) return true;
    if (/^authManager$|^auth$/.test(last) && RIGHTS.test(name)) {
      own.writes.push(`authManager->${name}`);
      return true;
    }
    if (isStatic && last.split("\\").at(-1) === "FileHelper") {
      if (/^(?:removeDirectory|unlink|copyDirectory)$/.test(name)) own.writes.push(`FileHelper::${name}`);
      return true;
    }
    if (/^(?:send|sendMultiple)$/.test(name) && chain.some((one) => /mail|^(?:compose|setTo|setSubject|setTextBody|setHtmlBody)$/i.test(one))) {
      own.writes.push("mail->send");
      return true;
    }
    if (this.sent && name === "send" && chain.some((one) => /^(?:createRequest|post|put|patch|setUrl)$/.test(one) || /http|client|curl|api$/i.test(one))) {
      own.writes.push("a request to another system");
      return true;
    }
    if (/cache$/i.test(last) && /^(?:delete|flush|set|add|multiSet|deleteValue)$/.test(name)) return true;
    if (name === "setMethod") {
      const method = /^\s*['"](PUT|PATCH|DELETE)['"]/i.exec(args.text)?.[1];
      if (method) own.writes.push(`a ${method.toUpperCase()} to another system`);
      return true;
    }
    if (name === "push" && first) {
      const jobs = typeOf(first.code).names.filter((one) => this.index.find(one));
      if (jobs.length > 0) {
        for (const job of jobs) sentOn(job);
        return true;
      }
    }
    if (chain.includes("createCommand") || /^\$(?:command|cmd)$/i.test(chain[0] ?? "")) {
      if (COMMAND.test(name)) {
        const table = (literal(first) ?? "").replace(/[{}%"`[\]]/g, "");
        write(name, table, `DB::${name}${/^[\w.]+$/.test(table) ? `(${table})` : ""}`);
      } else if (name === "execute" && !chain.slice(1).some((one) => COMMAND.test(one))) {
        // SQL that is written out was read already. What is put together elsewhere is not known, and only a change is executed.
        const from = /\bcreateCommand\s*\(\s*(['"]|\))?/.exec(onText) ?? /\bcreateCommand\s*\(\s*(['"]|\))?/.exec(piece.text);
        if (!from?.[1]) own.writes.push("DB::execute");
      }
      return true;
    }
    // In a package it has to be known what is written, as in `laravel-changes.ts`.
    if (outside && !isStatic && names.length === 0) return false;
    const relation = /^(?:link|unlink)$/.test(name) && !isStatic && literal(first) !== null && argsOf(args).length > 1;
    if (RECORD.test(name) || relation) {
      const root = fullName(step.file, chain[0] ?? "").split("\\").at(-1) ?? "";
      write(name, isStatic ? root : last.replace(/^\$/, ""), say(name));
      return true;
    }
    return false;
  }
}

// ---------------------------------------------------------------- the app

export interface YiiSource {
  /** Every address that is guarded. Those in `unlisted` are not shown: they are another name of a page that is listed, or may not exist. */
  routes: SourceRoute[];
  unlisted: Set<SourceRoute>;
  /** How a person writes the address, with what it needs: `/index.php?r=order/view&id={id}`. `folder`: where the app lives. */
  shown: (route: SourceRoute, folder: string) => string;
  places: Place[];
  /** Level 2, only where it was asked for: the pages that send a message or ask another system when something is sent to them. `writes`: only those. */
  sent: Place[];
  wins: (a: SourceRoute, b: SourceRoute) => boolean;
  missed: string[];
  /** Pages that a class answers which is not in the repository. */
  elsewhere: number;
  /** Modules of installed packages, whose pages are not in the list. */
  modules: string[];
  apps: string[];
  packagesRead: string[];
  /** Every action with the filters that stand before it (yii-gap.ts). `folder`: where the app lives. */
  guarded: (folder: string) => YiiGuarded[];
}

/** `php`: the files of the app, without its views, which are in `views`. `installed`: the classes of its packages, by name in lower case. */
export function readYii(php: SourceFile[], views: Map<string, SourceFile>, installed?: Map<string, SourceFile>, most?: number, also: { sends?: boolean } = {}): YiiSource {
  const index = new PhpIndex(php, installed);
  const app = yiiApp(index);
  const join = (...visits: Visit[]): Visit => ({ writes: [...new Set(visits.flatMap((one) => one.writes.map(said)))], passed: [...new Set(visits.flatMap((one) => one.passed.map(said)))], cut: visits.some((one) => one.cut) });

  let elsewhere = 0;
  /** Everything below is asked twice where level 2 wants it: once as a page is opened, once as a form is sent. */
  const readBy = (reader: YiiReader, counts: boolean) => {
  const gates = new Map<string, Visit>();
  /** A filter or a module, before the page itself. */
  const before = (one: PhpClass, names = ["__construct", "init", "bootstrap", "beforeAction", "afterAction", "isActive", "authenticate"]): Visit => {
    const key = `${one.name} ${names.join()}`;
    const visit = gates.get(key) ?? join(reader.visit(names.flatMap((name) => reader.methods(one, name)), "before"));
    gates.set(key, visit);
    return visit;
  };
  /** The filters that a controller or a module names in `behaviors()`. */
  const filters = (one: PhpClass): PhpClass[] =>
    [...index.family(one)].flatMap((each) => {
      const body = each.methods.get("behaviors")?.body;
      if (!body) return [];
      const names = [...[...body.code.matchAll(/([\w\\]+)\s*::\s*class\b/g)].map((match) => fullName(each.file, match[1] ?? "")), ...[...body.text.matchAll(/['"]\\?(\w+(?:\\{1,2}\w+)+)['"]/g)].map((match) => (match[1] ?? "").replace(/\\\\/g, "\\"))];
      return names.flatMap((name) => index.find(name) ?? []).filter((found) => index.method(found, "beforeAction") !== null || index.method(found, "events") !== null || index.method(found, "authenticate") !== null);
    });

  const visits = new Map<YiiAction, Visit>();
  const visitOf = (action: YiiAction): Visit => {
    const known = visits.get(action);
    if (known) return known;
    const { controller, handler } = action;
    const around = before(controller, ["__construct", "init", "beforeAction", "afterAction", "behaviors"]);
    let visit: Visit = { writes: [], passed: [], cut: false };
    if (handler.kind === "method") visit = reader.visit(reader.methods(controller, handler.method));
    else if (handler.kind === "class") {
      const one = index.find(handler.cls);
      if (one) visit = reader.visit(["__construct", "init", "beforeRun", "run", "afterRun"].flatMap((name) => reader.methods(one, name)));
      else if (counts && !/^yii\\(?:web|captcha)\\/i.test(handler.cls)) elsewhere++;
    } else if (/^(?:create|update|delete)$/.test(handler.name)) visit = { writes: [`ActiveController->${handler.name} in ${controller.file.path}`], passed: [], cut: false };
    else visit = reader.visit(["prepareDataProvider", "checkAccess"].flatMap((name) => reader.methods(controller, name)));
    const whole = join(around, visit);
    visits.set(action, whole);
    return whole;
  };
  return { before, visitOf, filters };
  };
  const reader = new YiiReader(index, views, app, most);
  const { before, visitOf, filters } = readBy(reader, true);

  const merged = new Map<string, { route: SourceRoute; at: YiiAddress[] }>();
  for (const one of app.addresses) {
    const key = `${one.template} ${one.rest ?? ""}`;
    const draws = one.action.handler.kind === "method" && /->\s*render\w*\s*\(/.test(index.method(one.action.controller, one.action.handler.method)?.method.body?.code ?? "");
    const known = merged.get(key) ?? { route: { template: one.template, methods: [], file: one.action.controller.file.path, kind: draws ? "page" : "handler", ...(one.rest ? { rest: one.rest } : {}) }, at: [] };
    merged.set(key, known);
    known.route.methods = [...new Set([...known.route.methods, ...one.action.methods])];
    if (one.plain && one.template !== "/") known.route.query = app.param;
    if (one.template === "/" && !app.pretty) known.route.unless = app.param;
    known.at.push(one);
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
  const opened = [...merged.values()].filter(({ route }) => route.methods.includes("GET"));
  for (const { route, at } of opened) {
    for (const { action } of at) {
      if (!action.methods.includes("GET")) continue;
      // By the page, and not by each address of it: what a person decides is about the page.
      const plain = `/${action.route}`;
      add(plain, action.controller.file.path, visitOf(action), route);
      for (const one of action.modules) add(one.file.path, one.file.path, before(one, ["__construct", "init", "beforeAction", "afterAction", "behaviors"]), route);
      for (const one of new Set([action.controller, ...action.modules].flatMap(filters))) add(one.file.path, one.file.path, before(one), route);
    }
  }
  if (opened.length > 0) {
    for (const { file, cls, code } of app.always) {
      const [name = "", method] = (cls ?? "").split("::");
      const one = index.find(name);
      const visit = code ? join(reader.visit([reader.step(file, code)], "before")) : one ? before(one, method ? [method] : undefined) : null;
      if (!visit || (visit.writes.length === 0 && visit.passed.length === 0 && !visit.cut)) continue;
      const from = one?.file.path ?? file.path;
      const place = add(from, from, visit, null);
      place.patterns = [EVERYWHERE];
      place.routes = opened.map(({ route }) => route);
    }
  }
  shareCommon(places, add);

  const sent = new Map<string, Place>();
  if (also.sends) {
    const posted = readBy(new YiiReader(index, views, app, most, true), false);
    const around = ["__construct", "init", "beforeAction", "afterAction", "behaviors"];
    for (const { route, at } of merged.values()) {
      for (const { action } of at) {
        const visit = join(posted.visitOf(action), ...action.modules.map((one) => posted.before(one, around)), ...[...new Set([action.controller, ...action.modules].flatMap(filters))].map((one) => posted.before(one)));
        const writes = visit.writes.filter((write) => leavesBy(write) !== null);
        if (writes.length === 0) continue;
        const plain = `/${action.route}`;
        const one = sent.get(plain) ?? { place: plain, file: action.controller.file.path, routes: [], writes: [], passed: [], cut: false };
        sent.set(plain, one);
        if (!one.routes.includes(route)) one.routes.push(route);
        one.writes = [...new Set([...one.writes, ...writes])];
      }
    }
  }

  const ways = new Map([...merged.values()].map(({ route, at }) => [route, at.filter((one) => one.action.methods.includes("GET"))]));
  const ruled = new Set(app.addresses.flatMap((one) => (one.plain ? [] : [one.action])));
  const hasName = new Set(app.actions.map((one) => `/${one.route}`));
  const unlisted = new Set<SourceRoute>();
  for (const [route, at] of merged.values().map((one) => [one.route, one.at] as const)) {
    if (at.some((one) => !one.plain)) continue;
    // `/order` is `/order/index`, and `/` is always there.
    if (route.template === "/" ? false : app.strict || !hasName.has(route.template) || at.every((one) => ruled.has(one.action))) unlisted.add(route);
  }
  const shown = (route: SourceRoute, folder: string) => {
    const [one] = merged.get(`${route.template} ${route.rest ?? ""}`)?.at ?? [];
    const needs = (one?.needs ?? []).map((name) => `${name}={${name}}`);
    const home = route.template === "/";
    const named = !app.pretty && !home;
    const address = named ? `${folder}/index.php` : home ? folder || "/" : folder + route.template;
    const query = [...(named ? [`${app.param}=${route.template.slice(1)}`] : []), ...needs].join("&");
    return address + (query ? `?${query}` : "");
  };
  const texts = new Map(php.map((file) => [file.path, file.text]));
  /** The address of an action: one that a URL rule gives it where there is one, and else its plain name. */
  const addressOf = (action: YiiAction, folder: string) => {
    const ways = [...merged.values()].filter(({ at }) => at.some((one) => one.action === action && one.template !== "/"));
    const best = ways.find(({ at }) => at.some((one) => one.action === action && !one.plain)) ?? ways.find(({ route }) => route.template === `/${action.route}`) ?? ways[0];
    return best ? shown(best.route, folder) : `${folder}/${action.route}`;
  };
  return {
    routes: [...merged.values()].map(({ route }) => route).sort((a, b) => a.template.localeCompare(b.template)),
    unlisted,
    shown,
    guarded: (folder) => yiiGuarded(index, app, texts, (action) => addressOf(action, folder)),
    places: [...places.values()],
    sent: [...sent.values()],
    wins: (a, b) => {
      const [first = [], second = []] = [ways.get(a), ways.get(b)];
      const [one] = first;
      if (!one || first.length !== 1 || !one.sure || second.length === 0 || a.template.includes("{") || !meet(a, b)) return false;
      const parts = a.template.split("/").filter(Boolean);
      // An address with a word where the other only takes digits, or a rule that Yii comes to first.
      return second.every((other) => other.digits.some((i) => !/^\d+$/.test(parts[i] ?? "0")) || (!one.plain && one.root !== "" && other.root === one.root && one.order < other.order));
    },
    missed: app.missed,
    elsewhere,
    modules: app.packages,
    apps: app.apps,
    packagesRead: [...new Set(index.packageFiles.flatMap((file) => phpPackageOf(file) ?? []))],
  };
}
