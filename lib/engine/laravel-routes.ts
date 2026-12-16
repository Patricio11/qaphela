import path from "node:path";
import { argsOf, fullName, itemsOf, literal, namedArg, type PhpFile, PhpIndex } from "./php-source";
import { closing, cut, type Masked } from "./source-text";

/**
 * The route list of a Laravel app, read from its route files as `php artisan route:list` would show it,
 * without running anything. It starts where the app loads its route files: `bootstrap/app.php`, or the
 * service providers. A definition that is not understood is counted, and never guessed away.
 */

export type Handler =
  | { kind: "method"; cls: string; method: string }
  | { kind: "closure"; code: Masked; file: PhpFile }
  | { kind: "view"; name: string }
  /** Nothing of the app runs, as for a redirect. */
  | { kind: "none" }
  | { kind: "unknown" };

export interface LaravelRoute {
  template: string;
  rest?: "some" | "any";
  methods: string[];
  handler: Handler;
  /** Classes by full name, and groups and short names as they are written. */
  middleware: string[];
  file: string;
  /** Laravel takes the first route that fits. */
  order: number;
  /** Routes that are loaded from one place, in the order that they are written. */
  root: number;
  /** No: it is under a condition, only fits some values or hosts, or is not fully understood. Such a route never makes an exception for another. */
  sure: boolean;
}

export interface LaravelRoutes {
  routes: LaravelRoute[];
  /** Definitions that could not be understood, as short text with their file. */
  missed: string[];
}

interface Context {
  prefix: string;
  middleware: string[];
  controller: string | null;
  namespace: string;
  wheres: Map<string, "wide" | "narrow">;
  sure: boolean;
  root: number;
}

interface Link {
  name: string;
  args: Masked[];
  inside: Masked;
  at: number;
}

const VERBS: Record<string, string[]> = { get: ["GET"], post: ["POST"], put: ["PUT"], patch: ["PATCH"], delete: ["DELETE"], options: ["OPTIONS"], any: ["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"], livewire: ["GET"] };
/** What `Route::` does besides adding a route. */
const ASKS = /^(?:getRoutes|has|is|currentRouteNamed|currentRouteName|currentRouteAction|current|input|bind|model|macro|mixin|getCurrentRoute|getFacadeRoot|middlewareGroup|aliasMiddleware|pushMiddlewareToGroup|prependMiddlewareToGroup|resourceVerbs|resourceParameters|singularResourceParameters|shouldReceive|matched|getLastGroupPrefix|substituteBindings|substituteImplicitBindings|dispatch|dispatchToRoute|fake|spy|swap|uses|getMiddleware|getMiddlewareGroups|getByName|getGroupStack|mergeWithLastGroup|respondWithRoute|prepareResponse|toResponse|setRoutes|setCompiledRoutes|getBindingCallback|getPatterns|tap)$/;
const LOADED_ELSEWHERE = /(?:^|\/)(?:console|channels|ai|breadcrumbs)\.php$/;
const SAFE_PART = /^[\w\-.~%@!$&'()*+,;=:]+$/;

/** From a name with `::` or `->` after it: every call that is chained to it. */
export function chainAt(piece: Masked, at: number): { links: Link[]; end: number } {
  const links: Link[] = [];
  let i = at;
  for (;;) {
    const next = /^\s*(?:::|\?->|->)\s*(\w+)\s*/.exec(piece.code.slice(i, i + 4000));
    if (!next) break;
    i += next[0].length;
    if (piece.code[i] !== "(") continue;
    const end = closing(piece.code, i);
    const inside = cut(piece, i + 1, end - 1);
    links.push({ name: next[1] ?? "", args: argsOf(inside), inside, at: i });
    i = end;
  }
  return { links, end: i };
}

const joined = (...parts: string[]) => parts.map((part) => part.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");

/** Parts of the code that only run on a condition, or more than once. */
function branches(code: string): [number, number][] {
  const found: [number, number][] = [];
  for (const match of code.matchAll(/(?<![\w$>:])(?:if|elseif|foreach|for|while|switch|match)\s*\(|\belse\s*(?=\{)/g)) {
    const after = match[0].endsWith("(") ? closing(code, match.index + match[0].length - 1) : match.index + match[0].length;
    const open = /^\s*([{:]?)/.exec(code.slice(after));
    const from = after + (open?.[0].length ?? 0) - 1;
    if (open?.[1] === "{") found.push([from, closing(code, from)]);
    else if (open?.[1] === ":") found.push([from, Math.max(from, code.slice(from).search(/\bend(?:if|foreach|for|while|switch)\b/) + from)]);
    else found.push([after, after + Math.max(0, code.slice(after).indexOf(";"))]);
  }
  return found;
}

const singular = (word: string) => (/(?:ss|us|is)$/i.test(word) ? word : word.replace(/ies$/i, "y").replace(/(ch|sh|x|ss|z)es$/i, "$1").replace(/s$/i, ""));

export function laravelRoutes(index: PhpIndex): LaravelRoutes {
  const routes: LaravelRoute[] = [];
  const missed = new Set<string>();
  const loaded = new Set<string>();
  const patterns = new Map<string, "wide" | "narrow">();
  let order = 0;
  let roots = 0;

  const miss = (what: string, file: PhpFile) => void missed.add(`${what.replace(/\s+/g, " ").slice(0, 80)} in ${file.path}`);

  /** What a variable, property or constant of this file is set to. */
  const valueOf = (value: Masked, file: PhpFile): Masked | null => {
    const name = /^\s*(?:\$this\s*->\s*|\$|(?:self|static)\s*::\s*\$?)(\w+)\s*$/.exec(value.code)?.[1];
    const constant = /^\s*([\w\\]+)\s*::\s*([A-Z_]\w*)\s*$/.exec(value.code);
    const home = constant && !/^(?:self|static)$/.test(constant[1] ?? "") ? index.find(fullName(file, constant[1] ?? ""))?.file : file;
    const asked = constant?.[2] ?? name;
    if (!asked || !home || asked === "class") return null;
    const set = new RegExp(`(?:\\$|\\bconst\\s+(?:\\w+\\s+)?|\\$this\\s*->\\s*)${asked}\\s*=(?![=>])`).exec(home.masked.code);
    if (!set) return null;
    const from = set.index + set[0].length;
    let end = from;
    for (let depth = 0; end < home.masked.code.length; end++) {
      const c = home.masked.code[end] ?? "";
      if ("({[".includes(c)) depth++;
      else if ((")}]".includes(c) && --depth < 0) || (depth === 0 && c === ";")) break;
    }
    return cut(home.masked, from, end);
  };
  const isName = (value: Masked) => /^\s*(?:\$|[\w\\]+\s*::\s*[A-Z_$])/.test(value.code) && !/\(/.test(value.code);
  const settled = (value: Masked, file: PhpFile): Masked => (isName(value) ? (valueOf(value, file) ?? value) : value);

  /** `config('admin.path')`, as the config file has it, with what it falls back to for `env()`. */
  const setting = (value: Masked): string | null => {
    const [file = "", ...keys] = /^\s*(?:config\s*\(|Config\s*::\s*get\s*\()\s*['"]([\w.-]+)['"]/.exec(value.text)?.[1]?.split(".") ?? [];
    const home = index.files.get(`config/${file}.php`);
    const start = home ? /\breturn\s*(?=\[|array)/.exec(home.masked.code) : null;
    if (!home || !start || keys.length === 0) return null;
    let found: Masked | undefined = cut(home.masked, start.index + start[0].length, home.masked.code.length);
    for (const key of keys) found = found && itemsOf(found)?.find((one) => literal(one.key) === key)?.value;
    if (!found) return null;
    const env = /^\s*env\s*\(/.exec(found.code);
    return literal(env ? argsOf(cut(found, env[0].length, closing(found.code, env[0].length - 1) - 1))[1] : found);
  };

  /** A text that may be put together. What is not known becomes a part that fits everything. */
  const textOf = (value: Masked | undefined, file: PhpFile): { text: string; sure: boolean } => {
    if (!value) return { text: "", sure: true };
    let sure = true;
    const parts: string[] = [];
    let depth = 0;
    let from = 0;
    for (let i = 0; i <= value.code.length; i++) {
      const c = value.code[i];
      if (c !== undefined && "({[".includes(c)) depth++;
      else if (c !== undefined && ")}]".includes(c)) depth--;
      else if (c === undefined || (c === "." && depth === 0)) {
        const piece = settled(cut(value, from, i), file);
        let one = literal(piece);
        if (one === null) {
          sure = false;
          one = setting(piece);
          if (one !== null) miss(`"${one}" in an address is a setting, and the target may have another`, file);
        }
        parts.push(one ?? "{unknown}");
        from = i + 1;
      }
    }
    return { text: parts.join(""), sure };
  };
  const namespaceOf = (value: Masked | undefined, file: PhpFile) => textOf(value, file).text.replace(/\{unknown\}/g, "").replace(/^\\+|\\+$/g, "");

  /** The files that a path stands for. A part that is put in later, as by `sprintf`, or a `*` fits any name. */
  const filesOf = (value: Masked, from: PhpFile): { found: PhpFile[]; sure: boolean } => {
    const start = /\bdirname\s*\(\s*__DIR__\s*\)|\b__DIR__\b|\b(?:base_path|app_path)\s*\(/.exec(value.code);
    const literals = start ? [...value.text.slice(start.index).matchAll(/'([^'\n]*)'|"([^"\n]*)"/g)].map((match) => match[1] ?? match[2] ?? "") : [];
    if (!start || literals.length === 0) return { found: [], sure: false };
    const folder = start[0].startsWith("app_path") ? "app" : start[0].startsWith("base_path") ? "" : path.posix.dirname(start[0].startsWith("dirname") ? path.posix.dirname(from.path) : from.path);
    const open = /\(\s*\)\s*\.|\.\s*\$|\$\w+(?:\[[^\]]*\])?\s*\./.test(value.code.slice(start.index)) ? "*" : "";
    const name = path.posix.normalize(path.posix.join(folder, literals.join(open).replace(/%\w|\{\$[^}]*\}|\$\w+/g, "*"))).replace(/^\//, "");
    const exact = index.files.get(name);
    if (exact) return { found: [exact], sure: true };
    if (!name.includes("*") || !/^[\w./*-]+$/.test(name) || !name.includes("/")) return { found: [], sure: false };
    const fits = new RegExp(`^${name.replace(/[.]/g, "\\.").replace(/\*+/g, "[\\w-]+")}$`);
    return { found: [...index.files.values()].filter((file) => fits.test(file.path)), sure: false };
  };

  const classesIn = (value: Masked, file: PhpFile): string[] => [...value.code.matchAll(/([\w\\]+)\s*::\s*class\b/g)].map((match) => fullName(file, match[1] ?? ""));
  /** Every name in a list of middleware, whichever way it is written. */
  const middlewareIn = (args: Masked[], file: PhpFile): string[] =>
    args.map((one) => settled(one, file)).flatMap((one) => [...classesIn(one, file), ...[...one.text.matchAll(/'([^'\n]+)'|"([^"$\n]+)"/g)].filter((match) => one.code[match.index] !== " ").map((match) => (match[1] ?? match[2] ?? "").replace(/\\\\/g, "\\").replace(/^\\/, "").split(":")[0] ?? "")]).filter(Boolean);

  const regexKind = (regex: string | null): "wide" | "narrow" => (regex === null || /\.[*+]/.test(regex) || (regex.includes("/") && !/\[\^[^\]]*\//.test(regex)) ? "wide" : "narrow");
  const addWheres = (link: Link, into: Map<string, "wide" | "narrow">, file: PhpFile) => {
    const items = link.args[0] ? itemsOf(link.args[0]) : null;
    const plain = link.name === "where" || link.name === "pattern" || link.name === "patterns";
    if (items) for (const { key, value } of items) into.set(literal(key ?? value) ?? "*", plain ? regexKind(literal(settled(value, file))) : "narrow");
    else into.set(literal(link.args[0]) ?? "*", plain ? regexKind(link.args[1] ? literal(settled(link.args[1], file)) : null) : "narrow");
  };

  const className = (name: string, context: Context): string => {
    const plain = name.replace(/^\\/, "");
    const tried = [context.namespace && `${context.namespace}\\${plain}`, plain, `App\\Http\\Controllers\\${joined(context.namespace)}\\${plain}`.replace(/\\{2,}/g, "\\"), `App\\Http\\Controllers\\${plain}`].filter(Boolean);
    return tried.find((one) => index.find(one)) ?? tried[0] ?? plain;
  };
  const handlerOf = (given: Masked | undefined, context: Context, file: PhpFile): Handler => {
    if (!given) return { kind: "unknown" };
    const value = settled(given, file);
    if (/^\s*(?:static\s+)?(?:function\b|fn\b)/.test(value.code)) return { kind: "closure", code: value, file };
    const text = literal(value);
    if (text !== null) {
      const [cls = "", method] = text.split("@");
      if (method) return { kind: "method", cls: className(cls, context), method };
      if (context.controller) return { kind: "method", cls: context.controller, method: text };
      return { kind: "method", cls: className(cls, context), method: "__invoke" };
    }
    const alone = /^\s*([\w\\]+)\s*::\s*class\s*$/.exec(value.code)?.[1];
    if (alone) return { kind: "method", cls: fullName(file, alone), method: "__invoke" };
    const items = itemsOf(value);
    const uses = items?.find(({ key }) => literal(key) === "uses")?.value ?? items?.find(({ key, value: one }) => key === null && /^\s*(?:static\s+)?(?:function|fn)\b/.test(one.code))?.value;
    if (uses) return handlerOf(uses, context, file);
    const [cls, method] = items ?? [];
    const named = cls && /^\s*([\w\\]+)\s*::\s*class\s*$/.exec(cls.value.code)?.[1];
    const called = literal(method?.value);
    if (named && items?.length === 1) return { kind: "method", cls: fullName(file, named), method: "__invoke" };
    return named && called ? { kind: "method", cls: fullName(file, named), method: called } : { kind: "unknown" };
  };

  const add = (uri: { text: string; sure: boolean }, methods: string[], handler: Handler, context: Context, file: PhpFile, last = false) => {
    const at = last ? Number.MAX_SAFE_INTEGER : order++;
    let sure = context.sure && uri.sure;
    const whole = joined(context.prefix, uri.text);
    if (whole.includes("{unknown}")) miss(`/${whole}, of which a part is not known`, file);
    const out: string[] = [];
    let rest: LaravelRoute["rest"];
    const put = (parts: string[], more?: LaravelRoute["rest"]) => routes.push({ template: `/${parts.join("/")}`, ...(more ? { rest: more } : {}), methods, handler, middleware: context.middleware, file: file.path, order: at, root: context.root, sure });
    const parts = whole.split("/").filter(Boolean);
    for (const [i, part] of parts.entries()) {
      const param = /^\{(\w+)(?::\w+)?(\?)?\}$/.exec(part);
      const name = param?.[1] ?? "";
      const where = param ? (context.wheres.get(name) ?? context.wheres.get("*") ?? patterns.get(name)) : undefined;
      if (where) sure = false;
      if (param?.[2] && where !== "wide") put([...out]);
      if (!param && /[{}]/.test(part)) {
        // `{year}-{month}` or `file-{id}.pdf`: it fits only some values.
        sure = false;
        out.push(`{${part.replace(/\W+/g, "_").replace(/^_|_$/g, "") || "part"}}`);
        if ([...part.matchAll(/\{(\w+)/g)].some((match) => (context.wheres.get(match[1] ?? "") ?? patterns.get(match[1] ?? "")) === "wide")) rest = "some";
      } else out.push(param ? `{${name}}` : SAFE_PART.test(part) ? part : encodeURI(part));
      if (where === "wide") rest = param?.[2] ? "any" : "some";
      if (rest) {
        // What comes after a part that takes any number of segments cannot be told apart.
        if (i < parts.length - 1) sure = false;
        break;
      }
    }
    put(out, rest);
  };

  const resource = (link: Link, links: Link[], context: Context, file: PhpFile, given?: [string | null, Masked]) => {
    const name = given ? given[0] : literal(link.args[0]);
    const controller = handlerOf(given ? given[1] : link.args[1], context, file);
    if (name === null || controller.kind !== "method") return miss(`Route::${link.name}`, file);
    const single = /singleton/i.test(link.name);
    const options = itemsOf(link.args[2] ?? { code: "", text: "" }) ?? [];
    const listed = (which: string): string[] | null => {
      const value = links.find((one) => one.name === which)?.inside ?? options.find(({ key }) => literal(key) === which)?.value;
      return value ? [...value.text.matchAll(/['"](\w+)['"]/g)].map((match) => match[1] ?? "") : null;
    };
    const [only, except] = [listed("only"), listed("except")];
    const api = /^api/i.test(link.name) && !links.some((one) => one.name === "creatable" && !single);
    const has = (action: string) => (only ? only.includes(action) : !(except ?? []).includes(action)) && !(api && (action === "create" || action === "edit"));
    const renamed = new Map((itemsOf(links.find((one) => one.name === "parameters")?.args[0] ?? { code: "", text: "" }) ?? []).map(({ key, value }) => [literal(key), literal(value)]));
    const parts = name.split(".");
    const own = parts.at(-1) ?? "";
    const param = (part: string) => `{${(renamed.get(part) ?? singular(part.split("/").at(-1) ?? "")).replace(/\W/g, "_")}}`;
    const shallow = links.some((one) => one.name === "shallow");
    const above = parts.slice(0, -1).flatMap((part) => [part, param(part)]);
    const list = joined(...above, own);
    const one = single ? list : joined(...(shallow ? [] : above), own, param(own));
    const act = (action: string, uri: string, methods: string[]) => has(action) && add({ text: uri, sure: true }, methods, { ...controller, method: action }, context, file);
    if (!single) act("index", list, ["GET"]);
    if (!single || links.some((each) => each.name === "creatable")) act("create", `${list}/create`, ["GET"]);
    if (!single) act("store", list, ["POST"]);
    act("show", one, ["GET"]);
    act("edit", `${one}/edit`, ["GET"]);
    act("update", one, ["PUT", "PATCH"]);
    if (!single || links.some((each) => each.name === "destroyable")) act("destroy", one, ["DELETE"]);
  };

  const load = (value: Masked, context: Context, file: PhpFile): void => {
    const { found, sure } = filesOf(value, file);
    for (const next of found) if (!LOADED_ELSEWHERE.test(next.path)) readFile(next, sure ? context : { ...context, sure: false });
    if (found.length === 0 && !/^\s*\$/.test(value.code)) miss("A route file whose name is not written out", file);
  };
  const open = new Set<PhpFile>();
  const readFile = (file: PhpFile, context: Context): void => {
    loaded.add(file.path);
    if (open.has(file)) return;
    open.add(file);
    scan(file.masked, context, file);
    open.delete(file);
  };

  const chain = (links: Link[], outer: Context, file: PhpFile): void => {
    const context: Context = { ...outer, middleware: [...outer.middleware], wheres: new Map(outer.wheres) };
    const without = new Set<string>();
    const ends = links.findIndex((one) => one.name in VERBS || /^(?:match|view|redirect|permanentRedirect|fallback|group|inertia|route|(?:api)?(?:resource|singleton)s?|softDeletableResources)$/i.test(one.name));
    const prefix = (value: Masked | undefined) => {
      const { text, sure } = textOf(value, file);
      context.prefix = joined(context.prefix, text);
      context.sure &&= sure;
    };
    for (const link of links) {
      if (link.name === "prefix") prefix(link.args[0]);
      else if (link.name === "middleware" || link.name === "can") context.middleware.push(...(link.name === "can" ? ["can"] : middlewareIn(link.args, file)));
      else if (link.name === "withoutMiddleware") for (const one of middlewareIn(link.args, file)) without.add(one);
      else if (link.name === "controller") context.controller = classesIn(link.inside, file)[0] ?? (literal(link.args[0]) ? className(literal(link.args[0]) ?? "", context) : null);
      else if (link.name === "namespace") context.namespace = [context.namespace, namespaceOf(link.args[0], file)].filter(Boolean).join("\\");
      else if (link.name === "domain") context.sure = false;
      else if (/^where/.test(link.name)) addWheres(link, context.wheres, file);
    }
    const grouped = links[ends];
    if (grouped?.name === "group" && grouped.args.length > 1) {
      for (const { key, value } of itemsOf(settled(grouped.args[0] ?? grouped.inside, file)) ?? []) {
        const name = literal(key);
        if (name === "prefix") prefix(value);
        else if (name === "middleware") context.middleware.push(...middlewareIn([value], file));
        else if (name === "namespace") context.namespace = [context.namespace, namespaceOf(value, file)].filter(Boolean).join("\\");
        else if (name === "controller") context.controller = classesIn(value, file)[0] ?? null;
        else if (name === "domain") context.sure = false;
        else if (name === "where") for (const one of itemsOf(value) ?? []) context.wheres.set(literal(one.key) ?? "*", regexKind(literal(one.value)));
      }
    }
    context.middleware = [...new Set(context.middleware)].filter((one) => !without.has(one));
    if (!grouped) {
      const first = links[0]?.name ?? "";
      if (first === "pattern" || first === "patterns") addWheres(links[0] as Link, patterns, file);
      else if (first && !ASKS.test(first) && !links.every((one) => /^(?:prefix|middleware|name|as|domain|where\w*|controller|namespace|withoutMiddleware|can)$/.test(one.name))) miss(`Route::${first}()`, file);
      return;
    }
    const { name, args } = grouped;
    const verb = name.toLowerCase();
    if (name === "group") {
      const body = args.at(-1);
      if (!body) return;
      const list = itemsOf(body);
      if (/^\s*(?:static\s+)?(?:function|fn)\b/.test(body.code)) scan(body, context, file);
      else for (const one of list ? list.map((item) => item.value) : [settled(body, file)]) load(one, context, file);
    } else if (verb === "match") {
      const methods = [...(args[0]?.text ?? "").matchAll(/['"](\w+)['"]/g)].map((match) => (match[1] ?? "").toUpperCase());
      add(textOf(args[1], file), methods.length > 0 ? methods : (VERBS.any ?? []), handlerOf(args[2], context, file), context, file);
    } else if (verb === "view") add(textOf(args[0], file), ["GET"], { kind: "view", name: literal(args[1]) ?? "" }, context, file);
    else if (verb === "redirect" || verb === "permanentredirect" || verb === "inertia") add(textOf(args[0], file), ["GET"], { kind: "none" }, context, file);
    else if (verb === "fallback") {
      context.wheres.set("fallback", "wide");
      add({ text: "{fallback?}", sure: true }, ["GET"], handlerOf(args[0], context, file), context, file, true);
    } else if (verb === "route") {
      // Volt::route('address', 'pages.name')
      add(textOf(args[0], file), ["GET"], { kind: "view", name: `livewire.${literal(args[1]) ?? ""}` }, context, file);
    } else if (/^(?:api)?(?:resource|singleton)$/i.test(name)) resource(grouped, links, context, file);
    else if (/s$/.test(name) && /resource|singleton/i.test(name)) {
      const items = itemsOf(args[0] ?? grouped.inside);
      if (!items) miss(`Route::${name}`, file);
      for (const { key, value } of items ?? []) resource({ ...grouped, name: name.slice(0, -1), args: [args[0] ?? value, value, ...args.slice(1)] }, links, context, file, [literal(key), value]);
    } else {
      const handler = handlerOf(args[1], context, file);
      add(textOf(args[0], file), VERBS[name] ?? ["GET"], handler, context, file);
      if (handler.kind === "unknown") miss(`What answers ${VERBS[name]?.join(", ")} /${joined(context.prefix, textOf(args[0], file).text)}`, file);
    }
  };

  /** Every route that is defined in a piece of code, in order. */
  const scan = (piece: Masked, context: Context, file: PhpFile): void => {
    const unsure = branches(piece.code);
    const pattern = /(?<![\w$>:])((?:\\?[\w\\]*\\)?(?:Route|Volt)|\$router|\$this\s*->\s*router|\$app\s*->\s*router)(?=\s*(?:::|->))|(?<![\w$>:\\])(?:\\?[\w\\]*\\)?Auth\s*::\s*routes\s*\(|(?<![\w$>:])(?:require|include)(?:_once)?\b|(?<![\w$>:])glob\s*(?=\()|->\s*loadRoutesFrom\s*\(/g;
    for (let match = pattern.exec(piece.code); match; match = pattern.exec(piece.code)) {
      const at = match.index;
      const here = unsure.some(([from, to]) => at >= from && at < to) ? { ...context, sure: false } : context;
      if (match[1] !== undefined) {
        const { links, end } = chainAt(piece, at + match[0].length);
        chain(links, here, file);
        pattern.lastIndex = Math.max(end, pattern.lastIndex);
      } else if (/Auth/.test(match[0])) miss("Auth::routes()", file);
      else if (/loadRoutesFrom/.test(match[0])) {
        const from = at + match[0].length;
        load(cut(piece, from, closing(piece.code, from - 1) - 1), here, file);
      } else {
        const end = piece.code.indexOf(";", at);
        const value = cut(piece, at + match[0].length, end < 0 ? piece.code.length : end);
        const { found, sure } = filesOf(value, file);
        // An app requires more than routes.
        for (const next of found) if (!LOADED_ELSEWHERE.test(next.path) && /\b(?:Route|Volt)\s*::|\$router\s*->/.test(next.masked.code)) readFile(next, sure ? here : { ...here, sure: false });
      }
    }
  };
  const start = (over: Partial<Context> = {}): Context => ({ prefix: "", middleware: [], controller: null, namespace: "", wheres: new Map(), sure: true, root: roots++, ...over });

  // Global patterns count for routes that are defined before them as well.
  for (const file of index.files.values()) {
    for (const match of file.masked.code.matchAll(/\bRoute\s*(?=::\s*patterns?\s*\()/g)) {
      const [link] = chainAt(file.masked, match.index + match[0].length).links;
      if (link) addWheres(link, patterns, file);
    }
  }

  const boot = index.files.get("bootstrap/app.php");
  const routing = boot ? /->\s*withRouting\s*\(/.exec(boot.masked.code) : null;
  if (boot && routing) {
    const at = routing.index + routing[0].length;
    const args = argsOf(cut(boot.masked, at, closing(boot.masked.code, at - 1) - 1));
    const files = (value: Masked | undefined) => (value ? (itemsOf(value)?.map((one) => one.value) ?? [value]) : []);
    const apiPrefix = namedArg(args, "apiPrefix");
    const prefix = apiPrefix ? textOf(apiPrefix, boot) : { text: "api", sure: true };
    for (const one of files(namedArg(args, "api"))) load(one, start({ prefix: prefix.text, sure: prefix.sure, middleware: ["api"] }), boot);
    const health = literal(namedArg(args, "health"));
    if (health) add({ text: health, sure: true }, ["GET"], { kind: "none" }, start(), boot);
    for (const one of files(namedArg(args, "web"))) load(one, start({ middleware: ["web"] }), boot);
    for (const name of ["then", "using"]) {
      const more = namedArg(args, name);
      if (more) scan(more, start(), boot);
    }
  }
  for (const file of index.files.values()) {
    if (!file.classes.some((one) => /ServiceProvider$/.test(one.parent ?? "") || /ServiceProvider$/.test(one.name))) continue;
    if (/\b(?:Route|Volt)\s*::|loadRoutesFrom\s*\(|\$router\s*->/.test(file.masked.code)) scan(file.masked, start(), file);
  }
  // Nothing was seen that loads these. They count with the usual address, and with `api` before it where the name says so.
  const usual = /^routes\/(?:web|api)\.php$/;
  // The usual two first: they can load the others.
  for (const file of [...index.files.values()].sort((a, b) => Number(usual.test(b.path)) - Number(usual.test(a.path)))) {
    if (!/^routes\//.test(file.path) || loaded.has(file.path) || LOADED_ELSEWHERE.test(file.path) || !/\b(?:Route|Volt)\s*::|\$router\s*->/.test(file.masked.code)) continue;
    const api = /api/i.test(path.posix.basename(file.path));
    if (!usual.test(file.path)) miss("Where this route file is loaded, and under which address,", file);
    readFile(file, start({ middleware: [api ? "api" : "web"], sure: false, prefix: api ? "api" : "" }));
    if (api) readFile(file, start({ middleware: ["api"], sure: false }));
  }
  return { routes, missed: [...missed] };
}
