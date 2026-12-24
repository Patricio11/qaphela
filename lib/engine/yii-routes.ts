import path from "node:path";
import { withoutClosures } from "./laravel-changes";
import { argsOf, fullName, itemsOf, literal, type PhpClass, type PhpFile, type PhpIndex } from "./php-source";
import { closing, cut, type Masked } from "./source-text";

/**
 * The pages of a Yii 2 app, read from its source without running anything. Yii has no list of routes: a
 * page is a method `action...` of a controller, and its address follows from the names of the module, the
 * controller and the method. The URL rules of the configuration give some of them another address.
 */

/** What answers: a method of the controller, a class of its own (`actions()`), or one that Yii brings along. */
export type YiiHandler = { kind: "method"; method: string } | { kind: "class"; cls: string } | { kind: "builtin"; name: string };

export interface YiiAction {
  /** As Yii names it: `admin/order/view`. */
  route: string;
  controller: PhpClass;
  handler: YiiHandler;
  methods: string[];
  /** The modules that it lives in, the outermost first. */
  modules: PhpClass[];
  /** Parameters that the address has to have. */
  needs: string[];
}

/** One way to reach an action. */
export interface YiiAddress {
  template: string;
  rest?: "some" | "any";
  action: YiiAction;
  /** By the names alone, without a URL rule. */
  plain: boolean;
  /** Segments that only take digits. */
  digits: number[];
  /** Yii takes the first rule of a list that fits. */
  order: number;
  root: string;
  /** It is there for sure, and fits for sure. Only such an address makes an exception for another. */
  sure: boolean;
  needs: string[];
}

export interface YiiApp {
  actions: YiiAction[];
  addresses: YiiAddress[];
  /** Pages have an address of their own, and not only `index.php?r=`. */
  pretty: boolean;
  /** Only the addresses in the URL rules exist. */
  strict: boolean;
  /** The name of that parameter. */
  param: string;
  /** Components by name, as in `Yii::$app->orders`, with their classes. */
  components: Map<string, string[]>;
  /** Classes of the account that is signed in. */
  identities: string[];
  /** What runs on every request: classes by name, with the methods that do, and functions in the configuration. */
  always: { file: PhpFile; cls?: string; code?: Masked }[];
  /** What the configuration attaches to the whole application or to a module with `as ...`, as it is written (yii-gap.ts). */
  filters: { value: Masked; file: PhpFile }[];
  /** Modules whose code is in an installed package. */
  packages: string[];
  /** The folders that hold an application. */
  apps: string[];
  missed: string[];
}

const EVERY = ["GET", "POST"];
const CONSOLE = /(?:^|\/)(?:console|commands|tests?|codeception|environments)(?:\/|\.php$|-)/i;
/** What is in an installed package and adds no page that matters here. */
const YII_OWN = /^yii\\/i;

/** `OrderItem` as Yii writes it in an address: `order-item`. */
export const idOf = (name: string): string => name.replace(/(?!^)([A-Z])/g, "-$1").toLowerCase();

interface Item {
  key: string | null;
  value: Masked;
  file: PhpFile;
}

/** The items of an array as a configuration writes it: in place, from another file, merged, or in a variable. */
export function arrayOf(index: PhpIndex, value: Masked, file: PhpFile, depth = 0): Item[] {
  if (depth > 8) return [];
  const again = (one: Masked, from = file) => arrayOf(index, one, from, depth + 1);
  const at = value.code.search(/\S/);
  if (at < 0) return [];
  const here = cut(value, at, value.code.length);
  const items = itemsOf(here);
  if (items) {
    const end = closing(here.code, here.code.search(/[[(]/));
    const more = /^\s*\+/.exec(here.code.slice(end));
    return [
      ...items.flatMap((one): Item[] => {
        const spread = one.key === null ? /^\s*\.\.\./.exec(one.value.code) : null;
        return spread ? again(cut(one.value, spread[0].length, one.value.code.length)) : [{ key: literal(one.key), value: one.value, file }];
      }),
      ...(more ? again(cut(here, end + more[0].length, here.code.length)) : []),
    ];
  }
  const merge = /^(?:\\?[\w\\]*ArrayHelper\s*::\s*merge|\\?array_(?:merge|replace)(?:_recursive)?)\s*\(/.exec(here.code);
  if (merge) return argsOf(cut(here, merge[0].length, closing(here.code, merge[0].length - 1) - 1)).flatMap((one) => again(one));
  const include = /^(?:require|include)(?:_once)?\b[^;,]*/.exec(here.code);
  if (include) {
    const said = here.text.slice(0, include[0].length);
    const name = /['"]([^'"]+\.php)['"]/.exec(said)?.[1];
    if (!name) return [];
    const up = "../".repeat(said.match(/\bdirname\s*\(/g)?.length ?? 0);
    const other = index.files.get(path.posix.join(path.posix.dirname(file.path), up, name.replace(/^\/+/, "")));
    return other ? again(returned(other), other) : [];
  }
  const name = /^\$(\w+)/.exec(here.code)?.[1];
  if (name) {
    const given = new RegExp(String.raw`\$${name}\s*=(?!=)`).exec(file.masked.code);
    return given ? again(cut(file.masked, given.index + given[0].length, file.masked.code.length)) : [];
  }
  return [];
}

/** What a file gives back, as a configuration file does. */
function returned(file: PhpFile): Masked {
  const { code } = file.masked;
  let depth = 0;
  for (let i = 0; i < code.length; i++) {
    const c = code[i] ?? "";
    if ("({[".includes(c)) depth++;
    else if (")}]".includes(c)) depth--;
    // Not one in a function that stands in the configuration.
    else if (c === "r" && depth === 0 && code.startsWith("return", i) && !/\w/.test(code[i + 6] ?? "") && !/[\w$>]/.test(code[i - 1] ?? "")) return cut(file.masked, i + 6, code.length);
  }
  return { code: "", text: "" };
}

/** The class that a piece of configuration names: by itself, as `class`, or as what a function makes. */
export function classIn(index: PhpIndex, value: Masked, file: PhpFile, depth = 0): string | null {
  const named = /^\s*([\w\\]+)\s*::\s*class\b/.exec(value.code)?.[1];
  if (named) return fullName(file, named);
  const said = literal(value);
  if (said !== null) return /^\\?\w+(?:\\\w+)+$/.test(said) ? said.replace(/^\\/, "") : null;
  const given = depth === 0 && itemsOf(value) ? arrayOf(index, value, file).find((one) => one.key === "class" || one.key === "__class") : undefined;
  if (given) return classIn(index, given.value, given.file, 1);
  const made = /^\s*(?:static\s+)?(?:function|fn)\b[\s\S]*?\bnew\s+([\w\\]+)/.exec(value.code)?.[1];
  return made ? fullName(file, made) : null;
}

/** A property of a class that is written out, its own or from what it extends. */
export function propertyOf(index: PhpIndex, one: PhpClass, name: string): string | null {
  for (const each of index.family(one)) {
    const said = new RegExp(String.raw`(?:public|protected|\$this\s*->)\s*(?:static\s+)?(?:\??\w+\s+)?\$?${name}\s*=\s*['"]([^'"]*)['"]`).exec(each.body.text)?.[1];
    if (said !== undefined) return said.replace(/\\\\/g, "\\");
  }
  return null;
}

const isAbstract = (one: PhpClass) => new RegExp(String.raw`\babstract\s+(?:readonly\s+)?class\s+${one.name.split("\\").at(-1)}\b`).test(one.file.masked.code);
const spaceOf = (name: string) => name.split("\\").slice(0, -1).join("\\");

/** Where an array that holds this place begins. */
function arrayAround(piece: Masked, at: number): Masked | null {
  let depth = 0;
  for (let i = at; i >= 0; i--) {
    const c = piece.code[i] ?? "";
    if (")]}".includes(c)) depth++;
    else if ("([{".includes(c) && depth-- === 0) return c === "{" ? null : cut(piece, c === "(" ? i - (/array\s*$/.exec(piece.code.slice(0, i))?.[0].length ?? 0) : i, piece.code.length);
  }
  return null;
}

/** Methods by action that a controller itself refuses others for. `*` stands for the actions that are not named. */
function verbsOf(index: PhpIndex, one: PhpClass): Map<string, string[]> {
  const found = new Map<string, string[]>();
  const put = (items: Item[]) => {
    for (const { key, value, file } of items) {
      const list = itemsOf(value) ? arrayOf(index, value, file).map((each) => literal(each.value)) : [];
      if (key !== null && !found.has(key) && list.length > 0 && list.every((verb) => verb !== null)) found.set(key, list.map((verb) => verb.toUpperCase()));
    }
  };
  const above = (owner: PhpClass, name: string) => index.method(index.find(owner.parent), name);
  let isParents = true;
  for (let at = index.method(one, "behaviors"); at; at = above(at.owner, "behaviors")) {
    const body = withoutClosures(at.method.body ?? { code: "", text: "" });
    // A filter that is taken away, or set under a condition, is not counted on.
    if (/\bunset\s*\(/.test(body.code)) return new Map();
    const filter = /\bVerbFilter\b/.exec(body.text);
    if (filter) {
      const before = body.code.slice(0, filter.index);
      const around = before.split("{").length - before.split("}").length === 1 ? arrayAround(body, filter.index) : null;
      for (const item of around ? arrayOf(index, around, at.owner.file) : []) if (item.key === "actions") put(arrayOf(index, item.value, item.file));
      return found;
    }
    if (!/\bparent\s*::\s*behaviors\b/.test(body.code)) {
      isParents = false;
      break;
    }
  }
  if (!isParents || !index.ancestors(one).some((name) => /^yii\\rest\\/i.test(name))) return found;
  // A REST controller has the filter from Yii, and says its methods in `verbs()`.
  for (let at = index.method(one, "verbs"); at; at = above(at.owner, "verbs")) {
    const body = at.method.body ?? { code: "", text: "" };
    if (/\b(?:unset|if)\s*\(/.test(body.code)) return new Map();
    for (const match of body.code.matchAll(/\$\w+\s*\[\s*['"]/g)) {
      const item = /^\$\w+\s*\[\s*['"]([\w-]+)['"]\s*\]\s*=/.exec(body.text.slice(match.index));
      if (item) put([{ key: item[1] ?? "", value: cut(body, match.index + item[0].length, body.code.length), file: at.owner.file }]);
    }
    const back = /\breturn\b/.exec(body.code);
    if (back) put(arrayOf(index, cut(body, back.index + 6, body.code.length), at.owner.file));
    if (!/\bparent\s*::\s*verbs\b/.test(body.code)) return found;
  }
  if (index.ancestors(one).some((name) => /^yii\\rest\\ActiveController$/i.test(name))) for (const [name, verbs] of Object.entries({ index: ["GET", "HEAD"], view: ["GET", "HEAD"], create: ["POST"], update: ["PUT", "PATCH"], delete: ["DELETE"] })) if (!found.has(name)) found.set(name, verbs);
  return found;
}

/** The actions of a controller, without where it lives. */
function actionsOf(index: PhpIndex, one: PhpClass): { id: string; handler: YiiHandler; methods: string[]; needs: string[] }[] {
  const found = new Map<string, { id: string; handler: YiiHandler; needs: string[] }>();
  const names = index.ancestors(one);
  for (const each of index.family(one)) {
    for (const method of each.methods.values()) {
      const name = /^action([A-Z0-9_]\w*)$/.exec(method.name)?.[1];
      if (!name || !method.body || found.has(idOf(name))) continue;
      // What has a class is made by Yii and not taken from the address.
      const needs = argsOf(method.params).flatMap(({ code }) => /^\s*(?:(?:int|string|float|bool|array|mixed)\s+)?\$(\w+)\s*$/.exec(code)?.[1] ?? []);
      found.set(idOf(name), { id: idOf(name), handler: { kind: "method", method: method.name }, needs });
    }
    const listed = each.methods.get("actions")?.body;
    if (!listed) continue;
    for (const match of listed.code.matchAll(/(?:\breturn\b|=|,|\()\s*(?=\[|array\s*\()/g)) {
      for (const { key, value, file } of arrayOf(index, cut(listed, match.index + match[0].length, listed.code.length), each.file)) {
        const cls = key === null || key === "class" ? null : classIn(index, value, file);
        if (cls && key !== null && /^[a-z0-9][\w-]*$/.test(key) && !found.has(key)) found.set(key, { id: key, handler: { kind: "class", cls }, needs: [] });
      }
    }
  }
  // What `yii\rest\ActiveController` brings is there only while every `actions()` on the way hands on what its parent
  // gave, and without the ones that are taken out by name.
  const bodies = [...index.family(one)].flatMap((each) => each.methods.get("actions")?.body ?? []);
  const written = bodies.map((body) => body.code);
  const replaced = written.some((code) => !/\bparent\s*::\s*actions\b/.test(code));
  const taken = new Set(bodies.map((body) => body.text).flatMap((code) => [...code.matchAll(/\bunset\s*\(([^;]*)\)\s*;/g)].flatMap((match) => [...(match[1] ?? "").matchAll(/\[\s*['"]([\w-]+)['"]\s*\]/g)].map((name) => name[1] ?? ""))));
  if (!replaced && names.some((name) => /^yii\\rest\\ActiveController$/i.test(name))) for (const id of ["index", "view", "create", "update", "delete"]) if (!found.has(id) && !taken.has(id)) found.set(id, { id, handler: { kind: "builtin", name: id }, needs: /^(?:index|create)$/.test(id) ? [] : ["id"] });
  const verbs = verbsOf(index, one);
  return [...found.values()].map((each) => {
    const only = verbs.get(each.id) ?? verbs.get("*");
    return { ...each, methods: only === undefined ? EVERY : [...new Set(only.map((verb) => (verb === "HEAD" ? "GET" : verb)))] };
  });
}

interface Rule {
  pattern: string;
  route: string;
  suffix: string | null;
  defaults: string[];
  sure: boolean;
}

const VERB = String.raw`(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)`;
const plural = (word: string) => (/(?:s|x|z|ch|sh)$/.test(word) ? `${word}es` : /[^aeiou]y$/.test(word) ? `${word.slice(0, -1)}ies` : /person$/.test(word) ? word.replace(/person$/, "people") : /child$/.test(word) ? `${word}ren` : `${word}s`);

/** The URL rules of a list that answer a GET, in their order. */
function rulesIn(index: PhpIndex, items: Item[], missed: string[], group: { prefix: string; route: string } = { prefix: "", route: "" }, depth = 0): Rule[] {
  const joined = (...parts: string[]) => parts.map((one) => one.replace(/^\/+|\/+$/g, "")).filter(Boolean).join("/");
  const add = (said: string, route: string, more: { suffix?: string | null; defaults?: string[]; verbs?: string[] } = {}): Rule[] => {
    const verb = new RegExp(String.raw`^((?:${VERB},)*${VERB})(?:\s+(.*))?$`).exec(said);
    const verbs = verb ? (verb[1] ?? "").split(",") : (more.verbs ?? []);
    if (verbs.length > 0 && !verbs.some((one) => /^(?:GET|HEAD)$/i.test(one))) return [];
    const whole = verb ? (verb[2] ?? "") : said;
    const pattern = whole.replace(/^(?:\w+:)?\/\/[^/]+/, "");
    return [{ pattern: joined(group.prefix, pattern), route: joined(group.route, route), suffix: more.suffix ?? null, defaults: more.defaults ?? [], sure: pattern === whole }];
  };
  return items.flatMap((item): Rule[] => {
    const { key, value, file } = item;
    const plain = literal(value);
    if (key !== null && plain !== null) return add(key, plain);
    const set = itemsOf(value) ? arrayOf(index, value, file) : [];
    const get = (name: string) => set.find((one) => one.key === name);
    const text = (name: string) => literal(get(name)?.value);
    const list = (name: string) => {
      const one = get(name);
      const said = one && itemsOf(one.value) ? arrayOf(index, one.value, one.file) : one ? [one] : [];
      return said.flatMap((each) => literal(each.value) ?? []);
    };
    const cls = get("class") ? classIn(index, value, file) : null;
    const missing = () => {
      missed.push(`a URL rule${cls ? ` of ${cls}` : ""} in ${file.path}`);
      return [];
    };
    if (set.length === 0) return missing();
    if (cls && /^yii\\web\\GroupUrlRule$/i.test(cls)) {
      const rules = get("rules");
      const prefix = joined(text("prefix") ?? "");
      return rules && depth < 5 ? rulesIn(index, arrayOf(index, rules.value, rules.file), missed, { prefix: joined(group.prefix, prefix), route: joined(group.route, text("routePrefix") ?? prefix) }, depth + 1) : missing();
    }
    if (cls && /^yii\\rest\\UrlRule$/i.test(cls)) {
      const given = get("controller");
      const controllers = given ? (itemsOf(given.value) ? arrayOf(index, given.value, given.file) : [{ ...given, key: null }]) : [];
      const own = (name: string): [string, string][] => {
        const one = get(name);
        return one ? arrayOf(index, one.value, one.file).flatMap((each): [string, string][] => {
          const said = literal(each.value);
          return each.key !== null && said !== null ? [[each.key, said]] : [];
        }) : [];
      };
      const patterns = [...own("extraPatterns"), ...(get("patterns") ? own("patterns") : ([["GET,HEAD {id}", "view"], ["GET,HEAD", "index"]] as [string, string][]))];
      const tokens = [...own("tokens"), ...own("extraTokens"), ["{id}", "<id:\\d[\\d,]*>"]];
      const [only, except] = [list("only"), list("except")];
      const isPlural = !/^\s*false\b/i.test(get("pluralize")?.value.code ?? "");
      const found = controllers.flatMap((one) => {
        const controller = literal(one.value);
        if (controller === null) return [];
        const name = one.key ?? (isPlural ? controller.replace(/[^/]+$/, plural) : controller);
        return patterns.flatMap(([pattern, action]) => {
          if ((only.length > 0 && !only.includes(action)) || except.includes(action)) return [];
          const verb = new RegExp(String.raw`^((?:${VERB},)*${VERB})\s*`).exec(pattern)?.[0] ?? "";
          const rest = tokens.reduce((left, [token = "", by = ""]) => left.replaceAll(token, by), pattern.slice(verb.length));
          return add(`${verb.trim()}${verb ? " " : ""}${joined(text("prefix") ?? "", name, rest)}`, `${controller}/${action}`, { suffix: text("suffix") });
        });
      });
      return found.length > 0 || controllers.some((one) => literal(one.value) !== null) ? found : missing();
    }
    const [pattern, route] = [text("pattern"), text("route")];
    if (pattern === null || route === null) return missing();
    const defaults = get("defaults");
    const rules = add(pattern, route, { suffix: text("suffix"), verbs: list("verb"), defaults: defaults ? arrayOf(index, defaults.value, defaults.file).flatMap((one) => one.key ?? []) : [] });
    // A class of the app's own can refuse what its pattern fits.
    return cls && !YII_OWN.test(cls) ? rules.map((one) => ({ ...one, sure: false })) : rules;
  });
}

/** A value against the pattern of a parameter. What could take long to try, or is no pattern here, counts as fitting. */
function fits(pattern: string, value: string): boolean {
  if (pattern.length > 200 || /[+*}]\)?[+*{]/.test(pattern)) return true;
  try {
    return new RegExp(`^(?:${pattern})$`, "u").test(value);
  } catch {
    return true;
  }
}

/** How many addresses one rule is spelled out into for the words that its parameters take. */
const SPELLED_OUT = 12;

/** The addresses that a rule gives to the actions of the app. */
function addressesOf(rule: Rule, known: Map<string, YiiAction>, suffix: string, order: number, root: string): YiiAddress[] {
  const params = new Map([...rule.pattern.matchAll(/<([\w.-]+):?([^>]+)?>/g)].map((match) => [match[1] ?? "", match[2] ?? "[^\\/]+"]));
  const holes: string[] = [];
  const escaped = rule.route.split(/(<[\w.-]+>)/).map((part) => {
    const name = /^<([\w.-]+)>$/.exec(part)?.[1];
    if (name === undefined) return part.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    holes.push(name);
    return "([a-z0-9_\\-/]+)";
  });
  const want = new RegExp(`^${escaped.join("")}$`);
  return [...known].flatMap(([route, action]) => {
    const match = holes.length === 0 ? (route === rule.route ? [] : null) : want.exec(route)?.slice(1);
    if (!match) return [];
    const values = new Map(holes.map((name, i) => [name, match[i] ?? ""]));
    if ([...values].some(([name, value]) => params.has(name) && !fits(params.get(name) ?? "", value))) return [];
    const optional = [...params.keys()].filter((name) => rule.defaults.includes(name) && !values.has(name)).slice(0, 3);
    // `<controller:(reseller|merchant|partner)>/<action>`: a parameter that takes one of a few words is those addresses, and
    // not a place for any word. Left as a parameter, `/user/index` would be read as this rule's and its `user` as a record.
    let spelled: Map<string, string>[] = [values];
    for (const [name, pattern] of params) {
      const words = values.has(name) || optional.includes(name) ? null : (/^\(?(?:\?:)?([\w-]+(?:\|[\w-]+)*)\)?$/.exec(pattern)?.[1]?.split("|") ?? null);
      if (words && spelled.length * words.length <= SPELLED_OUT) spelled = spelled.flatMap((one) => words.map((word) => new Map([...one, [name, word]])));
    }
    return spelled.flatMap((values) => Array.from({ length: 2 ** optional.length }, (_, bits) => new Set(optional.filter((_name, i) => bits & (1 << i)))).map((left): YiiAddress => {
      // Between marks, so that a slash in a pattern does not part a segment.
      const marked = rule.pattern.replace(/<([\w.-]+):?([^>]+)?>/g, (_whole, name: string) => values.get(name) ?? (left.has(name) ? "" : `\u0001${name}\u0002`));
      const segments = marked.split("/").filter(Boolean);
      const out: string[] = [];
      const digits: number[] = [];
      const bound = [...params.keys()];
      let rest: "some" | "any" | undefined;
      for (const [i, segment] of segments.entries()) {
        const names = [...segment.matchAll(/\u0001([^\u0002]*)\u0002/g)].map((one) => one[1] ?? "");
        if (names.length === 0) out.push(segment);
        else {
          const by = params.get(names[0] ?? "") ?? "";
          out.push(`{${names.join("-")}}`);
          const wide = names.some((name) => {
            const pattern = params.get(name) ?? "";
            return pattern !== "[^\\/]+" && /\.(?:[*+{?])|\/|\\[SDW]|\[\^/.test(pattern.replace(/\[\^[^\]]*\/[^\]]*\]/g, ""));
          });
          if (wide) {
            rest = /\*$|\?$/.test(by) && i > 0 ? "any" : "some";
            break;
          }
          if (names.length === 1 && segment.startsWith("\u0001") && segment.endsWith("\u0002") && /^(?:(?:\\d|\[0-9\]|\[1-9\]|\[\\d,\])(?:[+*?]|\{[\d,]+\})?)+$/.test(by)) digits.push(i);
        }
      }
      const end = rule.suffix ?? suffix;
      if (out.length > 0 && !out.at(-1)?.startsWith("{") && end !== "/") out.push(`${out.pop()}${end}`);
      return { template: `/${out.join("/")}`, ...(rest ? { rest } : {}), action, plain: false, digits, order, root, sure: rule.sure && !rest && left.size === 0 && digits.length === 0 && !out.some((one) => one.startsWith("{")), needs: action.needs.filter((name) => !bound.includes(name)) };
    }));
  });
}

export function yiiApp(index: PhpIndex): YiiApp {
  const missed: string[] = [];
  const configs = [...index.files.values()].filter((file) => file.classes.length === 0 && !CONSOLE.test(file.path) && /['"](?:components|modules|controllerNamespace|controllerMap|bootstrap|defaultRoute)['"]\s*(?:=>|\])/.test(file.masked.text)).map((file) => ({ file, items: arrayOf(index, returned(file), file) }));
  const set = (items: Item[], key: string) => items.filter((one) => one.key === key);
  const inside = (items: Item[], key: string) => set(items, key).flatMap((one) => arrayOf(index, one.value, one.file));
  const said = (key: string) => configs.flatMap(({ items }) => set(items, key).flatMap((one) => literal(one.value) ?? []));

  // ---------------------------------------------------------------- modules
  interface Home {
    prefix: string;
    modules: PhpClass[];
  }
  const homes = new Map<PhpClass, Home[]>();
  const spaces: { space: string; home: Home; from: Item[]; module: PhpClass | null }[] = [];
  const packages = new Set<string>();
  const modulesOf = (one: PhpClass): Item[] =>
    [...index.family(one)].flatMap((each) => [...each.body.code.matchAll(/(?:\$this\s*->\s*modules|\$modules)\s*=(?!=)|\bsetModules\s*\(/g)].flatMap((match) => arrayOf(index, cut(each.body, match.index + match[0].length, each.body.code.length), each.file)));
  const walk = (items: Item[], home: Home): void => {
    for (const { key, value, file } of items) {
      const cls = classIn(index, value, file);
      if (key === null || !cls) continue;
      const one = index.classes.get(cls.toLowerCase());
      if (!one) {
        packages.add(`${key} (${cls})`);
        continue;
      }
      if (home.modules.includes(one) || home.modules.length > 5) continue;
      const own: Home = { prefix: `${home.prefix}${key}/`, modules: [...home.modules, one] };
      homes.set(one, [...(homes.get(one) ?? []), own]);
      const given = itemsOf(value) ? arrayOf(index, value, file) : [];
      const named = set(given, "controllerNamespace").flatMap((each) => literal(each.value) ?? []);
      spaces.push({ space: named[0] ?? propertyOf(index, one, "controllerNamespace") ?? `${spaceOf(one.name)}\\controllers`, home: own, from: given, module: one });
      walk([...inside(given, "modules"), ...modulesOf(one)], own);
    }
  };
  const top: Home = { prefix: "", modules: [] };
  for (const { file, items } of configs) {
    walk(inside(items, "modules"), top);
    // `$config['modules']['gii'] = [...]`, as the app template has it.
    for (const match of file.masked.text.matchAll(/\$\w+\s*\[\s*['"]modules['"]\s*\]\s*\[\s*['"]([\w-]+)['"]\s*\]\s*=(?!=)/g)) walk([{ key: match[1] ?? "", value: cut(file.masked, match.index + match[0].length, file.masked.code.length), file }], top);
  }
  // A module can bring its own description, with its name and its class.
  for (const file of index.files.values()) {
    if (file.classes.length > 0 || !/['"]id['"]\s*=>/.test(file.masked.text)) continue;
    const items = arrayOf(index, returned(file), file);
    const [id, cls] = [literal(set(items, "id")[0]?.value), set(items, "class")[0]];
    const one = cls ? index.classes.get((classIn(index, cls.value, cls.file) ?? "").toLowerCase()) : undefined;
    if (id && cls && one && !homes.has(one) && index.ancestors(one).some((name) => /^yii\\base\\Module$/i.test(name))) walk([{ key: id, value: cls.value, file }], top);
  }
  // A module that no configuration was seen to give a name: its pages are known, and the start of their address is not.
  for (const one of index.classes.values()) {
    if (homes.has(one) || isAbstract(one) || CONSOLE.test(one.file.path) || !index.ancestors(one).some((name) => /^yii\\base\\Module$/i.test(name))) continue;
    const own: Home = { prefix: "{module}/", modules: [one] };
    if (![...index.classes.values()].some((other) => other.parent?.toLowerCase() === one.name.toLowerCase())) missed.push(`the module ${one.name}, whose name in an address was not found`);
    homes.set(one, [own]);
    spaces.push({ space: propertyOf(index, one, "controllerNamespace") ?? `${spaceOf(one.name)}\\controllers`, home: own, from: [], module: one });
  }

  // ---------------------------------------------------------------- controllers
  const isWeb = (one: PhpClass) => {
    const names = index.ancestors(one);
    return names.length > 0 && !names.some((name) => /^yii\\console\\/i.test(name)) && !/(?:^|\\)(?:console|commands)\\/i.test(one.name) && !/(?:^|\/)tests?\//i.test(one.file.path);
  };
  const controllers = [...index.classes.values()].filter((one) => one.kind === "class" && /Controller$/.test(one.name) && !isAbstract(one) && isWeb(one));
  const ofModules = spaces.map(({ space }) => space.toLowerCase());
  for (const space of said("controllerNamespace")) spaces.push({ space, home: top, from: [], module: null });
  for (const one of controllers) {
    const space = /^(?:.+\\)?controllers(?=\\)/i.exec(one.name)?.[0];
    if (space && !ofModules.some((other) => `${space.toLowerCase()}\\`.startsWith(`${other}\\`)) && !spaces.some((other) => other.space.toLowerCase() === space.toLowerCase())) spaces.push({ space, home: top, from: [], module: null });
  }
  const actions: YiiAction[] = [];
  /** What an address without its last parts stands for. */
  const known = new Map<string, YiiAction>();
  const placed = new Set<PhpClass>();
  const place = (one: PhpClass, id: string, home: Home) => {
    placed.add(one);
    const usual = propertyOf(index, one, "defaultAction") ?? "index";
    for (const each of actionsOf(index, one)) {
      const route = `${home.prefix}${id}/${each.id}`;
      const action: YiiAction = { route, controller: one, handler: each.handler, methods: each.methods, modules: home.modules, needs: each.needs };
      actions.push(action);
      if (!action.methods.includes("GET")) continue;
      if (each.id === usual) aliases.push([`${home.prefix}${id}`, action]);
    }
  };
  const aliases: [string, YiiAction][] = [];
  for (const { space, home } of spaces) {
    for (const one of controllers) {
      if (!one.name.toLowerCase().startsWith(`${space.toLowerCase()}\\`)) continue;
      const parts = one.name.slice(space.length + 1).split("\\");
      const name = (parts.pop() ?? "").replace(/Controller$/, "");
      if (name) place(one, [...parts, idOf(name)].join("/"), home);
    }
  }
  const mapped = (items: Item[], home: Home) => {
    for (const { key, value, file } of items) {
      const one = index.classes.get((classIn(index, value, file) ?? "").toLowerCase());
      if (key !== null && one) place(one, key, home);
    }
  };
  for (const { items } of configs) mapped(inside(items, "controllerMap"), top);
  for (const { from, home, module } of spaces) {
    mapped(inside(from, "controllerMap"), home);
    for (const each of module ? index.family(module) : []) for (const match of each.body.code.matchAll(/\$(?:this\s*->\s*)?controllerMap\s*=(?!=)/g)) mapped(arrayOf(index, cut(each.body, match.index + match[0].length, each.body.code.length), each.file), home);
  }
  for (const one of controllers) if (!placed.has(one) && actionsOf(index, one).length > 0 && ![...index.classes.values()].some((other) => other.parent?.toLowerCase() === one.name.toLowerCase())) missed.push(`${one.name}, whose address was not found`);

  const start = (home: string, route: string) => {
    const whole = `${home}${route}`;
    const at = aliases.filter(([name]) => name === whole).map(([, action]) => action);
    return at.length > 0 ? at : actions.filter((one) => one.route === whole && one.methods.includes("GET"));
  };
  for (const { home, module, from } of spaces) if (module) for (const action of start(home.prefix, set(from, "defaultRoute").flatMap((one) => literal(one.value) ?? [])[0] ?? propertyOf(index, module, "defaultRoute") ?? "default")) aliases.push([home.prefix.slice(0, -1), action]);
  const homepage = [...new Set([...said("defaultRoute"), "site"])].flatMap((route) => start("", route));
  for (const action of homepage) aliases.push(["", action]);

  // ---------------------------------------------------------------- addresses
  const managers = configs.flatMap(({ items, file }) => inside(items, "components").filter((one) => one.key === "urlManager" || (one.key ?? "").startsWith("urlManager")).map((one) => ({ items: arrayOf(index, one.value, one.file), file })));
  const isOn = (value: Masked | undefined) => value !== undefined && !/^\s*(?:false|0)\s*$/i.test(value.code);
  const pretty = managers.some(({ items }) => set(items, "enablePrettyUrl").some((one) => isOn(one.value)));
  const strictly = managers.filter(({ items }) => set(items, "rules").length > 0);
  const strict = strictly.length > 0 && strictly.every(({ items }) => set(items, "enableStrictParsing").some((one) => /^\s*true\s*$/i.test(one.value.code)));
  const param = managers.flatMap(({ items }) => set(items, "routeParam").flatMap((one) => literal(one.value) ?? []))[0] ?? "r";
  const suffix = managers.flatMap(({ items }) => set(items, "suffix").flatMap((one) => literal(one.value) ?? []))[0] ?? "";

  const addresses: YiiAddress[] = [];
  const plainly = (route: string, action: YiiAction) => {
    const segments = route.split("/").filter(Boolean);
    addresses.push({ template: `/${segments.join("/")}`, action, plain: true, digits: [], order: Infinity, root: "", sure: !route.includes("{"), needs: action.needs });
  };
  const names = [...actions.map((one): [string, YiiAction] => [one.route, one]), ...aliases];
  for (const [route, action] of names) plainly(route, action);
  if (pretty) {
    if (suffix !== "" && suffix !== "/") for (const [route, action] of names) if (route) addresses.push({ template: `/${route}${suffix}`, action, plain: false, digits: [], order: Infinity, root: "", sure: true, needs: action.needs });
    // Two actions can have one name where the folder holds two applications.
    const apart = new Map<string, YiiAction>();
    const all: Map<string, YiiAction>[] = [known];
    for (const [route, action] of names) {
      if (!route || !action.methods.includes("GET")) continue;
      const into = all.find((one) => !one.has(route) || one.get(route) === action) ?? apart;
      if (!all.includes(into)) all.push(into);
      into.set(route, action);
    }
    const lists = managers.map(({ items, file }) => ({ items: inside(items, "rules"), root: file.path, unread: set(items, "rules").length > 0 && inside(items, "rules").length === 0 && !set(items, "rules").some((one) => /^\s*(?:\[\s*\]|array\s*\(\s*\))/.test(one.value.code)) }));
    for (const { unread, root } of lists) if (unread) missed.push(`the URL rules in ${root}`);
    for (const one of [...index.files.values()]) {
      for (const match of one.masked.code.matchAll(/->\s*addRules\s*\(/g)) {
        const from = match.index + match[0].length;
        lists.push({ items: arrayOf(index, argsOf(cut(one.masked, from, closing(one.masked.code, from - 1) - 1))[0] ?? { code: "", text: "" }, one), root: one.path, unread: false });
      }
    }
    for (const { items, root } of lists) {
      const before = missed.length;
      const rules = rulesIn(index, items, missed);
      for (const [order, rule] of rules.entries()) {
        const found = all.flatMap((one) => addressesOf(rule, one, suffix, order, root));
        // A rule that was not understood may come first and fit.
        addresses.push(...found.map((one) => ({ ...one, sure: one.sure && missed.length === before })));
        if (found.length === 0 && !rule.route.includes("<") && !actions.some((one) => one.route === rule.route) && ![...packages].some((one) => rule.route.startsWith(`${one.split(" ")[0]}/`))) missed.push(`the rule ${rule.pattern || "/"} to ${rule.route}, for which no action was found`);
      }
    }
  }

  // ---------------------------------------------------------------- what runs around every page
  const components = new Map<string, string[]>();
  const identities: string[] = [];
  const always: YiiApp["always"] = [];
  const filters: YiiApp["filters"] = [];
  for (const { from } of spaces) for (const one of from) if (one.key !== null && /^as\s/.test(one.key)) filters.push({ value: one.value, file: one.file });
  const common = configs.flatMap(({ items }) => inside(items, "components"));
  for (const { key, value, file } of [...common, ...spaces.flatMap(({ from }) => inside(from, "components"))]) {
    const cls = classIn(index, value, file);
    if (key !== null && cls) components.set(key, [...new Set([...(components.get(key) ?? []), cls])]);
    if (key !== null && itemsOf(value)) for (const one of arrayOf(index, value, file)) if (one.key === "identityClass") identities.push(...[classIn(index, one.value, one.file)].flatMap((each) => each ?? []));
  }
  for (const { items, file } of configs) {
    for (const one of inside(items, "bootstrap")) {
      const name = literal(one.value);
      const cls = classIn(index, one.value, one.file);
      if (cls) always.push({ file, cls });
      else if (name !== null) for (const each of components.get(name) ?? []) always.push({ file, cls: each });
    }
    for (const one of items) {
      if (one.key === null || !/^(?:on|as)\s/.test(one.key)) continue;
      if (one.key.startsWith("as ")) filters.push({ value: one.value, file: one.file });
      if (/^\s*(?:static\s+)?(?:function|fn)\b/.test(one.value.code)) always.push({ file: one.file, code: one.value });
      else if (one.key.startsWith("as ")) for (const cls of [classIn(index, one.value, one.file)]) if (cls) always.push({ file, cls });
      if (one.key.startsWith("on ") && itemsOf(one.value)) {
        const [first, second] = itemsOf(one.value) ?? [];
        const cls = first ? classIn(index, first.value, one.file) : null;
        const method = literal(second?.value);
        if (cls && method) always.push({ file, cls: `${cls}::${method}` });
      }
    }
  }
  const apps = [...new Set(actions.filter((one) => one.modules.length === 0).map((one) => /^(.*?)\/?controllers\//.exec(one.controller.file.path)?.[1] ?? ""))].sort();
  return { actions, addresses, pretty, strict, param, components, identities, always, filters, packages: [...packages].sort(), apps, missed: [...new Set(missed)] };
}
