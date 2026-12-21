import { fingerprint } from "./fingerprint";
import { fullName, itemsOf, literal, type PhpClass, type PhpFile, type PhpIndex } from "./php-source";
import { closing, cut, type Masked } from "./source-text";
import type { ObservationDraft } from "./types";
import { arrayOf, classIn, type YiiAction, type YiiApp } from "./yii-routes";

/**
 * A page of a Yii 2 app that no filter checks the caller for, in an app that does check the caller with
 * filters on other pages.
 *
 * Yii asks who the caller is in a filter that a controller, a module or the whole application names in
 * `behaviors()` or as `as access` in the configuration: `AccessControl` with its rules, or a way to sign
 * in for an API such as `HttpBearerAuth`. A filter can leave an action out by name (`only`, `except`,
 * `optional`), and a rule of `AccessControl` can let everybody in. This reads those filters for every
 * action, and reports an action that none of them stands before, when its own code asks nothing of the
 * caller either.
 *
 * It is the same comparison as the one for Laravel (laravel-gap.ts) and for a Next.js middleware
 * (middleware-gap.ts), with the same bounds: a check is known by its name, one step is followed into a
 * method that the action calls, and nothing is run or asked of the running target. Where a list of a
 * filter is not written out, the filter counts as standing before every action: the rule is silent
 * before it is wrong.
 */

export const YII_GAP_RULE = "routes:yii-action-without-access-check";
const TOOL = "routes";

/** An action as it is written, with what stands before it. */
export interface YiiGuarded {
  /** As Yii names it: `api/v1/account/view`. */
  route: string;
  /** As a person writes its address. */
  template: string;
  methods: string[];
  /** The file of its controller. */
  file: string;
  /** The modules it lives in, or "" for the application itself. */
  group: string;
  /** Filters that ask who the caller is and stand before this action, by name. */
  filters: string[];
  /** Such filters of its controller, its modules or the application that leave it out, in words. */
  left: string[];
  /** A rule says the action is for callers who are not signed in. */
  guests: boolean;
  /** What the address has to name. */
  needs: string[];
  /** An action that Yii brings along for a REST controller: `view`, `create`. */
  builtin: string | null;
  /** Null: what answers is not in the repository. */
  handler: {
    name: string;
    file: string;
    line: number;
    snippet: string;
    /** The code of the action, of the methods of its class that it calls, and of what runs before it. Comments and the insides of texts are spaces. */
    code: string;
    /** The code of the methods of other classes of the repository that it calls, and of the methods of the same class that those call, a few steps: a provider's class is where many apps prove a message. Not read by the comparison of filters. */
    beyond: string;
    /** All of that with the texts left in it: a proof is often known by the name of a field, `$post['signature']`. Only the comments are spaces. */
    said: string;
  } | null;
}

/** A filter that asks who the caller is, by the name of its class. */
const AUTH_CLASS = /^(?:AccessControl|CompositeAuth|AuthMethod|QueryParamAuth|\w+Auth|\w*(?:Access|Auth)(?:Filter|Behavior|Control|Rule))$/;
const FROM_YII = /^yii\\filters\\(?:AccessControl|auth\\\w+)$/i;
/** Code that asks who the caller is. */
export const YII_CHECK = /\buser\s*->\s*(?:isGuest\b|getIsGuest\s*\(|can\s*\(|identity\b|getIdentity\s*\(|id\b|getId\s*\(|loginRequired\s*\()|\b(?:Forbidden|Unauthorized)HttpException\b|\bcheckAccess\s*\(|\bfindIdentityByAccessToken\s*\(|->\s*can\s*\(|\bisGuest\b|\b(?:current|logged_?in|authenticated)_?user\b|\b(?:is|has)(?:Root|Super)?\w*(?:Admin|Role|Permission)\w*\s*\(/i;
/** And sends the caller away. */
const REFUSES = /\bthrow\b|->\s*redirect\s*\(|\bloginRequired\s*\(|\breturn\s+false\b|\bdenyAccess\s*\(/;
/**
 * Does code that runs before every action send away a caller who is not signed in? That it asks something of the
 * caller is not enough there: a base controller that stops banned addresses, or keeps a read-only administrator from
 * saving, names the user and throws, and lets a visitor through. It counts where the refusal follows a test that a
 * visitor fails: `isGuest` that is not turned round, `can()` that is, or a call that is known to refuse.
 */
export function refusesGuests(code: string): boolean {
  if (/\bloginRequired\s*\(|\bcheckAccess\s*\(/.test(code) && REFUSES.test(code)) return true;
  for (const match of code.matchAll(/\buser\s*->\s*(isGuest\b|getIsGuest\s*\(\s*\)|can\s*\(|identity\s*(?:===?\s*null|\)))/g)) {
    // The words of the test before it, back to where the test starts.
    const before = code.slice(Math.max(0, match.index - 80), match.index).split(/[(;{}]|&&|\|\||\band\b|\bor\b/).at(-1) ?? "";
    const turned = /!\s*[\\\w$:>\s-]*$/.test(before);
    const asked = match[1] ?? "";
    const fails = asked.startsWith("can") ? turned : asked.startsWith("identity") ? asked.includes("null") || turned : !turned;
    if (fails && REFUSES.test(code.slice(match.index, match.index + 400))) return true;
  }
  return false;
}
/** A message of another system carries its own proof. */
const SIGNED = /\b(?:hash_equals|hash_hmac|openssl_verify)\s*\(|\b(?:validateSignature|verifySignature|verifyHeader|constructEvent)\s*\(|\b(?:get|make|build|calc|calculate|compute|generate|create|check|expected)\w*(?:Signature|Hmac|Checksum)\w*\s*\(/i;
/** An address that was retired: all its code does is refuse. */
const ONLY_REFUSES = /^[\s{]*throw\b/;
/** Pages that are open on purpose. */
const OPEN = /(?:^|\/)(?:login|log-in|logout|log-out|signin|sign-in|signup|sign-up|register|error|captcha|auth|oauth|request-password-reset|reset-password|forgot-password|verify-email|resend-verification-email|webhooks?|callback|notify|ipn|health|healthz|ping|status|options|offline|maintenance)(?:\/|$)/i;
/** Of the pages that are open on purpose, those that another system calls. What proves its message is for notify-gap.ts to ask. */
export const YII_NOTIFIED = /(?:^|\/)(?:webhooks?|callback|notify|ipn)(?:\/|$)/i;
const WRITES = /->\s*(?:save|delete|update|insert|updateAttributes|updateAll|updateCounters|deleteAll|link|unlink|unlinkAll|execute|softDelete)\s*\(|::\s*(?:deleteAll|updateAll|updateAllCounters)\s*\(/;
/** Does the code of an action write something? A check that only reads does not ask for such an action. */
export const yiiWrites = (code: string): boolean => WRITES.test(code);
const READS = /::\s*(?:findOne|findAll|find|findBy\w+)\s*\(|->\s*findModel\s*\(/;
const CHANGING = ["POST", "PUT", "PATCH", "DELETE"];
const MOST_STEPS = 12;
const MOST_CLASSES = 8;
const MOST_BEYOND = 80_000;
const MOST_DEPTH = 4;
const MOST_READ = 24;

const short = (name: string) => name.split("\\").at(-1) ?? name;
const glob = (pattern: string, value: string) => new RegExp(`^${pattern.split("*").map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`).test(value);

interface Filter {
  name: string;
  /** `covered`, or how the action is left out. `guests`: a rule names callers who are not signed in. */
  stands: (id: string, route: string) => { covered: true } | { covered: false; how: string; guests: boolean };
}

/** The texts of a list that is written out. Null: it is not, so nothing is known of it. */
function listOf(index: PhpIndex, items: ReturnType<typeof arrayOf>, key: string): string[] | null {
  const found = items.find((one) => one.key === key);
  if (!found) return [];
  if (!itemsOf(found.value)) return null;
  const said = arrayOf(index, found.value, found.file).map((one) => literal(one.value));
  return said.every((one): one is string => one !== null) ? said : null;
}

/** Does a rule list of `AccessControl` let a caller in who is not signed in? Null: it cannot be told. */
function guestAllowed(index: PhpIndex, items: ReturnType<typeof arrayOf>, id: string): { allowed: boolean; named: boolean } | null {
  const rules = items.find((one) => one.key === "rules");
  if (!rules) return { allowed: false, named: false };
  if (!itemsOf(rules.value)) return null;
  for (const rule of arrayOf(index, rules.value, rules.file)) {
    if (!itemsOf(rule.value)) return null;
    const parts = arrayOf(index, rule.value, rule.file);
    const [actions, roles] = [listOf(index, parts, "actions"), listOf(index, parts, "roles")];
    if (actions === null || roles === null) return null;
    if (actions.length > 0 && !actions.includes(id)) continue;
    const has = (key: string) => parts.some((one) => one.key === key);
    if (has("controllers")) return null;
    // Without roles and permissions a rule is for everybody.
    const everybody = !has("roles") && !has("permissions");
    if (!everybody && !roles.includes("?")) continue;
    // What a function, an address or a method decides is not known here.
    if (has("matchCallback") || has("ips") || has("verbs")) return null;
    const allow = parts.find((one) => one.key === "allow");
    if (!allow) return { allowed: false, named: false };
    if (/^\s*true\s*$/i.test(allow.value.code)) return { allowed: true, named: roles.includes("?") && !roles.includes("@") };
    if (/^\s*false\s*$/i.test(allow.value.code)) return { allowed: false, named: false };
    return null;
  }
  return { allowed: false, named: false };
}

/** The array that this place stands in, with where it ends. */
function around(piece: Masked, at: number): { from: number; to: number } | null {
  let depth = 0;
  for (let i = at; i >= 0; i--) {
    const c = piece.code[i] ?? "";
    if (")]}".includes(c)) depth++;
    else if ("([{".includes(c) && depth-- === 0) {
      if (c === "{") return null;
      const word = c === "(" ? /array\s*$/.exec(piece.code.slice(0, i)) : null;
      if (c === "(" && !word) return null;
      const from = i - (word?.[0].length ?? 0);
      return { from, to: closing(piece.code, i) };
    }
  }
  return null;
}

export function isAuthFilter(index: PhpIndex, name: string): boolean {
  if (AUTH_CLASS.test(short(name)) || FROM_YII.test(name)) return true;
  const one = index.find(name);
  if (!one) return false;
  if (index.ancestors(one).some((each) => FROM_YII.test(each))) return true;
  const code = ["beforeAction", "authenticate"].map((method) => index.method(one, method)?.method.body?.code ?? "").join("\n");
  return YII_CHECK.test(code);
}

/** The filters that ask who the caller is, in a piece of `behaviors()` or of the configuration. */
function filtersIn(index: PhpIndex, piece: Masked, file: PhpFile): Filter[] {
  const mentions = [
    ...[...piece.code.matchAll(/([\w\\]+)\s*::\s*(?:class\b|className\s*\()/g)].map((match) => ({ at: match.index, name: fullName(file, match[1] ?? "") })),
    ...[...piece.text.matchAll(/['"]\\?(\w+(?:\\{1,2}\w+)+)['"]/g)].map((match) => ({ at: match.index, name: (match[1] ?? "").replace(/\\\\/g, "\\") })),
  ].sort((a, b) => a.at - b.at);
  // `$behaviors['authenticator']['except'] = [...]`, written apart from the filter. It counts for every filter here.
  const apart = new Map<string, string[] | null>();
  for (const match of piece.text.matchAll(/\]\s*\[\s*['"](only|except|optional)['"]\s*\]\s*=(?!=)/g)) {
    const value = cut(piece, match.index + match[0].length, piece.code.length);
    const said = itemsOf(value) ? arrayOf(index, value, file).map((one) => literal(one.value)) : null;
    apart.set(match[1] ?? "", said && said.every((one): one is string => one !== null) ? said : null);
  }
  const out: Filter[] = [];
  let skip = -1;
  for (const { at, name } of mentions) {
    if (at < skip || !isAuthFilter(index, name)) continue;
    const range = around(piece, at);
    const items = range ? arrayOf(index, cut(piece, range.from, range.to), file) : [];
    // `X::className()` is how older code writes `X::class`.
    const classOf = (one: (typeof items)[number]) => classIn(index, one.value, one.file) ?? [/^\s*([\w\\]+)\s*::\s*className\s*\(/.exec(one.value.code)?.[1]].flatMap((said) => (said ? [fullName(one.file, said)] : []))[0] ?? "";
    const own = items.some((one) => (one.key === "class" || one.key === "__class") && classOf(one).toLowerCase() === name.toLowerCase());
    const settings = own ? items : [];
    if (own && range) skip = range.to;
    const lists = Object.fromEntries(["only", "except", "optional"].map((key) => [key, apart.has(key) ? apart.get(key) ?? null : listOf(index, settings, key)])) as Record<"only" | "except" | "optional", string[] | null>;
    const isAccess = short(name) === "AccessControl" || [...index.family(index.find(name))].some((one) => /(?:^|\\)AccessControl$/.test(one.parent ?? ""));
    out.push({
      name: short(name),
      stands: (id, route) => {
        const parts = route.split("/");
        const keys = [id, ...parts.map((_part, i) => parts.slice(i).join("/"))];
        const named = (list: string[]) => list.some((pattern) => keys.some((key) => glob(pattern.replace(/^\/+/, ""), key)));
        const out = (how: string, guests = false) => ({ covered: false as const, how: `${short(name)} ${how}`, guests });
        // A list that is not written out: nothing is known, and nothing is said.
        if (lists.only === null || lists.except === null || lists.optional === null) return { covered: true };
        if (lists.only.length > 0 && !named(lists.only)) return out("does not name it in `only`");
        if (named(lists.except)) return out("names it in `except`");
        if (named(lists.optional)) return out("names it in `optional`");
        if (!isAccess) return { covered: true };
        const guest = guestAllowed(index, settings, id);
        if (guest === null || !guest.allowed) return { covered: true };
        return out(guest.named ? "has a rule that lets in callers who are not signed in" : "has a rule that lets everybody in", guest.named);
      },
    });
  }
  return out;
}

/**
 * Every action of a Yii app with the filters that stand before it. `texts`: the files as they are
 * written, for the lines of the evidence. `shown`: how a person writes the address of an action.
 */
export function yiiGuarded(index: PhpIndex, app: YiiApp, texts: Map<string, string>, shown: (action: YiiAction) => string): YiiGuarded[] {
  const lineAt = (text: string, at: number) => text.slice(0, Math.max(0, at)).split("\n").length;
  const known = new Map<PhpClass, Filter[]>();
  /** The filters of a controller or a module: its own `behaviors()`, and those of what it extends where it asks for them. */
  const filtersOf = (one: PhpClass): Filter[] => {
    const had = known.get(one);
    if (had) return had;
    const out: Filter[] = [];
    for (let at = index.method(one, "behaviors"), depth = 0; at && depth < 8; depth++) {
      const body = at.method.body ?? { code: "", text: "" };
      out.push(...filtersIn(index, body, at.owner.file));
      if (!/\bparent\s*::\s*behaviors\b/.test(body.code)) break;
      at = index.method(index.find(at.owner.parent), "behaviors");
    }
    // A check that the class writes out itself, before every action.
    const before = ["beforeAction", "init"].map((name) => index.method(one, name)?.method.body?.code ?? "").join("\n");
    if (refusesGuests(before)) out.push({ name: `beforeAction of ${short(one.name)}`, stands: () => ({ covered: true }) });
    known.set(one, out);
    return out;
  };
  const everywhere: Filter[] = [
    ...app.filters.flatMap(({ value, file }) => filtersIn(index, { code: `[${value.code}]`, text: `[${value.text}]` }, file)),
    ...app.always.flatMap(({ code }): Filter[] => (code && refusesGuests(code.code) ? [{ name: "a function of the configuration", stands: () => ({ covered: true }) }] : [])),
  ];

  return app.actions.map((action): YiiGuarded => {
    const { controller, handler } = action;
    const id = action.route.split("/").at(-1) ?? "";
    const judged = [...filtersOf(controller), ...action.modules.flatMap(filtersOf), ...everywhere].map((one) => ({ name: one.name, ...one.stands(id, action.route) }));
    const family = [...index.family(controller)];
    // What runs before every action is a check of this one only where it sends a visitor away.
    const ran = ["beforeAction", "init", "__construct"].map((name) => index.method(controller, name)?.method.body?.code ?? "").join("\n");
    const beforeIt = refusesGuests(ran) ? ran : "";
    const none: Masked = { code: "", text: "" };
    const bodyOf = (one: PhpClass | undefined, name: string): Masked => (one ? (index.method(one, name)?.method.body ?? none) : none);
    const calledIn = (code: string) => [...new Set([...code.matchAll(/(?:\$this\s*->|\b(?:self|static)\s*::)\s*(\w+)\s*\(/g)].map((match) => match[1] ?? ""))].slice(0, MOST_STEPS);
    /** Into the classes that the code names, `Provider::handleIpn($raw)`, and there on into the methods of the same class. */
    const beyondOf = (file: PhpFile, code: string): Masked[] => {
      const said = [...code.matchAll(/\bnew\s+([\w\\]+)|([\w\\]+)\s*::\s*\w+\s*\(/g)].map((match) => match[1] ?? match[2] ?? "").filter((name) => !/^(?:self|static|parent|Yii)$/i.test(name));
      const classes = [...new Set(said)].slice(0, MOST_CLASSES).flatMap((name) => index.find(fullName(file, name)) ?? []).filter((one) => !family.includes(one));
      const names = [...new Set([...code.matchAll(/(?:->|::)\s*(\w+)\s*\(/g)].map((match) => match[1] ?? ""))].slice(0, MOST_STEPS);
      return classes.flatMap((one) => {
        // From the methods that are called, on through the methods of the same class that those call, a few steps deep.
        const read = new Map<string, Masked>();
        let next = names;
        for (let depth = 0; depth < MOST_DEPTH && next.length > 0; depth++) {
          const entered = next.filter((name) => !read.has(name)).flatMap((name) => { const body = bodyOf(one, name); return body.code === "" ? [] : [[name, body] as const]; });
          for (const [name, body] of entered) if (read.size < MOST_READ) read.set(name, body);
          next = entered.flatMap(([, body]) => calledIn(body.code));
        }
        return [...read.values()];
      });
    };
    const where = (file: PhpFile, at: number, name: string, read: Masked[]): YiiGuarded["handler"] => {
      if (!texts.has(file.path)) return null;
      const line = lineAt(file.masked.code, at);
      const code = read.map((one) => one.code).join("\n");
      const beyond = beyondOf(file, code);
      const cut = (parts: string[]) => parts.filter(Boolean).join("\n").slice(0, MOST_BEYOND);
      return { name, file: file.path, line, snippet: (texts.get(file.path) ?? "").split(/\r?\n/).slice(line - 1, line + 7).join("\n"), code: `${code}\n${beforeIt}`, beyond: cut(beyond.map((one) => one.code)), said: cut([...read, ...beyond].map((one) => one.text)) };
    };
    const classAt = (one: PhpClass) => new RegExp(String.raw`\bclass\s+${short(one.name)}\b`).exec(one.file.masked.code)?.index ?? 0;
    let written: YiiGuarded["handler"] = null;
    if (handler.kind === "method") {
      const owner = family.find((each) => each.methods.get(handler.method.toLowerCase())?.body);
      const body = owner?.methods.get(handler.method.toLowerCase())?.body;
      if (owner && body) {
        // One step into the methods of the class that the action calls: `findModel()` is where many apps ask whose a record is.
        const called = [...new Set([...body.code.matchAll(/(?:\$this\s*->|\b(?:self|static)\s*::)\s*(\w+)\s*\(/g)].map((match) => match[1] ?? ""))].slice(0, MOST_STEPS);
        const steps = called.map((name) => bodyOf(controller, name));
        const at = new RegExp(String.raw`\bfunction\s+${handler.method}\s*\(`, "i").exec(owner.file.masked.code)?.index ?? 0;
        written = where(owner.file, at, `${controller.name}::${handler.method}`, [body, ...steps]);
      }
    } else if (handler.kind === "class") {
      const one = index.find(handler.cls);
      if (one) written = where(one.file, classAt(one), one.name, ["init", "beforeRun", "run"].map((name) => bodyOf(one, name)));
    } else {
      written = where(controller.file, classAt(controller), `${controller.name} (${handler.name}, which yii\\rest\\ActiveController brings along)`, [bodyOf(controller, "checkAccess")]);
    }
    return {
      route: action.route,
      template: shown(action),
      methods: action.methods,
      file: controller.file.path,
      group: action.modules.map((one) => one.name).join(" > "),
      filters: [...new Set(judged.flatMap((one) => (one.covered ? [one.name] : [])))],
      left: [...new Set(judged.flatMap((one) => (one.covered ? [] : [one.how])))],
      guests: judged.some((one) => !one.covered && one.guests),
      needs: action.needs,
      builtin: handler.kind === "builtin" ? handler.name : null,
      handler: written,
    };
  });
}

export interface YiiGap {
  action: YiiGuarded;
  /** The methods it takes, where a GET is not among them. */
  methods: string[];
  why: "changes" | "record" | "beside";
  /** For `beside`: an action of another controller in the same module that a filter does stand before. */
  beside?: string;
  /** The other actions that Yii brings along for the same REST controller, and that no filter stands before either. */
  also: string[];
  /** The filters that the app checks the caller with elsewhere, by name. */
  used: string[];
}

export interface YiiGapResult {
  /** `none`: no actions. `no-check`: no filter that checks the caller stands before any action, so nothing can be compared. */
  state: "none" | "no-check" | "compared";
  gaps: YiiGap[];
  covered: number;
  left: number;
  /** Actions without a filter whose code is not in the repository, so nothing is said of them. */
  unread: string[];
}

const WEIGHT = ["changes", "record", "beside"];

export const actionChecks = (handler: NonNullable<YiiGuarded["handler"]>): boolean => YII_CHECK.test(handler.code);

export function yiiGaps(actions: readonly YiiGuarded[]): YiiGapResult {
  if (actions.length === 0) return { state: "none", gaps: [], covered: 0, left: 0, unread: [] };
  const covered = actions.filter((one) => one.filters.length > 0);
  const left = actions.filter((one) => one.filters.length === 0);
  if (covered.length === 0) return { state: "no-check", gaps: [], covered: 0, left: left.length, unread: [] };
  const used = [...new Set(covered.flatMap((one) => one.filters))].sort().slice(0, 6);
  const found = new Map<string, YiiGap>();
  const unread = new Set<string>();
  for (const action of left) {
    if (OPEN.test(action.route) || action.guests) continue;
    const onlyChanging = action.methods.length > 0 && !action.methods.includes("GET");
    const code = action.handler?.code ?? "";
    if (ONLY_REFUSES.test(code)) continue;
    const changes = onlyChanging || /^(?:create|update|delete)$/.test(action.builtin ?? "") || WRITES.test(code);
    const record = action.builtin === "view" || (action.needs.length > 0 && READS.test(code));
    // Only in a module, and only where the controller names no such filter at all. A filter that leaves an action out by
    // name was told to, and the pages of an application itself are too many kinds to compare.
    const beside = action.group !== "" && action.left.length === 0 ? covered.find((one) => one.group === action.group)?.template : undefined;
    const why = changes ? "changes" : record ? "record" : beside !== undefined ? "beside" : null;
    if (why === null) continue;
    if (!action.handler) {
      unread.add(action.template);
      continue;
    }
    if (actionChecks(action.handler) || SIGNED.test(action.handler.code)) continue;
    // What Yii brings along for one REST controller is one finding, by the action that weighs most. So is one method
    // that many controllers inherit: it is written once, and repaired once.
    const key = action.builtin !== null ? `${action.file} rest` : `${action.handler.file} ${action.handler.line} ${action.handler.name.split("::").at(-1)}`;
    const gap: YiiGap = { action, methods: onlyChanging ? action.methods.filter((method) => CHANGING.includes(method)) : [], why, used, also: [], ...(beside !== undefined ? { beside } : {}) };
    const known = found.get(key);
    // Of one inherited method, the controller that writes it is the one that is named.
    const owns = action.builtin === null && action.file === action.handler.file && known?.action.file !== action.handler.file;
    if (!known) found.set(key, gap);
    else if (owns || WEIGHT.indexOf(why) < WEIGHT.indexOf(known.why)) found.set(key, { ...gap, also: [...known.also, known.action.route].sort() });
    else known.also = [...known.also, action.route].sort();
  }
  return {
    state: "compared",
    gaps: [...found.values()].sort((a, b) => a.action.file.localeCompare(b.action.file) || (a.action.handler?.line ?? 0) - (b.action.handler?.line ?? 0) || a.action.route.localeCompare(b.action.route)),
    covered: covered.length,
    left: left.length,
    unread: [...unread].sort(),
  };
}

const NOT_SEEN = "A rule read the filters that the controllers, the modules and the configuration of the source name, and the code of the action as text, with one step into the methods of its class that it calls. A check in a function further away, or under a name that is not known as a check, is not seen, and nothing was asked of the running target.";

export function yiiGapDrafts(gaps: readonly YiiGap[]): ObservationDraft[] {
  return gaps.flatMap((gap): ObservationDraft[] => {
    const { action } = gap;
    const handler = action.handler;
    if (!handler) return [];
    const what =
      gap.why === "changes"
        ? gap.methods.length > 0
          ? `It takes only ${gap.methods.join(", ")}, which changes something.`
          : "Its code writes something."
        : gap.why === "record"
          ? `It opens a record that the caller names in the address (${action.needs.join(", ") || "id"}).`
          : `It lies in the same module as ${gap.beside}, which such a filter does stand before.`;
    const how = action.left.length > 0 ? `Left out by name: ${action.left.join("; ")}.` : "Neither its controller, nor a module it lives in, nor the configuration names such a filter for it.";
    const reason =
      gap.why === "changes"
        ? "The application asks who the caller is in filters before other actions, and none stands before this one, which changes something. No check of the caller stands in its code. Such an action is rated Medium."
        : gap.why === "record"
          ? "The application asks who the caller is in filters before other actions, and none stands before this one, which hands out a record by a name that the caller gives. No check of the caller stands in its code. Whose the record is, and whether it is meant to be public, is not known to the rule, so it is rated Medium."
          : "The application asks who the caller is in filters before the other actions of this module, and none stands before this one. No check of the caller stands in its code. What the action hands out is not known to the rule, so it is rated Medium.";
    return [
      {
        tool: TOOL,
        ruleId: YII_GAP_RULE,
        toolSeverity: null,
        // The action and the file of its controller, not its code: the finding stays the same one when the code is edited.
        fingerprint: fingerprint({ kind: "file", category: "access_control", ruleFamily: YII_GAP_RULE, path: action.file, code: action.builtin !== null ? `${action.route.split("/").slice(0, -1).join("/")}/*` : action.route }),
        title: `No filter checks the caller for ${action.route}: ${handler.file}`,
        category: "access_control",
        cwe: "CWE-862",
        severity: "medium",
        severityReasons: [reason, NOT_SEEN],
        // Two facts are established for an action that changes something. That a page which reads, or lies beside guarded ones, needs a check is an assumption.
        confidence: gap.why === "changes" ? "medium" : "low",
        location: { kind: "file", value: handler.file, line: handler.line },
        description: [
          `The pages of this application check who the caller is with filters: ${gap.used.join(", ")}. No such filter stands before ${action.route}, answered by ${handler.name} at ${action.template}. ${how} ${what} No call that is known as a check of the caller stands in the action, in the methods of its class that it calls, or in what its controller runs before every action.${gap.also.length > 0 ? (action.builtin !== null ? ` The same holds for the other actions that Yii brings along for this controller: ${gap.also.join(", ")}.` : ` Other controllers inherit this action, and no filter stands before it there either: ${gap.also.slice(0, 12).join(", ")}${gap.also.length > 12 ? `, and ${gap.also.length - 12} more` : ""}.`) : ""}`,
          NOT_SEEN,
        ].join("\n\n"),
        remediation:
          "Name the action in the filter of its controller: take it out of `except` or `optional`, add it to `only`, or give `AccessControl` a rule for it with `'roles' => ['@']`. Where the controller has no such filter, add one in `behaviors()`, or extend the controller that the guarded ones extend. Where the caller must also be allowed to see this one record, ask so in the action: compare the owner of the record with `Yii::$app->user->id`, or ask `Yii::$app->user->can()`. An identifier that is hard to guess does not replace the check. Where the action is meant to be open, nothing needs to change: say so by marking this finding as accepted.",
        references: ["https://cwe.mitre.org/data/definitions/862.html", "https://www.yiiframework.com/doc/guide/2.0/en/security-authorization"],
        evidence: { kind: "code", path: handler.file, startLine: handler.line, snippet: handler.snippet, flaggedLine: handler.line },
      },
    ];
  });
}
