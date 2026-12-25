import { argsOf } from "./php-source";
import { closing, cut, type Masked } from "./source-text";

/**
 * What a GET comes to in PHP code that one function shows and saves a form with: the code without what
 * only a sent form reaches. Read as text. It leaves out a branch only where the code itself asks for a
 * method that sends something, or for what only a POST carries. A branch for GET is never taken as the
 * only one that runs: a HEAD and an OPTIONS request are let through by the proxy too, and reach the other.
 */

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

/** The methods of a request that send something. Only these count: `$payment->method() === 'card'` asks for no request at all. */
const SENDS = "POST|PUT|PATCH|DELETE";

/**
 * Is this what came in with a POST, and so empty on a GET? `body`: the framework fills what `post()` gives
 * only for a request that sends something. Not so in Laravel, where a GET with a JSON body fills it too.
 */
function isPostData(piece: Masked, posted: Set<string>, body = true): boolean {
  const one = trimmed(piece);
  if (/^\$_POST\b(?:\s*\[[^\]]*\])*$/.test(one.code)) return true;
  const name = /^\$(\w+)(?:\s*\[[^\]]*\])*$/.exec(one.code)?.[1];
  if (name !== undefined) return posted.has(name);
  if (!body) return false;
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

function isPosted(piece: Masked, posted: Set<string>, loads: Loads, body = true): boolean {
  const given = /^\$\w+\s*=(?!=)/.exec(trimmed(piece).code);
  const one = given ? trimmed(cut(trimmed(piece), given[0].length, trimmed(piece).code.length)) : trimmed(piece);
  if (isPostData(one, posted, body)) return true;
  // Laravel: `$request->isMethod('post')`, `Request::isMethod('put')`.
  const named = /(?:->|::)\s*isMethod\s*\(/.exec(one.code);
  if (named) {
    const open = named.index + named[0].length - 1;
    return isChain(one.code.slice(0, named.index)) && closing(one.code, open) === one.code.length && new RegExp(`^\\s*['"](?:${SENDS})['"]\\s*$`, "i").test(one.text.slice(open + 1, one.code.length - 1));
  }
  const asked = /->\s*(?:is(?:Post|Put|Patch|Delete)|getIs(?:Post|Put|Patch|Delete)\s*\(\s*\))$/.exec(one.code);
  if (asked) return isChain(one.code.slice(0, asked.index));
  const method = /(?:->|::)\s*(?:method\s*\(\s*\)|method|getMethod\s*\(\s*\))\s*={2,3}\s*/.exec(one.code);
  if (method) return isChain(one.code.slice(0, method.index)) && new RegExp(`^['"](?:${SENDS})['"]$`, "i").test(one.text.slice(method.index + method[0].length));
  const isSet = /^(?:isset|!\s*empty|count)\s*\(/.exec(one.code);
  if (isSet) {
    const open = isSet[0].length - 1;
    return closing(one.code, open) === one.code.length && argsOf(cut(one, open + 1, one.code.length - 1)).some((each) => isPostData(each, posted, body));
  }
  // `load()` takes nothing from an empty form and says so.
  const load = loads ? /(?:->|::)\s*(load|loadMultiple)\s*\(/.exec(one.code) : null;
  if (!load || !isChain(one.code.slice(0, load.index))) return false;
  if (typeof loads === "function" && !loads(one.code.slice(0, load.index).trim())) return false;
  const open = load.index + load[0].length - 1;
  const args = argsOf(cut(one, open + 1, closing(one.code, open) - 1));
  const data = args[load[1] === "load" ? 0 : 1];
  return closing(one.code, open) === one.code.length && data !== undefined && isPostData(data, posted, body);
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

/** The code without what only a sent form comes to: most pages with a form show and save it in one action. `loads`: `load()` is Yii's own, for all of it or by what it is called on. `stops`: told when a GET always ends here with an error. `body`: see `isPostData`. */
export function withoutPosts(piece: Masked, loads: Loads = true, stops?: () => void, body = true): Masked {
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
    if (piece.code.match(new RegExp(String.raw`(?:\$${name}\s*(?:\[[^\]]*\]\s*)*(?:[.+*/\-|&?]{0,2}=(?![=>])|\+\+|--)|&\s*\$${name}\b)`, "g"))?.length === 1 && isPostData(cut(piece, from, from + (one[2] ?? "").length), new Set(), body)) posted.add(name);
  }
  const is = (one: Masked) => isPosted(one, posted, loads, body);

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
      if (/^empty\s*\(/.test(one.code)) return closing(one.code, one.code.indexOf("(")) === one.code.length && isPostData(cut(one, one.code.indexOf("(") + 1, one.code.length - 1), posted, body);
      const other = /(?:->|::)\s*(?:method\s*\(\s*\)|method|getMethod\s*\(\s*\))\s*!={1,2}\s*/.exec(one.code);
      if (other) return isChain(one.code.slice(0, other.index)) && new RegExp(`^['"](?:${SENDS})['"]$`, "i").test(one.text.slice(other.index + other[0].length));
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
  for (const match of piece.code.matchAll(/(?:->|::)\s*(?:load|loadMultiple|isMethod)\s*\(|->\s*(?:is(?:Post|Put|Patch|Delete)\b|getIs(?:Post|Put|Patch|Delete)\s*\()/g)) {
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
