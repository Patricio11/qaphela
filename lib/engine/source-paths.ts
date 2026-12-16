import type { RoutePattern } from "@/scanner-images/egress-proxy/guard";
import { closing, type Masked, maskSource, methodOf } from "./source-text";

/**
 * Which addresses a Next.js app sends through its middleware, and which it answers with another route
 * (rewrites). Read as text. Where a pattern is not understood, the answer is the stricter one, or it is
 * counted so that the scan page can say so.
 */

export interface PathPattern extends RoutePattern {
  except?: RoutePattern[];
}

/** Every address there is. */
export const EVERYWHERE: PathPattern = { route: "/{path}", rest: "any" };

const LITERAL = /^[\w\-.~%@]+$/;

/** A path as Next.js writes it in a matcher or a rewrite, `/shop/:id/:rest*`. Null: it is not understood. Conditions on one part are left out, which makes it wider. */
export function patternOf(source: string): PathPattern | null {
  // `/((?!api|_next/static).*)`: everything but what starts with one of these.
  const not = /^\/\(\(\?!(.+)\)\.\*\)$/.exec(source)?.[1];
  if (not !== undefined) {
    // `api` also keeps out `/apifoo`. Only what is surely meant becomes an exception.
    const except = not.split("|").flatMap((one): RoutePattern[] => {
      const plain = one.replace(/^\/|\/$/g, "");
      return plain.split("/").every((part) => LITERAL.test(part)) ? [{ route: `/${plain}/{path}`, rest: "any" }] : [];
    });
    return /[()]/.test(not.replace(/\([^()]*\)/g, "")) ? EVERYWHERE : { ...EVERYWHERE, ...(except.length > 0 ? { except } : {}) };
  }
  if (!source.startsWith("/")) return null;
  const parts = source.replace(/(:\w+)\((?:[^()\\]|\\.)*\)/g, "$1").split("/").filter(Boolean);
  const out: string[] = [];
  let rest: RoutePattern["rest"];
  for (const [i, part] of parts.entries()) {
    const named = /^:(\w+)([*+?]?)$/.exec(part);
    const last = i === parts.length - 1;
    if (part === "(.*)" && last) {
      out.push("{path}");
      rest = "any";
    } else if (named) {
      if (named[2] && !last) return null;
      out.push(`{${named[1]}}`);
      if (named[2]) rest = named[2] === "+" ? "some" : "any";
    } else if (LITERAL.test(part)) out.push(part);
    else return null;
  }
  return { route: `/${out.join("/")}`, ...(rest ? { rest } : {}) };
}

const TEXTS = /"((?:[^"\\\n]|\\.)*)"|'((?:[^'\\\n]|\\.)*)'/g;
const textsIn = (source: string) => [...source.matchAll(TEXTS)].map((match) => (match[1] ?? match[2] ?? "").replace(/\\(.)/g, "$1"));

const under = (basePath: string, pattern: PathPattern): PathPattern => {
  const put = (one: RoutePattern): RoutePattern => ({ ...one, route: one.route === "/" ? basePath || "/" : basePath + one.route });
  return { ...put(pattern), ...(pattern.except ? { except: pattern.except.map(put) } : {}) };
};

/** Where the middleware runs, from its `config`. Without one, or with one that is not understood: everywhere. */
export function matcherOf(config: Masked | undefined, basePath: string): PathPattern[] {
  const at = config ? /\bmatcher\s*:\s*/.exec(config.code) : null;
  if (!config || !at) return [EVERYWHERE];
  const from = at.index + at[0].length;
  const open = config.code[from] ?? "";
  const value = "[{".includes(open) ? config.text.slice(from, closing(config.code, from)) : (/^(?:"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')(?=\s*[,}\n])/.exec(config.text.slice(from))?.[0] ?? "");
  // `has` and `missing` narrow it, and are left out.
  const sources = value.includes("{") && /\bsource\s*:/.test(value) ? [...value.matchAll(/\bsource\s*:\s*("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')/g)].flatMap((match) => textsIn(match[1] ?? "")) : textsIn(value);
  const count = (value.match(/\bsource\s*:/g) ?? []).length;
  const bare = count === 0 && value.replace(TEXTS, "").replace(/[\s[\],]/g, "") !== "";
  const patterns = sources.map(patternOf);
  if (bare || sources.length === 0 || (count > 0 && count !== sources.length) || patterns.includes(null)) return [EVERYWHERE];
  return patterns.flatMap((one) => (one ? [under(basePath, one)] : []));
}

export interface Rewrite {
  from: PathPattern;
  to: PathPattern;
}

export interface Rewrites {
  list: Rewrite[];
  /** Addresses that another system answers. */
  elsewhere: number;
  /** Rewrites that could not be understood. */
  unclear: number;
  /** Some come before the files of the app, so no file can be said to win. */
  first: boolean;
}

export function rewritesOf(config: string, basePath: string): Rewrites {
  const found: Rewrites = { list: [], elsewhere: 0, unclear: 0, first: false };
  const whole = maskSource(config);
  if (!/\brewrites\b/.test(whole.code)) return found;
  const body = methodOf(whole, "rewrites");
  if (!body) return { ...found, unclear: 1 };
  found.first = /\bbeforeFiles\b/.test(body.code);
  const sources = [...body.code.matchAll(/\bsource\s*:/g)];
  if (sources.length === 0 && !/\breturn\s*\[\s*\]|=>\s*\[\s*\]/.test(body.code)) found.unclear++;
  for (const match of sources) {
    let open = match.index;
    for (let depth = 0; open >= 0; open--) {
      if (")}]".includes(body.code[open] ?? " ")) depth++;
      else if ("({[".includes(body.code[open] ?? " ") && --depth < 0) break;
    }
    const item = body.text.slice(open, closing(body.code, open));
    const value = (name: string) => textsIn(new RegExp(`\\b${name}\\s*:\\s*("(?:[^"\\\\\\n]|\\\\.)*"|'(?:[^'\\\\\\n]|\\\\.)*')`).exec(item)?.[1] ?? "")[0];
    const [source, destination] = [value("source"), value("destination")];
    if (destination === undefined ? /\bdestination\s*:\s*`(?:https?:|\$\{)/.test(item) : /^https?:/.test(destination)) {
      found.elsewhere++;
      continue;
    }
    const base = /\bbasePath\s*:\s*false\b/.test(item) ? "" : basePath;
    const from = source === undefined ? null : patternOf(source);
    const to = destination === undefined ? null : patternOf(destination.split(/[?#]/)[0] ?? "");
    if (from && to) found.list.push({ from: under(base, from), to: under(base, to) });
    else found.unclear++;
  }
  return found;
}

/** The addresses that a rewrite leads to this route, or null. */
export function ledTo({ from, to }: Rewrite, route: RoutePattern): RoutePattern | null {
  const [want, have] = [to.route, route.route].map((one) => one.split("/").filter(Boolean)) as [string[], string[]];
  const fits = (a = "", b = "") => a.startsWith("{") || b.startsWith("{") || a.toLowerCase() === b.toLowerCase();
  const all: RoutePattern = { route: from.route, ...(from.rest ? { rest: from.rest } : {}) };
  if (!to.rest) {
    const fixed = route.rest ? have.slice(0, -1) : have;
    return (route.rest ? want.length >= fixed.length : want.length === fixed.length) && fixed.every((part, i) => fits(part, want[i])) ? all : null;
  }
  const fixed = want.slice(0, -1);
  if (!have.every((part, i) => i >= fixed.length || fits(part, fixed[i]))) return null;
  if (have.length <= fixed.length && route.rest) return all;
  if (have.length < fixed.length) return null;
  const start = from.route.split("/").filter(Boolean);
  // `/v1/:path*` to `/api/:path*`: the rest is the same on both sides, so only this route is meant.
  if (!from.rest || start.at(-1) !== want.at(-1)) return all;
  return { route: `/${[...start.slice(0, -1), ...have.slice(fixed.length)].join("/")}`, ...(route.rest ? { rest: route.rest } : {}) };
}
