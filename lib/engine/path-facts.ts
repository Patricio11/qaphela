/**
 * What the findings of the scanners, and of our own checks that do not say it themselves, give an
 * attacker and need from one, for attack paths (`paths.ts`). Pure.
 *
 * A table that a person wrote, as in `same-weakness.ts`: a rule that is not in it declares nothing,
 * and its finding stands in no path. Two kinds of thing are declared here.
 *
 *   script    a script of the attacker's runs in the pages of an origin. The value is the origin:
 *             a script that runs in one page of it can read what every page of it can.
 *   session   a cookie that holds a session, by the origin and the name of the cookie. Never its
 *             value: no check keeps one.
 *
 * A finding of a script in a page gives "script". A cookie that scripts can read needs "script" and
 * gives "session". A session that does not end needs "session" (`sessionNeeds`, for the session
 * check, which alone knows which cookie is the session).
 */
import type { Fact, Facts, FindingLocation } from "./types";

/** Rules that say: what an attacker writes runs as a script in a page. A ZAP rule also stands for its numbered forms. */
export const RUNS_A_SCRIPT = ["zap:40012", "zap:40014", "zap:40026", "writes:render"];

/** Rules that say: this cookie can be read by scripts. The name of the cookie is the parameter of the finding. */
export const COOKIE_SCRIPTS_READ = ["zap:10010", "headers:cookie-httponly", "session:cookie-httponly"];

function ruleIs(ruleId: string, rule: string): boolean {
  if (ruleId === rule) return true;
  return rule.startsWith("zap:") && ruleId.startsWith(`${rule}-`) && /^\d+$/.test(ruleId.slice(rule.length + 1));
}

/** The origin of the address of a finding. Null: it is not at an address of the web. */
export function originOf(location: FindingLocation): string | null {
  if (location.kind !== "url") return null;
  try {
    const url = new URL(location.value);
    return url.protocol === "http:" || url.protocol === "https:" ? url.origin : null;
  } catch {
    return null;
  }
}

export const scriptAt = (origin: string): Fact => ({ kind: "script", value: origin });
export const sessionIn = (origin: string, cookie: string): Fact => ({ kind: "session", value: `${origin} ${cookie}`, of: cookie });

/** What a finding of this rule at this place declares. Undefined: nothing. */
export function declaredBy(ruleId: string, location: FindingLocation): Facts | undefined {
  const origin = originOf(location);
  if (origin === null) return undefined;
  if (RUNS_A_SCRIPT.some((rule) => ruleIs(ruleId, rule))) return { gives: [scriptAt(origin)] };
  if (COOKIE_SCRIPTS_READ.some((rule) => ruleIs(ruleId, rule))) {
    const cookie = location.kind === "url" ? (location.param ?? "") : "";
    // Without the name of the cookie nobody can say that it is the same cookie as another finding's.
    return cookie === "" ? undefined : { needs: [scriptAt(origin)], gives: [sessionIn(origin, cookie)] };
  }
  return undefined;
}

/** What a finding about a session that does not end needs: one of the cookies that hold the session. */
export function sessionNeeds(origin: string, cookies: readonly string[]): Facts | undefined {
  return cookies.length === 0 ? undefined : { needs: [...new Set(cookies)].sort().map((cookie) => sessionIn(origin, cookie)) };
}

/**
 * The address a browser is sent to a second time, once it saw that the script in `param` runs
 * (`verify.ts`): the same script, changed so that it writes down which cookies a script of the page
 * can read. The names are kept and no value is. No quote is in it, so it fits where the mark fitted.
 * `marked`: the address with the mark that the browser was sent to first.
 */
const MARK = /document\.documentElement\.dataset\.qaphela=\d+\*\d+/;
export function cookieProbeUrl(marked: string, param: string): string | null {
  let parsed: URL;
  try {
    parsed = new URL(marked);
  } catch {
    return null;
  }
  const sent = parsed.searchParams.get(param);
  if (sent === null || !MARK.test(sent)) return null;
  parsed.searchParams.set(param, sent.replace(MARK, "document.documentElement.dataset.qaphelaCookies=document.cookie"));
  return parsed.toString();
}

/** No more names of cookies are kept from one page than this. */
export const MOST_COOKIES = 20;

/**
 * The names of the cookies that the script read, from the page as the browser had it. Null: the
 * script did not write them down, so nothing is known. Empty: it ran, and a script reads no cookie
 * there. Only names that a cookie can have are kept, and no value at all.
 */
export function cookiesRead(dom: string | null): string[] | null {
  if (dom === null) return null;
  const html = /<html\b[^>]*>/i.exec(dom)?.[0] ?? "";
  const written = /\sdata-qaphela-cookies="([^"]*)"/.exec(html)?.[1];
  if (written === undefined) return null;
  const names = written
    .split(";")
    .map((pair) => (pair.split("=")[0] ?? "").trim())
    .filter((name) => /^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$/.test(name));
  return [...new Set(names)].sort().slice(0, MOST_COOKIES);
}
