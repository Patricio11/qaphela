/**
 * A signed-in identity, held by the egress proxy for the length of one scan.
 *
 * The proxy signs in, keeps the session, and adds it to the requests that arrive on that identity's
 * own port. The scanners never see a password, a cookie or a token: they ask for a page and get the
 * page a signed-in user gets. What a tool never had, it cannot print, log or store (Rule 9).
 *
 * Signed in or not is decided by a check the person configured: a path that answers differently with
 * a session than without one. A check that passes without a session proves nothing, and is refused.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import type http from "node:http";
import { actionLabel, decodedPath, harmlessProbe, namesPreference, readings, saysChange, saysEnd, withoutPasswordReset } from "./guard.ts";
import { otpCode, type OtpSettings, otpStep, readOtpKey } from "./otp.ts";
import { decidesRoute } from "./routing-names.ts";

export interface IdentityConfig {
  id: string;
  label: string;
  /** `https://host:port`. The session is sent there and nowhere else. */
  origin: string;
  /** `browser`: a session a person signed in to by hand, as `BrowserSession` in JSON. */
  kind: "header" | "cookie" | "json" | "form" | "browser";
  /** header: the header to set, e.g. Authorization. */
  headerName?: string;
  /** json and form: where to sign in, and the names of the two fields. */
  loginPath?: string;
  usernameField?: string;
  passwordField?: string;
  /** json: where the token is in the answer, e.g. `data.token`. Empty means: look in the usual places. */
  tokenField?: string;
  /** A path that answers 2xx only when signed in, and optionally a text that must be on it. */
  checkPath: string;
  checkText?: string;
  /** Path prefixes never requested as this identity, on top of the built-in guard. */
  avoidPaths?: string[];
  /** The address that signs out, and how it is called. Opened once, by the session check, with a sign-in made for it. */
  logoutPath?: string;
  logoutMethod?: "GET" | "POST";
  username?: string;
  /** Two-factor sign-in: the name of the field the code goes in, and for json the address it is posted to when it is a second request. */
  otpField?: string;
  otpPath?: string;
  /** The authenticator setup key. As secret as the password. */
  otpSecret?: string;
  /** The password, the header value or the cookie string. Never logged, never part of an error. */
  secret: string;
}

/** What is kept of a sign-in done by hand: what the browser sends to the target, and nothing it sends elsewhere. */
export interface BrowserSession {
  cookies: string;
  headers: Record<string, string>;
  /** What the browser that signed in called itself. A target can tie a session to it. */
  userAgent?: string;
}

/** What an identity calls itself where no browser signed in for it. */
export const IDENTITY_AGENT = "Qaphela";

export interface SentRequest {
  method: "GET" | "POST";
  path: string;
  headers: Record<string, string>;
  body?: string;
}
export interface ReceivedResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
  /** The entry in the ledger of changes, when it has one. */
  change?: string;
}
/** Sends one request to the identity's origin, scope-checked and logged by the proxy. Throws a plain sentence when it cannot. */
export type Send = (request: SentRequest) => Promise<ReceivedResponse>;

const TOKEN_PLACES = ["access_token", "accessToken", "token", "jwt", "id_token", "data.access_token", "data.accessToken", "data.token", "authentication.token", "auth.token", "session.token"];

function readPath(value: unknown, dotted: string): string | null {
  let at: unknown = value;
  for (const key of dotted.split(".")) {
    if (at === null || typeof at !== "object") return null;
    at = (at as Record<string, unknown>)[key];
  }
  return typeof at === "string" && at.length > 0 && !/[\r\n]/.test(at) ? at : null;
}

/** The character a numbered entity stands for. ASP.NET writes the plus sign of a form token as `&#43;`. */
const numbered = (whole: string, hex: string | undefined, dec: string | undefined) => {
  const code = hex ? parseInt(hex, 16) : Number(dec);
  return code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff) ? String.fromCodePoint(code) : whole;
};
export const decodeEntities = (text: string) =>
  text.replace(/&#(?:x([0-9a-f]{1,6})|(\d{1,7}));/gi, numbered).replace(/&quot;/g, '"').replace(/&#0?39;|&#x27;/gi, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

function attribute(tag: string, name: string): string | null {
  const match = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag);
  return match ? decodeEntities(match[1] ?? match[2] ?? match[3] ?? "") : null;
}

/** A form on a page: the one that holds a field, such as the password, its action, and its hidden fields (a CSRF token is one). */
export function findLoginForm(html: string, field: string): { action: string | null; hidden: [string, string][]; fields: string[] } | null {
  for (const form of html.match(/<form\b[\s\S]*?<\/form>/gi) ?? []) {
    const inputs = form.match(/<input\b[^>]*>/gi) ?? [];
    if (!inputs.some((input) => attribute(input, "name") === field)) continue;
    const hidden: [string, string][] = [];
    for (const input of inputs) {
      const name = attribute(input, "name");
      if (name && attribute(input, "type")?.toLowerCase() === "hidden") hidden.push([name, attribute(input, "value") ?? ""]);
    }
    return { action: attribute(/<form\b[^>]*>/i.exec(form)?.[0] ?? "", "action"), hidden, fields: inputs.flatMap((input) => attribute(input, "name") ?? []) };
  }
  return null;
}

/** The hidden fields of the form that posts to an address, such as the CSRF token of a sign-out button. Empty when there is none. */
function hiddenFieldsFor(html: string, path: string, pageUrl: string): [string, string][] {
  for (const form of html.match(/<form\b[\s\S]*?<\/form>/gi) ?? []) {
    const action = attribute(/<form\b[^>]*>/i.exec(form)?.[0] ?? "", "action");
    if (!action || !URL.canParse(action, pageUrl) || new URL(action, pageUrl).pathname !== path.split("?")[0]) continue;
    return (form.match(/<input\b[^>]*>/gi) ?? []).flatMap((input): [string, string][] => {
      const name = attribute(input, "name");
      return name && attribute(input, "type")?.toLowerCase() === "hidden" ? [[name, attribute(input, "value") ?? ""]] : [];
    });
  }
  return [];
}

/** A form token by the name of its hidden field or its meta tag. */
export function tokenOnPage(html: string, place: "input" | "meta", name: string): string | null {
  for (const tag of html.match(place === "input" ? /<input\b[^>]*>/gi : /<meta\b[^>]*>/gi) ?? []) {
    if (attribute(tag, "name") === name) return attribute(tag, place === "input" ? "value" : "content") || null;
  }
  return null;
}

/** The value of a cookie as a script on the page would read it and send it back. */
export function cookieValue(raw: string | undefined): string | null {
  if (!raw) return null;
  try {
    return decodeURIComponent(raw);
  } catch {
    return raw;
  }
}

/** Cookies by name. One origin, so domain and path are not tracked. */
export class CookieJar {
  private readonly cookies = new Map<string, string>();

  absorb(setCookie: string[] | undefined, now: number): void {
    for (const line of setCookie ?? []) {
      const [pair = "", ...attributes] = line.split(";");
      const eq = pair.indexOf("=");
      if (eq <= 0) continue;
      const name = pair.slice(0, eq).trim();
      let expired = false;
      let maxAge: number | null = null;
      for (const raw of attributes) {
        const [key = "", value = ""] = raw.trim().split("=");
        if (/^max-age$/i.test(key)) maxAge = Number(value);
        else if (/^expires$/i.test(key)) expired = Date.parse(raw.trim().slice(8)) <= now;
      }
      // Max-Age wins over Expires when both are given (RFC 6265).
      if (maxAge !== null && Number.isFinite(maxAge)) expired = maxAge <= 0;
      if (expired) this.cookies.delete(name);
      else this.cookies.set(name, pair.slice(eq + 1).trim());
    }
  }

  load(header: string): void {
    for (const pair of header.split(";")) {
      const eq = pair.indexOf("=");
      if (eq > 0) this.cookies.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
  }

  /** The Cookie header: what the tool sent, with the session's own cookies winning. */
  header(fromTool?: string): string | null {
    const merged = new Map<string, string>();
    for (const pair of (fromTool ?? "").split(";")) {
      const eq = pair.indexOf("=");
      if (eq > 0) merged.set(pair.slice(0, eq).trim(), pair.slice(eq + 1).trim());
    }
    for (const [name, value] of this.cookies) merged.set(name, value);
    return merged.size > 0 ? [...merged].map(([name, value]) => `${name}=${value}`).join("; ") : null;
  }

  all(): Record<string, string> {
    return Object.fromEntries(this.cookies);
  }

  clear(): void {
    this.cookies.clear();
  }
}

export const CHANGES_REASON = "it looks like it changes something";

/**
 * Why a scan must not open this address, or null. An app that deletes on a plain GET link is broken,
 * but such apps exist, and a crawler follows every link it is shown and every address it finds in a
 * script. So the guard refuses it and the refusal is listed on the scan page (Rule 7).
 */
export function guardReason(path: string, avoid: string[] = []): string | null {
  const decoded = decodedPath(path);
  const [pathname = ""] = decoded.split("?");
  for (const prefix of avoid) {
    const p = prefix.replace(/\/$/, "");
    if (p !== "" && (pathname === p || pathname.startsWith(`${p}/`))) return "on the identity's avoid list";
  }
  const inPath = pathname.split(/[/;]/).length;
  for (const [i, part] of decoded.split(/[/?&=;]/).entries()) {
    if (readings(part).some(saysEnd)) return "it would end the session";
    if (saysChange(part, i < inPath)) return CHANGES_REASON;
  }
  return null;
}

/**
 * The same for a visitor, who can be let in by mistake: an address that forgot to ask who is calling
 * works for everybody. A visitor has no session to end, and the page to reset a password is theirs to see.
 */
export function visitorGuardReason(path: string): string | null {
  if (harmlessProbe(path)) return null;
  return guardReason(withoutPasswordReset(path)) === CHANGES_REASON ? CHANGES_REASON : null;
}

const ACCENTS: Record<string, string> = { uml: "\u0308", acute: "\u0301", grave: "\u0300", circ: "\u0302", tilde: "\u0303", cedil: "\u0327" };
/** `&ouml;` as the letter it stands for. */
const accented = (_whole: string, letter: string, accent: string) => (letter + (ACCENTS[accent.toLowerCase()] ?? "")).normalize("NFC");
const plainText = (html: string) => decodeEntities(html.replace(/<[^>]*>/g, " ").replace(/&([a-z])(uml|acute|grave|circ|tilde|cedil);/gi, accented).replace(/&szlig;/g, "\u00df").replace(/&nbsp;|&#160;|&#xa0;/gi, " ")).replace(/\s+/g, " ").trim();

/**
 * The addresses on a page whose link says it deletes, cancels or signs out, however innocent the
 * address looks. `/o/7?x=1` behind the words "Delete order" is found here, where the address alone
 * would pass. Returns path and query, with what the link said.
 */
export function actionLinks(html: string, pageUrl: string): Map<string, string> {
  const found = new Map<string, string>();
  const page = new URL(pageUrl);
  const note = (href: string | null, labels: (string | null)[]) => {
    const label = labels.find((text) => text !== null && actionLabel(text));
    if (!href || !label || !URL.canParse(href, pageUrl)) return;
    const target = new URL(href, pageUrl);
    const path = target.pathname + target.search;
    if (target.origin === page.origin && path !== "/" && path !== page.pathname + page.search) found.set(path, label.slice(0, 60));
  };
  for (const link of html.match(/<a\b[^>]*>[\s\S]*?<\/a>/gi) ?? []) {
    const tag = /^<a\b[^>]*>/i.exec(link)?.[0] ?? "";
    const pictures = (link.match(/<(?:img|svg|i|span)\b[^>]*>/gi) ?? []).flatMap((inner) => [attribute(inner, "alt"), attribute(inner, "title"), attribute(inner, "aria-label")]);
    note(attribute(tag, "href"), [plainText(link), attribute(tag, "title"), attribute(tag, "aria-label"), ...pictures]);
  }
  for (const form of html.match(/<form\b[\s\S]*?<\/form>/gi) ?? []) {
    const tag = /^<form\b[^>]*>/i.exec(form)?.[0] ?? "";
    if (/^post$/i.test(attribute(tag, "method") ?? "get")) continue; // not sent while signed in, whatever it is called
    const buttons = [...(form.match(/<button\b[\s\S]*?<\/button>/gi) ?? []).map(plainText), ...(form.match(/<input\b[^>]*type\s*=\s*["']?submit[^>]*>/gi) ?? []).map((input) => attribute(input, "value"))];
    note(attribute(tag, "action"), buttons);
  }
  return found;
}

export type SessionState = "active" | "lost";
/** How long to wait before the check of a session is asked again, each time that the server answered with an error of its own. */
export const ERROR_PAUSES_MS = [2_000, 5_000, 15_000, 30_000];

/** Sign-ins per identity per scan. After that the identity is given up, so an account is never locked out by retries. */
const MAX_LOGINS = 3;
const RECHECK_GAP_MS = 15_000;
/**
 * Why a GET address is opened once more by the session check, to see whether it ends the session. The strongest first.
 * `held`: by its name it sets a language or a preference, and the scan did not open it. `cookie`: its answer took a
 * cookie of the session away. `drop`: one of the last addresses opened before the session was found ended.
 * `name`: by its name it sets a language, and the scan opened it.
 */
export const GET_WHYS = ["held", "cookie", "drop", "name"] as const;
export type GetWhy = (typeof GET_WHYS)[number];
export interface GetCandidate {
  path: string;
  why: GetWhy;
}
/** How many are remembered in a scan, how many the check opens, and how many of the last GETs are suspected when the session is found ended. */
const GETS_KEPT = 60;
export const GETS_TESTED = 6;
const RECENT_KEPT = 8;
const RECENT_SUSPECTED = 4;

/** One route: the path and the names of its parameters. Two languages of one switch are one address to test. */
const routeOf = (path: string) => {
  const [pathname = "", search = ""] = path.split("?");
  return `${pathname}?${[...new Set(new URLSearchParams(search).keys())].sort().join("&")}`;
};

/** Fields of the first answer that the second request has to bring back, such as `tmpToken` or `mfa_token`. */
const CARRIED = /(token|ticket|challenge|state|session|mfa|otp|transaction)/i;

function carried(value: unknown, depth = 0): Record<string, string> {
  if (value === null || typeof value !== "object" || depth > 3) return {};
  return Object.fromEntries(Object.entries(value).flatMap(([name, v]) => (typeof v === "string" ? (CARRIED.test(name) ? [[name, v]] : []) : Object.entries(carried(v, depth + 1)))));
}

/** What makes a request signed in. Inside the proxy only. */
interface Carrying {
  cookies: Record<string, string>;
  headers: Record<string, string>;
}

/** The code was not taken. It may have been used a moment ago, by a check or by the scan before, so one more try with the next code is fair. */
class CodeRefused extends Error {}

export class IdentitySession {
  readonly config: IdentityConfig;
  state: SessionState = "active";
  private readonly send: Send;
  private readonly now: () => number;
  private readonly onState: (state: SessionState, detail: string) => void;
  private readonly jar = new CookieJar();
  /** Headers of a session that was signed in to by hand. */
  private browserHeaders: Record<string, string> = {};
  /**
   * One User-Agent for everything that is sent as this identity: the sign-in, the check and every tool. A target
   * can tie a session to it and end the session when it changes, and each tool has a name of its own.
   */
  private userAgent = IDENTITY_AGENT;
  private readonly otp: OtpSettings | null;
  /** The last time step a code was used for. A server takes each code once. */
  private otpUsed = -1;
  private readonly wait: (ms: number) => Promise<void>;
  private bearer: string | null = null;
  /** For the session check: what was in the jar before the password was sent, and the attributes of each cookie the target set. */
  private before: Record<string, string> = {};
  private readonly issued = new Map<string, string[]>();
  /** For the test of the second step: send this code and no other, or stop after the password. */
  private trial: { code: string } | "password" | null = null;
  /** What the answer to the password held that could be a token. */
  private halfTokens: string[] = [];
  private lastStatus = 0;
  private logins = 0;
  private lastCheck = 0;
  private checking: Promise<boolean> | null = null;
  /** GET addresses that may end the session, by route. Tested by the session check, after every other step. */
  private readonly gets = new Map<string, GetCandidate>();
  /** The last GETs that were let through since the session was last seen to hold. */
  private recent: string[] = [];

  constructor(config: IdentityConfig, send: Send, now: () => number, onState: (state: SessionState, detail: string) => void = () => {}, wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms))) {
    this.config = config;
    this.send = send;
    this.now = now;
    this.onState = onState;
    this.wait = wait;
    this.otp = config.otpSecret ? readOtpKey(config.otpSecret) : null;
    // From the first request on, the one before the sign-in included.
    if (config.kind === "browser") {
      try {
        const { userAgent } = JSON.parse(config.secret) as Partial<BrowserSession>;
        if (typeof userAgent === "string" && /^[\x20-\x7e]{1,400}$/.test(userAgent)) this.userAgent = userAgent;
      } catch {
        // Said where the session is loaded.
      }
    }
  }

  /** Put the session on a request, replacing whatever the tool sent under the same names. */
  apply(headers: http.OutgoingHttpHeaders): void {
    if (this.config.kind === "header") headers[(this.config.headerName ?? "authorization").toLowerCase()] = this.config.secret;
    else if (this.bearer) headers.authorization = `Bearer ${this.bearer}`;
    Object.assign(headers, this.browserHeaders);
    headers["user-agent"] = this.userAgent;
    const cookie = this.jar.header(typeof headers.cookie === "string" ? headers.cookie : undefined);
    if (cookie) headers.cookie = cookie;
  }

  /** Keep the cookies the target sets, and give the tool the same lines without their values. */
  absorb(setCookie: string[] | undefined): string[] | undefined {
    this.jar.absorb(setCookie, this.now());
    return setCookie?.map((line) => {
      const [pair = "", ...attributes] = line.split(";");
      const eq = pair.indexOf("=");
      return [eq > 0 ? `${pair.slice(0, eq)}=****` : "****", ...attributes].join(";");
    });
  }

  guard(path: string): string | null {
    return guardReason(path, this.config.avoidPaths);
  }

  /** The same for a write the ledger let through: `/notes/{id}/delete` is what it is for. The avoid list and the way out still hold. */
  guardWrite(path: string): string | null {
    const why = guardReason(path, this.config.avoidPaths);
    return why === CHANGES_REASON ? null : why;
  }

  /** Remember a GET address for the session check. A stronger reason takes the place of a weaker one. */
  noteGet(path: string, why: GetWhy): void {
    const key = routeOf(path);
    const known = this.gets.get(key);
    if (known ? GET_WHYS.indexOf(why) < GET_WHYS.indexOf(known.why) : this.gets.size < GETS_KEPT) this.gets.set(key, { path, why });
  }

  /**
   * A GET of a tool was answered. Called before the cookies of the answer are kept: an answer that takes a
   * cookie of the session away is the plainest sign that the address ends it.
   */
  sawGet(path: string, setCookie: string[] | undefined): void {
    const held = this.jar.all();
    const before = new CookieJar();
    before.load(Object.entries(held).map(([name, value]) => `${name}=${value}`).join("; "));
    before.absorb(setCookie, this.now());
    const after = before.all();
    if (Object.keys(held).some((name) => after[name] === undefined || after[name] === "" || after[name] === "deleted")) this.noteGet(path, "cookie");
    else if (namesPreference(path)) this.noteGet(path, "name");
    this.recent.push(path);
    if (this.recent.length > RECENT_KEPT) this.recent.shift();
  }

  /**
   * Is this an address after which the session ended, as far as the scan can tell? Then the scan does not open it
   * again: an account is signed in only a few times in a scan, and without this one link could use them all up.
   */
  suspected(path: string): boolean {
    const why = this.gets.get(routeOf(path))?.why;
    return why === "cookie" || why === "drop";
  }

  /**
   * The GET addresses for the session check, the strongest reason first. Never the addresses of the identity
   * itself, and never one that holds a secret of the session: it would be written into a finding.
   */
  getsToTest(): GetCandidate[] {
    const { checkPath, loginPath, logoutPath, otpPath } = this.config;
    const own = new Set([checkPath, loginPath, logoutPath, otpPath].flatMap((path) => (path ? [path.split("?")[0]] : [])));
    const secrets = this.secrets();
    return [...this.gets.values()]
      .filter(({ path }) => path.length <= 2000 && !own.has(path.split("?")[0]) && !secrets.some((secret) => path.includes(secret) || decodedPath(path).includes(secret)))
      .sort((a, b) => GET_WHYS.indexOf(a.why) - GET_WHYS.indexOf(b.why));
  }

  /** Every secret this session holds now, so the proxy can strike them out of anything it records. */
  secrets(): string[] {
    const cookies = (this.jar.header() ?? "").split("; ").map((pair) => pair.slice(pair.indexOf("=") + 1));
    const bare = (value: string) => value.replace(/^(Bearer|Basic|Token)\s+/i, "");
    return [this.config.secret, bare(this.config.secret), this.config.otpSecret ?? "", this.bearer ?? "", ...Object.values(this.browserHeaders).flatMap((value) => [value, bare(value)]), ...cookies].filter((value) => value.length >= 6);
  }

  private looksSignedIn(response: ReceivedResponse): boolean {
    return response.status >= 200 && response.status < 300 && (!this.config.checkText || response.body.includes(this.config.checkText));
  }

  private async request(request: SentRequest, signedIn: boolean): Promise<ReceivedResponse> {
    const headers: http.OutgoingHttpHeaders = { ...request.headers, "user-agent": this.userAgent };
    if (signedIn) this.apply(headers);
    const response = await this.send({ ...request, headers: headers as Record<string, string> });
    this.lastStatus = response.status;
    if (signedIn) {
      this.jar.absorb(response.headers["set-cookie"], this.now());
      for (const line of response.headers["set-cookie"] ?? []) {
        const [pair = "", ...attributes] = line.split(";");
        this.issued.set(pair.slice(0, Math.max(0, pair.indexOf("="))).trim(), attributes.map((attribute) => attribute.trim()));
      }
    }
    return response;
  }

  /** What makes a request signed in, now. For the session check, inside the proxy only. */
  credentials(): { cookies: Record<string, string>; headers: Record<string, string> } {
    const headers: http.OutgoingHttpHeaders = {};
    this.apply(headers);
    delete headers.cookie;
    return { cookies: this.jar.all(), headers: headers as Record<string, string> };
  }

  cookiesBeforeSignIn(): Record<string, string> {
    return this.before;
  }

  issuedCookies(): ReadonlyMap<string, string[]> {
    return this.issued;
  }

  /** Does the check pass with exactly these credentials? Nothing the answer sets is kept. */
  async opensWith({ cookies, headers }: { cookies: Record<string, string>; headers: Record<string, string> }): Promise<boolean> {
    const cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
    return this.looksSignedIn(await this.send({ method: "GET", path: this.config.checkPath, headers: { accept: "*/*", ...headers, ...(cookie ? { cookie } : {}) } }));
  }

  /** One address with exactly these credentials. Nothing the answer sets is kept. */
  open(path: string, { cookies, headers }: Carrying): Promise<ReceivedResponse> {
    const cookie = Object.entries(cookies).map(([name, value]) => `${name}=${value}`).join("; ");
    return this.send({ method: "GET", path, headers: { accept: "*/*", ...headers, ...(cookie ? { cookie } : {}) } });
  }

  /**
   * Sign in with this code, once. False: it was refused. Throws where that cannot be told, as when the
   * application asks to wait or is out of order.
   */
  async signInWith(code: string): Promise<boolean> {
    this.trial = { code };
    const unclear = () => this.lastStatus === 429 || this.lastStatus >= 500;
    try {
      await this.signInOnce();
      const opened = this.looksSignedIn(await this.check(true));
      if (!opened && unclear()) throw new Error(`the application answered ${this.lastStatus}`);
      return opened;
    } catch (error) {
      if (error instanceof CodeRefused && !unclear()) return false;
      throw error;
    } finally {
      this.trial = null;
    }
  }

  /** Send the password and no code. Returns what that gave to carry on with: cookies, and each text of the answer that could be a token. */
  async passwordOnly(): Promise<Carrying[]> {
    this.trial = "password";
    this.halfTokens = [];
    try {
      await this.signInOnce();
    } catch {
      return []; // The password alone gave nothing. Whether it is right is told by the sign-in with a code.
    } finally {
      this.trial = null;
    }
    const cookies = this.jar.all();
    return [...(Object.keys(cookies).length > 0 ? [{ cookies, headers: {} }] : []), ...[...new Set(this.halfTokens)].slice(0, 4).map((token) => ({ cookies, headers: { authorization: `Bearer ${token}` } }))];
  }

  /** Sign out, as the button on the page would. Returns the status. */
  async signOut(path: string, method: "GET" | "POST"): Promise<number> {
    if (method === "GET") return (await this.request({ method, path, headers: { accept: "*/*" } }, true)).status;
    const { origin, checkPath } = this.config;
    const page = await this.check(true);
    const body = new URLSearchParams(hiddenFieldsFor(page.body, path, origin + checkPath)).toString();
    return (await this.request({ method, path, headers: { "content-type": "application/x-www-form-urlencoded", accept: "*/*", origin, referer: origin + checkPath }, body }, true)).status;
  }

  /** Open one address as a browser with this session does: its cookies are sent, and what the answer sets is kept. A redirect is not followed. */
  async visit(path: string): Promise<number> {
    return (await this.request({ method: "GET", path, headers: { accept: "text/html,*/*" } }, true)).status;
  }

  /** The signed-in check, as a browser with this session asks it: what the answer sets is kept. */
  async look(): Promise<{ status: number; opened: boolean }> {
    const answer = await this.check(true);
    return { status: answer.status, opened: this.looksSignedIn(answer) };
  }

  /** Sign in once more, for a check that ended its own session on purpose. False: it cannot, or it may not, so that no account is locked by retries. */
  async signInAgain(): Promise<boolean> {
    if ((this.config.kind !== "form" && this.config.kind !== "json") || this.logins >= MAX_LOGINS) return false;
    try {
      await this.signIn();
      return this.looksSignedIn(await this.check(true));
    } catch {
      return false;
    }
  }

  private check(signedIn: boolean): Promise<ReceivedResponse> {
    return this.request({ method: "GET", path: this.config.checkPath, headers: { accept: "*/*" } }, signedIn);
  }

  /** Follow redirects inside the origin, so every cookie set on the way is kept. A redirect elsewhere is not followed. */
  private async follow(response: ReceivedResponse, from = this.config.loginPath ?? "/"): Promise<ReceivedResponse & { path: string }> {
    let current = response;
    let path = from;
    for (let hop = 0; hop < 5 && current.status >= 300 && current.status < 400; hop++) {
      const location = current.headers.location;
      if (!location) break;
      const next = new URL(location, this.config.origin + path);
      if (next.origin !== new URL(this.config.origin).origin) break;
      path = next.pathname + next.search;
      current = await this.request({ method: "GET", path, headers: { accept: "*/*" } }, true);
    }
    return { ...current, path };
  }

  private async signIn(): Promise<void> {
    try {
      await this.signInOnce();
    } catch (error) {
      if (!(error instanceof CodeRefused) || this.logins >= MAX_LOGINS) throw error;
      await this.signInOnce();
    }
  }

  private async signInOnce(): Promise<void> {
    const { kind, origin, loginPath = "/", usernameField = "username", passwordField = "password", username = "", secret } = this.config;
    this.jar.clear();
    this.bearer = null;
    if (kind === "header") {
      if (decidesRoute(this.config.headerName ?? "")) throw new Error(`The header ${this.config.headerName} decides where a request goes, so it cannot carry a credential. Edit the identity and name the header the target reads its token from.`);
      return;
    }
    if (kind === "cookie") return this.jar.load(secret);
    if (kind === "browser") {
      const saved = JSON.parse(secret) as Partial<BrowserSession>;
      if (!saved.cookies && Object.keys(saved.headers ?? {}).length === 0) throw new Error("Nobody has signed in by hand yet. Use Sign in by hand first.");
      this.browserHeaders = Object.fromEntries(Object.entries(saved.headers ?? {}).filter(([name]) => !decidesRoute(name)).map(([name, value]) => [name.toLowerCase(), value]));
      return this.jar.load(saved.cookies ?? "");
    }
    const { otpField = "code", otpPath } = this.config;

    this.logins++;
    if (kind === "json") {
      let response = await this.request(
        { method: "POST", path: loginPath, headers: { "content-type": "application/json", accept: "application/json", origin }, body: JSON.stringify({ [usernameField]: username, [passwordField]: secret, ...(this.otp && !otpPath && this.trial !== "password" ? { [otpField]: await this.code() } : {}) }) },
        true,
      );
      const read = (text: string): unknown => {
        try {
          return JSON.parse(text);
        } catch {
          return null; // a cookie session, or nothing. The check decides.
        }
      };
      let parsed = read(response.body);
      if (this.trial === "password") {
        this.halfTokens = [...(this.config.tokenField ? [this.config.tokenField] : []), ...TOKEN_PLACES].flatMap((place) => readPath(parsed, place) ?? []).concat(Object.values(carried(parsed)).filter((value) => value.length >= 16 && !/\s/.test(value)));
        return;
      }
      if (this.otp && otpPath) {
        // Some servers answer the password with an error status that asks for the code. Without anything to carry on with, it is a plain refusal.
        const carry = carried(parsed);
        if (response.status >= 400 && Object.keys(carry).length === 0) throw new Error(`The sign-in address answered ${response.status} before asking for a code. Check the path, the field names and the password.`);
        response = await this.request(
          { method: "POST", path: otpPath, headers: { "content-type": "application/json", accept: "application/json", origin }, body: JSON.stringify({ ...carry, [otpField]: await this.code() }) },
          true,
        );
        if (response.status >= 400) throw new CodeRefused(`The two-factor address answered ${response.status}. Check the path, the name of the code field and the setup key, and that this computer's clock is right.`);
        parsed = read(response.body);
      }
      if (response.status >= 400) throw new (this.otp ? CodeRefused : Error)(`The sign-in address answered ${response.status}. Check the path, the field names and the password${this.otp ? ", and the two-factor settings" : ""}.`);
      const places = this.config.tokenField ? [this.config.tokenField] : TOKEN_PLACES;
      for (const place of places) this.bearer ??= readPath(parsed, place);
      if (this.config.tokenField && !this.bearer) throw new Error(`The sign-in answer has no text at "${this.config.tokenField}".`);
      await this.follow(response);
      return;
    }

    const page = await this.request({ method: "GET", path: loginPath, headers: { accept: "text/html" } }, true);
    const form = findLoginForm(page.body, passwordField);
    if (!form) throw new Error(`No form with a field named "${passwordField}" was found at ${loginPath} (it answered ${page.status}). If the page builds its form with JavaScript, use a JSON sign-in, a cookie or a token.`);
    const action = new URL(form.action || loginPath, origin + loginPath);
    if (action.origin !== new URL(origin).origin) throw new Error("The sign-in form posts to another host, which is not registered.");
    const fields = new URLSearchParams(form.hidden);
    fields.set(usernameField, username);
    fields.set(passwordField, secret);
    this.before = this.jar.all();
    const together = this.otp !== null && form.fields.includes(otpField);
    if (together && this.trial !== "password") fields.set(otpField, await this.code());
    const response = await this.request(
      { method: "POST", path: action.pathname + action.search, headers: { "content-type": "application/x-www-form-urlencoded", accept: "text/html", origin, referer: origin + loginPath }, body: fields.toString() },
      true,
    );
    if (response.status >= 400) throw new (together ? CodeRefused : Error)(`The sign-in form answered ${response.status}. Check the field names and the password${together ? ", and the setup key" : ""}.`);
    const landed = await this.follow(response);
    if (this.trial === "password") return;
    if (together && findLoginForm(landed.body, otpField)) throw new CodeRefused("The sign-in form came back after the password and the code. Check the password and the setup key.");
    if (this.otp && !together) await this.answerCode(landed, otpField);
  }

  /** The current code. Waits for the next one when this one was used already: a server takes each code once. */
  private async code(): Promise<string> {
    const { otp } = this;
    if (!otp) throw new Error("No setup key is saved for the two-factor code.");
    if (this.trial !== null && this.trial !== "password") return this.trial.code;
    if (otpStep(otp, this.now()) <= this.otpUsed) await this.wait((this.otpUsed + 1) * otp.period * 1000 - this.now() + 500);
    this.otpUsed = Math.max(this.otpUsed + 1, otpStep(otp, this.now()));
    return otpCode(otp, this.otpUsed);
  }

  /** The page after the password asks for a code: fill in its form, hidden fields included. */
  private async answerCode(page: ReceivedResponse & { path: string }, otpField: string): Promise<void> {
    const { origin } = this.config;
    const form = findLoginForm(page.body, otpField);
    if (!form) throw new Error(`After the password, no form with a field named "${otpField}" was found at ${page.path.split("?")[0]} (it answered ${page.status}). Check the password and the name of the code field.`);
    const action = new URL(form.action || page.path, origin + page.path);
    if (action.origin !== new URL(origin).origin) throw new Error("The two-factor form posts to another host, which is not registered.");
    const fields = new URLSearchParams(form.hidden);
    fields.set(otpField, await this.code());
    const response = await this.request(
      { method: "POST", path: action.pathname + action.search, headers: { "content-type": "application/x-www-form-urlencoded", accept: "text/html", origin, referer: origin + page.path }, body: fields.toString() },
      true,
    );
    const landed = response.status >= 400 ? response : await this.follow(response);
    if (response.status >= 400 || findLoginForm(landed.body, otpField)) throw new CodeRefused(`The two-factor code was not accepted (the form answered ${response.status}). Check the setup key, and that this computer's clock is right.`);
  }

  /** Sign in and prove it. Throws a sentence that says what to fix. */
  async start(): Promise<void> {
    if (this.looksSignedIn(await this.check(false))) {
      throw new Error(`The check at ${this.config.checkPath} passes without signing in, so it cannot tell whether the sign-in worked. Use a path that only a signed-in user can open, or a text only they see.`);
    }
    await this.signIn();
    const after = await this.check(true);
    if (!this.looksSignedIn(after)) {
      throw new Error(`Signed in, but the check at ${this.config.checkPath} did not pass (it answered ${after.status}${this.config.checkText ? ", looking for the configured text" : ""}).`);
    }
    this.lastCheck = this.now();
  }

  /** Is the session still good? When it is not, sign in again, at most a few times in a scan. */
  verify(): Promise<boolean> {
    this.checking ??= (async () => {
      try {
        if (this.state === "lost") return false;
        this.lastCheck = this.now();
        let answer = await this.check(true);
        // An error of the server says nothing of the session: under attack requests a page can fail for a moment. Asked again before anything is given up.
        for (const pause of ERROR_PAUSES_MS) {
          if (answer.status < 500) break;
          await this.wait(pause);
          answer = await this.check(true);
        }
        if (this.looksSignedIn(answer)) {
          this.recent = [];
          return true;
        }
        // It ended, and a GET may have ended it. Which one is not known here: tools ask side by side. The session check tries each.
        // An address that sets a language by its name and was opened since is suspected as well, however long ago.
        if (answer.status < 500) {
          const named = [...this.gets.values()].filter((one) => one.why === "name").map((one) => one.path);
          for (const path of [...named, ...this.recent.splice(0).slice(-RECENT_SUSPECTED)]) this.noteGet(path, "drop");
        }
        const canRetry = (this.config.kind === "json" || this.config.kind === "form") && this.logins < MAX_LOGINS;
        if (canRetry) {
          await this.signIn();
          if (this.looksSignedIn(await this.check(true))) {
            this.onState("active", "The session had ended. Signed in again.");
            return true;
          }
        }
        throw new Error(canRetry ? "Signing in again did not restore the session." : "The session ended and could not be renewed.");
      } catch (error) {
        this.state = "lost";
        this.onState("lost", error instanceof Error ? error.message : "The session ended.");
        return false;
      } finally {
        this.checking = null;
      }
    })();
    return this.checking;
  }

  /** A 401 in the middle of a step can mean the session dropped. Look, but not on every 401: some pages are simply not for this user. */
  noteStatus(status: number): void {
    if (status === 401 && this.state === "active" && this.now() - this.lastCheck > RECHECK_GAP_MS) void this.verify();
  }
}
