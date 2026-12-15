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

export interface IdentityConfig {
  id: string;
  label: string;
  /** `https://host:port`. The session is sent there and nowhere else. */
  origin: string;
  kind: "header" | "cookie" | "json" | "form";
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
  username?: string;
  /** The password, the header value or the cookie string. Never logged, never part of an error. */
  secret: string;
}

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

const decodeEntities = (text: string) =>
  text.replace(/&quot;/g, '"').replace(/&#0?39;|&#x27;/gi, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">").replace(/&amp;/g, "&");

function attribute(tag: string, name: string): string | null {
  const match = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag);
  return match ? decodeEntities(match[1] ?? match[2] ?? match[3] ?? "") : null;
}

/** The sign-in form on a page: the form that holds the password field, its action, and its hidden fields (a CSRF token is one). */
export function findLoginForm(html: string, passwordField: string): { action: string | null; hidden: [string, string][] } | null {
  for (const form of html.match(/<form\b[\s\S]*?<\/form>/gi) ?? []) {
    const inputs = form.match(/<input\b[^>]*>/gi) ?? [];
    if (!inputs.some((input) => attribute(input, "name") === passwordField)) continue;
    const hidden: [string, string][] = [];
    for (const input of inputs) {
      const name = attribute(input, "name");
      if (name && attribute(input, "type")?.toLowerCase() === "hidden") hidden.push([name, attribute(input, "value") ?? ""]);
    }
    return { action: attribute(/<form\b[^>]*>/i.exec(form)?.[0] ?? "", "action"), hidden };
  }
  return null;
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

  clear(): void {
    this.cookies.clear();
  }
}

/** Words that end the session or change something when their address is opened. Matched as whole words of a path segment or a query value. */
const ENDS_SESSION = /^(logout|logoff|signout|signoff)$/;
const CHANGES = new Set(["delete", "remove", "destroy", "purge", "deactivate", "disable", "unsubscribe", "revoke", "cancel", "reset", "erase", "wipe", "terminate"]);

/**
 * Why a signed-in scan must not open this address, or null. An app that deletes on a plain GET link
 * is broken, but such apps exist, and a crawler follows every link it is shown. Signed in, that link
 * works. So the guard refuses it and the refusal is listed on the scan page (Rule 7).
 */
export function guardReason(path: string, avoid: string[] = []): string | null {
  let decoded = path;
  try {
    decoded = decodeURIComponent(path);
  } catch {
    // Malformed escapes: judged as written.
  }
  const [pathname = ""] = decoded.split("?");
  for (const prefix of avoid) {
    const p = prefix.replace(/\/$/, "");
    if (p !== "" && (pathname === p || pathname.startsWith(`${p}/`))) return "on the identity's avoid list";
  }
  for (const part of decoded.split(/[/?&=;]/)) {
    const words = part.replace(/([a-z])([A-Z])/g, "$1-$2").toLowerCase().split(/[^a-z]+/).filter(Boolean);
    if (words.some((word) => ENDS_SESSION.test(word)) || /\b(log|sign)-(out|off)\b/.test(words.join("-"))) return "it would end the session";
    if (words.some((word) => CHANGES.has(word))) return "it looks like it changes something";
  }
  return null;
}

export type SessionState = "active" | "lost";

/** Sign-ins per identity per scan. After that the identity is given up, so an account is never locked out by retries. */
const MAX_LOGINS = 3;
const RECHECK_GAP_MS = 15_000;

export class IdentitySession {
  readonly config: IdentityConfig;
  state: SessionState = "active";
  private readonly send: Send;
  private readonly now: () => number;
  private readonly onState: (state: SessionState, detail: string) => void;
  private readonly jar = new CookieJar();
  private bearer: string | null = null;
  private logins = 0;
  private lastCheck = 0;
  private checking: Promise<boolean> | null = null;

  constructor(config: IdentityConfig, send: Send, now: () => number, onState: (state: SessionState, detail: string) => void = () => {}) {
    this.config = config;
    this.send = send;
    this.now = now;
    this.onState = onState;
  }

  /** Put the session on a request, replacing whatever the tool sent under the same names. */
  apply(headers: http.OutgoingHttpHeaders): void {
    if (this.config.kind === "header") headers[(this.config.headerName ?? "authorization").toLowerCase()] = this.config.secret;
    else if (this.bearer) headers.authorization = `Bearer ${this.bearer}`;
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

  /** Every secret this session holds now, so the proxy can strike them out of anything it records. */
  secrets(): string[] {
    const cookies = (this.jar.header() ?? "").split("; ").map((pair) => pair.slice(pair.indexOf("=") + 1));
    return [this.config.secret, this.config.secret.replace(/^(Bearer|Basic|Token)\s+/i, ""), this.bearer ?? "", ...cookies].filter((value) => value.length >= 6);
  }

  private looksSignedIn(response: ReceivedResponse): boolean {
    return response.status >= 200 && response.status < 300 && (!this.config.checkText || response.body.includes(this.config.checkText));
  }

  private async request(request: SentRequest, signedIn: boolean): Promise<ReceivedResponse> {
    const headers: http.OutgoingHttpHeaders = { ...request.headers };
    if (signedIn) this.apply(headers);
    const response = await this.send({ ...request, headers: headers as Record<string, string> });
    if (signedIn) this.jar.absorb(response.headers["set-cookie"], this.now());
    return response;
  }

  private check(signedIn: boolean): Promise<ReceivedResponse> {
    return this.request({ method: "GET", path: this.config.checkPath, headers: { accept: "*/*" } }, signedIn);
  }

  /** Follow redirects inside the origin, so every cookie set on the way is kept. A redirect elsewhere is not followed. */
  private async follow(response: ReceivedResponse): Promise<void> {
    let current = response;
    for (let hop = 0; hop < 5 && current.status >= 300 && current.status < 400; hop++) {
      const location = current.headers.location;
      if (!location) return;
      const next = new URL(location, this.config.origin);
      if (next.origin !== new URL(this.config.origin).origin) return;
      current = await this.request({ method: "GET", path: next.pathname + next.search, headers: { accept: "*/*" } }, true);
    }
  }

  private async signIn(): Promise<void> {
    const { kind, origin, loginPath = "/", usernameField = "username", passwordField = "password", username = "", secret } = this.config;
    this.jar.clear();
    this.bearer = null;
    if (kind === "header") return;
    if (kind === "cookie") return this.jar.load(secret);

    this.logins++;
    if (kind === "json") {
      const response = await this.request(
        { method: "POST", path: loginPath, headers: { "content-type": "application/json", accept: "application/json", origin }, body: JSON.stringify({ [usernameField]: username, [passwordField]: secret }) },
        true,
      );
      if (response.status >= 400) throw new Error(`The sign-in address answered ${response.status}. Check the path, the field names and the password.`);
      let parsed: unknown = null;
      try {
        parsed = JSON.parse(response.body);
      } catch {
        // Not JSON: a cookie session, or nothing. The check decides.
      }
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
    const response = await this.request(
      { method: "POST", path: action.pathname + action.search, headers: { "content-type": "application/x-www-form-urlencoded", accept: "text/html", origin, referer: origin + loginPath }, body: fields.toString() },
      true,
    );
    if (response.status >= 400) throw new Error(`The sign-in form answered ${response.status}. Check the field names and the password.`);
    await this.follow(response);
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
        if (this.looksSignedIn(await this.check(true))) return true;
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
