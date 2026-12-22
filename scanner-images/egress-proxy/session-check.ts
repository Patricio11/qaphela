/**
 * Does a session start, hold and end as it should? Asked with our own test account and a sign-in made
 * for this, so it can be signed out of. Everything happens inside the proxy, because only the proxy has
 * the credentials. What comes out are facts: names, attributes, yes and no. Never a value.
 *
 * Every yes needs a control. A changed token that still works says nothing when the page also opens
 * without the token, so that is asked first. And the real session has to work before and after.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import { createHmac, randomBytes } from "node:crypto";
import { ERROR_PAUSES_MS, type GetCandidate, GETS_TESTED, type GetWhy, type IdentityConfig, IdentitySession, type Send } from "./identity.ts";

/** What a request carries to be signed in. Lives in memory only. */
export interface Credentials {
  cookies: Record<string, string>;
  headers: Record<string, string>;
}

export type Alteration = "garbage" | "signature" | "unsigned" | "expired";

export interface CredentialFacts {
  kind: "cookie" | "header";
  name: string;
  /** Set when it is a JSON Web Token. `lifetime`: seconds from its issue, or from now, to its end. Null: it never ends. */
  jwt: { alg: string; lifetime: number | null } | null;
  /** Alterations the target took for the real thing, twice. */
  accepted: Alteration[];
}

export interface SessionFacts {
  /** Cookies the sign-in set, with their attributes and without their values. `needed`: signed out without it. */
  cookies: { name: string; attributes: string[]; needed: boolean }[];
  /** The cookies and headers without which the account is signed out. */
  credentials: CredentialFacts[];
  /** True: the cookies from before the sign-in are signed in after it. Null: there were none, or it could not be tested. */
  fixation: boolean | null;
  /** True: the name and the password, sent as HTTP Basic with no session, open the signed-in check. Null: not tested. */
  basic: boolean | null;
  /** `ended`: the session from before the sign-out no longer works. Null: not tested. */
  logout: { path: string; method: "GET" | "POST"; status: number; ended: boolean } | null;
  /**
   * GET addresses that are no sign-out, opened with a session made for this. `tested`: how many. `ended`: those after
   * which the signed-in check no longer opened, seen twice, with the status of the address and of the check before and
   * after. Null: there was none to test, or it could not be tested.
   */
  gets: { tested: number; ended: GetEnded[] } | null;
  /** Plain sentences on what was not tested, and why. */
  notes: string[];
}

export interface GetEnded {
  /** The exact address, with its query. */
  path: string;
  why: GetWhy;
  status: number;
  before: number;
  after: number;
}

const MAX_COOKIES = 8;
const JWT = /^eyJ[\w-]+\.[\w-]+\.[\w-]*$/;

/** `Bearer eyJ...` in two parts. */
function scheme(value: string): [string, string] {
  const match = /^([A-Za-z]+\s+)(.+)$/.exec(value);
  return match ? [match[1] ?? "", match[2] ?? ""] : ["", value];
}

function decode(part: string | undefined): Record<string, unknown> | null {
  try {
    const value: unknown = JSON.parse(Buffer.from(part ?? "", "base64url").toString("utf8"));
    return value !== null && typeof value === "object" ? (value as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

const encode = (value: object) => Buffer.from(JSON.stringify(value)).toString("base64url");
const finite = (value: unknown) => (typeof value === "number" && Number.isFinite(value) ? value : null);

export function readJwt(token: string, nowMs: number): CredentialFacts["jwt"] {
  if (!JWT.test(token)) return null;
  const [head, body] = token.split(".").map(decode);
  if (!head || !body) return null;
  const exp = finite(body.exp);
  return { alg: String(head.alg ?? "none").replace(/[^\w-]/g, "").slice(0, 20), lifetime: exp === null ? null : Math.round(exp - (finite(body.iat) ?? nowMs / 1000)) };
}

/** The same length and the same kind of characters, and nothing the target ever issued. */
function garbage(value: string): string {
  const random = randomBytes(value.length);
  return [...value].map((c, i) => (/[a-z]/i.test(c) ? "abcdefghijklmnopqrstuvwxyz"[(random[i] ?? 0) % 26] : /\d/.test(c) ? String((random[i] ?? 0) % 10) : c)).join("");
}

/** Forged on purpose: each one is a token that only a server that does not check would take. */
function forgeries(token: string, nowMs: number): [Alteration, string][] {
  if (!readJwt(token, nowMs)) return [["garbage", garbage(token)]];
  const [head = "", body = ""] = token.split(".");
  const signedWrongly = (text: string) => `${text}.${createHmac("sha256", randomBytes(32)).update(text).digest("base64url")}`;
  const past = Math.floor(nowMs / 1000) - 86_400;
  return [
    ["signature", signedWrongly(`${head}.${body}`)],
    ["unsigned", `${encode({ ...decode(head), alg: "none" })}.${body}.`],
    // Signed wrongly as well, since nobody but the target can sign. Taken only where neither is looked at.
    ["expired", signedWrongly(`${head}.${encode({ ...decode(body), iat: past - 60, exp: past })}`)],
  ];
}

const without = (from: Record<string, string>, name: string) => Object.fromEntries(Object.entries(from).filter(([key]) => key !== name));

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`;

/**
 * Does opening a GET address end the session? Asked as a browser would: the cookies go along and what an answer
 * sets is kept, so a session that is only given a new identifier still holds. The control stands on both sides.
 * Before, the signed-in check has to open. After, it has to stay shut when asked twice, and an error of the server
 * says nothing and is asked again. Then the account signs in once more and the whole is seen a second time, so one
 * fault of the target is never reported. The first that is seen twice ends the test: it took every sign-in that a
 * check may make. `alive`: the session can be used for what follows.
 */
async function getsThatEnd(session: IdentitySession, candidates: GetCandidate[], notes: string[], wait: (ms: number) => Promise<void>): Promise<{ gets: NonNullable<SessionFacts["gets"]>; alive: boolean }> {
  const unclear = (status: number) => status >= 500 || status === 429;
  const look = async () => {
    let got = await session.look();
    for (const pause of ERROR_PAUSES_MS.slice(0, 3)) {
      if (!unclear(got.status)) break;
      await wait(pause);
      got = await session.look();
    }
    return got;
  };
  const once = async (path: string): Promise<{ status: number; before: number; after: number } | "kept" | "unclear" | "not sent" | "not signed in"> => {
    const before = await look();
    if (!before.opened) return "not signed in";
    let status: number;
    try {
      status = await session.visit(path);
    } catch {
      return "not sent";
    }
    const after = await look();
    if (unclear(after.status)) return "unclear";
    if (after.opened) return "kept";
    const again = await look();
    if (unclear(again.status) || again.opened) return "unclear";
    return { status, before: before.status, after: again.status };
  };

  const gets = { tested: 0, ended: [] as GetEnded[] };
  const tried = candidates.slice(0, GETS_TESTED);
  if (candidates.length > tried.length) notes.push(`Only the first ${GETS_TESTED} of ${candidates.length} GET addresses that could end the session were tested.`);
  for (const [i, { path, why }] of tried.entries()) {
    const shown = path.split("?")[0] ?? path;
    const first = await once(path);
    if (first === "not signed in") {
      notes.push("The session of the check did not hold, so no more GET addresses were tested for ending it.");
      return { gets, alive: false };
    }
    if (first === "not sent") {
      notes.push(`GET ${shown} was not tested for ending the session: the request was not sent.`);
      continue;
    }
    gets.tested++;
    if (first === "kept") continue;
    if (first === "unclear") {
      notes.push(`Whether GET ${shown} ends the session could not be told: the signed-in check did not answer the same way twice after it.`);
      continue;
    }
    if (!(await session.signInAgain())) {
      notes.push(`After GET ${shown} the signed-in check no longer opened, once. It is not reported: the account could not be signed in again to see it a second time.`);
      return { gets, alive: false };
    }
    const second = await once(path);
    if (typeof second === "string") {
      notes.push(`After GET ${shown} the signed-in check no longer opened, once, and not a second time. It is not reported.`);
      if (second === "not signed in") return { gets, alive: false };
      continue;
    }
    gets.ended.push({ path, why, ...second });
    const left = tried.length - i - 1;
    if (left > 0) notes.push(`${plural(left, "more GET address was", "more GET addresses were")} not tested for ending the session: one was found, and seeing it twice took the sign-ins that a check may make.`);
    return { gets, alive: await session.signInAgain() };
  }
  return { gets, alive: true };
}

export async function checkSession(config: IdentityConfig, send: Send, now: () => number, wait?: (ms: number) => Promise<void>, getCandidates: GetCandidate[] = []): Promise<SessionFacts> {
  const session = new IdentitySession(config, send, now, () => {}, wait);
  await session.start();
  let real = session.credentials();
  const notes: string[] = [];
  const twice = async (credentials: Credentials) => (await session.opensWith(credentials)) && (await session.opensWith(credentials));
  const facts: SessionFacts = { cookies: [], credentials: [], fixation: null, basic: null, logout: null, gets: null, notes };
  if (!(await twice(real))) {
    notes.push("The session changes with every request, so nothing about it could be tested with a control.");
    return facts;
  }

  // Which of them count? One that can be left out says nothing, whatever is done to it.
  const issued = session.issuedCookies();
  const names = Object.keys(real.cookies);
  if (names.length > MAX_COOKIES) notes.push(`Only the first ${MAX_COOKIES} of ${names.length} cookies were tested.`);
  const found: { kind: "cookie" | "header"; name: string; value: string }[] = [];
  for (const name of names.slice(0, MAX_COOKIES)) {
    const needed = !(await session.opensWith({ ...real, cookies: without(real.cookies, name) }));
    if (needed) found.push({ kind: "cookie", name, value: real.cookies[name] ?? "" });
    const attributes = issued.get(name);
    if (attributes) facts.cookies.push({ name, attributes, needed });
  }
  for (const [name, value] of Object.entries(real.headers)) {
    if (!(await session.opensWith({ ...real, headers: without(real.headers, name) }))) found.push({ kind: "header", name, value });
  }
  if (found.length === 0) notes.push("No single cookie or header decides whether this account is signed in, so changed ones were not tested.");
  for (const { kind, name, value } of found) {
    const [prefix, token] = kind === "header" ? scheme(value) : ["", value];
    const accepted: Alteration[] = [];
    for (const [how, forged] of forgeries(token, now())) {
      if (forged === token) continue;
      const group = kind === "cookie" ? "cookies" : "headers";
      if (await twice({ ...real, [group]: { ...real[group], [name]: prefix + forged } })) accepted.push(how);
    }
    facts.credentials.push({ kind, name, jwt: readJwt(token, now()), accepted });
  }

  // The cookies a visitor had before signing in. If they are signed in now, so is whoever planted them.
  const before = session.cookiesBeforeSignIn();
  if (Object.keys(before).length > 0) facts.fixation = await twice({ cookies: before, headers: {} });

  if (!(await session.opensWith(real))) {
    notes.push("The real session stopped working during the test, so what the changed ones did is not reported.");
    facts.credentials = facts.credentials.map((one) => ({ ...one, accepted: [] }));
    facts.fixation = null;
    return facts;
  }

  // The account's own name and password as HTTP Basic, with no session, where a caller with neither is refused.
  // The password goes where the sign-in sends it: to the target, and nowhere else.
  if ((config.kind === "form" || config.kind === "json") && config.username && config.secret) {
    const nobody: Credentials = { cookies: {}, headers: {} };
    if (await session.opensWith(nobody)) notes.push("HTTP Basic was not tested: the signed-in check also opens without a session.");
    else facts.basic = await twice({ cookies: {}, headers: { authorization: `Basic ${Buffer.from(`${config.username}:${config.secret}`).toString("base64")}` } });
  }

  // A GET that is no sign-out and ends the session all the same. Here, after everything that needs the session as it
  // was and before the sign-out: each of them can end the session, and nothing of the scan runs after this check.
  const remade = config.kind === "form" || config.kind === "json";
  let alive = true;
  if (getCandidates.length > 0 && !remade) notes.push(`${plural(getCandidates.length, "GET address that could end the session was", "GET addresses that could end the session were")} not tested: Qaphela cannot make this kind of session again.`);
  else if (getCandidates.length > 0) {
    const tested = await getsThatEnd(session, getCandidates, notes, wait ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms))));
    facts.gets = tested.gets;
    alive = tested.alive;
    // The session may be another one now.
    real = session.credentials();
  }

  const { logoutPath, logoutMethod = "GET" } = config;
  if (!remade) notes.push("Signing out was not tested: Qaphela cannot make this kind of session again.");
  else if (!alive) notes.push("Signing out was not tested: the session of the check did not hold after the GET addresses were tested.");
  else if (!logoutPath) notes.push("Signing out was not tested: no sign-out address is set on this identity.");
  else {
    const status = await session.signOut(logoutPath, logoutMethod);
    // A refusal means nobody was signed out, so the session still working is as it should be.
    if (status >= 400) notes.push(`Signing out was not tested: ${logoutPath} answered ${status} to ${logoutMethod}.`);
    else facts.logout = { path: logoutPath, method: logoutMethod, status, ended: !(await twice(real)) };
  }
  return facts;
}
