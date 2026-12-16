/**
 * The account recovery check (Phase 3D). It resets the password of one throwaway account and looks at
 * what still works afterwards. It runs inside the proxy from beginning to end: the tokens, the messages
 * and the passwords it makes up never leave this process, and only the facts do (Rule 9).
 *
 * The proof is always a sign-in with a password that was made up a moment before. The status of a reset
 * request is never proof: an application can answer 200 and do nothing, or 400 and do it.
 *
 * Every number is fixed: no guessing of tokens, no flood of messages.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import { randomBytes, randomInt } from "node:crypto";
import { CookieJar, findLoginForm, type IdentityConfig, IdentitySession, type ReceivedResponse, type Send } from "./identity.ts";
import type { FieldValue } from "./recipes.ts";
import type { RecoveryCheck, RecoveryConfig, RecoveryFacts, RecoveryResult, RecoverySend } from "./recovery-rules.ts";

export interface Mail {
  id: string;
  text: string;
  html: string;
}

export interface RecoveryTools {
  /** To the target. */
  send: Send;
  /** The messages to the throwaway account. Throws when the mailbox does not answer. */
  mail: () => Promise<Mail[]>;
  /** Called with every secret before it is used, so the log can strike it out. */
  hide: (secret: string) => void;
  now: () => number;
  wait: (ms: number) => Promise<void>;
}

/** Requests for a reset and resets, in one check. */
const MOST_REQUESTS = 20;
const MAIL_MS = 20_000;

/** Nothing can be said: the target or the mailbox did not answer, or it asked for patience. */
class Unclear extends Error {}

const decode = (html: string) => html.replace(/&#x2f;|&#47;/gi, "/").replace(/&#x3d;|&#61;|&equals;/gi, "=").replace(/&quot;/g, '"').replace(/&amp;|&#38;/g, "&");

/** The token of a message, and the host of the link it was in. */
export function tokenIn(mail: Mail, place: RecoveryConfig["token"]): { token: string; link: URL | null } | null {
  const links = [...new Set([...decode(mail.html).matchAll(/https?:\/\/[^\s"'<>]+/gi), ...mail.text.matchAll(/https?:\/\/[^\s"'<>]+/gi)].map((match) => match[0].replace(/[).,;]+$/, "")))].flatMap((link) => (URL.canParse(link) ? [new URL(link)] : []));
  if (place.place === "code") {
    // Not a part of a link, a date, a time or a longer number.
    const words = (mail.text || mail.html.replace(/<style[\s\S]*?<\/style>|<[^>]*>/gi, " ")).replace(/https?:\/\/\S+/gi, " ");
    const code = /(?<!\d|\d[.:/-])\d{4,8}(?!\d|[.:/-]\d)/.exec(words)?.[0];
    return code ? { token: code, link: links[0] ?? null } : null;
  }
  if (place.place === "query") {
    for (const link of links) {
      const token = link.searchParams.get(place.name);
      if (token) return { token, link };
    }
    return null;
  }
  const plain = (part: string) => {
    try {
      return decodeURIComponent(part);
    } catch {
      return "";
    }
  };
  const last = links.map((link) => ({ token: plain(link.pathname.split("/").filter(Boolean).at(-1) ?? ""), link })).filter((one) => one.token.length >= 16);
  return last.sort((a, b) => b.token.length - a.token.length)[0] ?? null;
}

/** Of the same shape, and not the same. */
function madeUp(token: string): string {
  const from = (set: string) => set[randomInt(set.length)] ?? "";
  for (;;) {
    const made = [...token].map((c) => (/\d/.test(c) ? from("0123456789") : /[a-f]/.test(c) ? from("abcdef") : /[a-z]/.test(c) ? from("ghijklmnopqrstuvwxyz") : /[A-Z]/.test(c) ? from("ABCDEFGHIJKLMNOPQRSTUVWXYZ") : c)).join("");
    if (made !== token) return made;
  }
}

/** Long, with every kind of character a rule may ask for. */
const newPassword = () => `Qa7!${randomBytes(15).toString("base64url")}`;

export async function checkRecovery(config: RecoveryConfig & { origin: string }, tools: RecoveryTools): Promise<RecoveryFacts> {
  const results: RecoveryResult[] = [];
  const notes: string[] = [];
  const say = (check: RecoveryCheck, outcome: RecoveryResult["outcome"], detail: string) => void results.push({ check, outcome, detail });
  const done = (worked: boolean): RecoveryFacts => ({ worked, results, notes });
  /** Run one part. What it cannot find out costs that part only. */
  const part = async (check: RecoveryCheck, run: () => Promise<void>) => {
    try {
      await run();
    } catch (error) {
      if (!(error instanceof Unclear)) throw error;
      say(check, "unknown", error.message);
    }
  };

  let failed = false;
  const send: Send = async (request) => {
    try {
      return await tools.send(request);
    } catch {
      failed = true;
      throw new Unclear("The target did not answer.");
    }
  };
  let left = MOST_REQUESTS;

  const fill = (fields: Record<string, FieldValue>, values: Record<string, string>) => Object.entries(fields).map(([name, value]): [string, FieldValue] => [name, typeof value === "string" && Object.hasOwn(values, value) ? (values[value] ?? "") : value]);
  /** Send one of the two requests. A form is opened first, for its hidden fields and its cookies. */
  const submit = async ({ path, type, fields }: RecoverySend, values: Record<string, string>, headers: Record<string, string> = {}, page = path): Promise<ReceivedResponse> => {
    if (left-- <= 0) throw new Unclear("The limit of requests for this check was reached.");
    const to = path.replace("{token}", encodeURIComponent(values["{token}"] ?? ""));
    const filled = fill(fields, values);
    const common = { accept: type === "json" ? "application/json" : "text/html", origin: config.origin, ...headers };
    let answer: ReceivedResponse;
    if (type === "json") answer = await send({ method: "POST", path: to, headers: { ...common, "content-type": "application/json" }, body: JSON.stringify(Object.fromEntries(filled)) });
    else {
      const jar = new CookieJar();
      const at = page.replace("{token}", encodeURIComponent(values["{token}"] ?? ""));
      const opened = await send({ method: "GET", path: at, headers: { accept: "text/html" } });
      jar.absorb(opened.headers["set-cookie"], tools.now());
      const body = new URLSearchParams(findLoginForm(opened.body, filled[0]?.[0] ?? "")?.hidden ?? []);
      for (const [name, value] of filled) body.set(name, value === null ? "" : String(value));
      const cookie = jar.header();
      answer = await send({ method: "POST", path: to, headers: { ...common, "content-type": "application/x-www-form-urlencoded", referer: config.origin + at.split("?")[0], ...(cookie ? { cookie } : {}) }, body: body.toString() });
    }
    if (answer.status === 429 || answer.status >= 500) throw new Unclear(`${to === path ? path : "The reset address"} answered ${answer.status}.`);
    return answer;
  };

  const seen = new Set<string>();
  const inbox = () =>
    tools.mail().catch(() => {
      throw new Unclear("The mailbox did not answer.");
    });
  const nextMail = async (): Promise<Mail> => {
    for (let waited = 0; waited <= MAIL_MS; waited += 500) {
      const fresh = (await inbox()).find((mail) => !seen.has(mail.id));
      if (fresh) {
        seen.add(fresh.id);
        return fresh;
      }
      await tools.wait(500);
    }
    throw new Unclear("No message arrived in the mailbox.");
  };
  const ask = (email: string, headers: Record<string, string> = {}) => submit(config.request, { "{email}": email }, headers);
  /** Ask for a reset of the throwaway account, and take the token out of the message. */
  const askToken = async (headers: Record<string, string> = {}) => {
    const answer = await ask(config.email, headers);
    const found = tokenIn(await nextMail(), config.token);
    if (!found) throw new Unclear("A message arrived, but no token was found where the settings say it is.");
    tools.hide(found.token);
    tools.hide(encodeURIComponent(found.token));
    return { answer, ...found };
  };
  const reset = (token: string, password: string, link: URL | null = null) =>
    submit(config.reset, { "{token}": token, "{password}": password, "{email}": config.email }, {}, link && link.origin === config.origin ? link.pathname + link.search : config.reset.path);

  /** A session signed in with this password, or null when it is refused. */
  const signIn = async (password: string): Promise<IdentitySession | null> => {
    const identity: IdentityConfig = { id: "recovery", label: "The throwaway account", origin: config.origin, ...config.signIn, username: config.email, secret: password };
    const session = new IdentitySession(identity, send, tools.now);
    failed = false;
    try {
      await session.start();
      return session;
    } catch {
      if (failed) throw new Unclear("The target did not answer a sign-in.");
      return null;
    }
  };
  let current = "";
  /** Reset with a token and look whether the new password signs in. */
  const takes = async (token: string, link: URL | null = null): Promise<boolean> => {
    const password = newPassword();
    tools.hide(password);
    await reset(token, password, link);
    if (!(await signIn(password))) return false;
    current = password;
    return true;
  };

  let first: Awaited<ReturnType<typeof askToken>>;
  const strangers = ["", ""].map(() => `qaphela-${randomBytes(6).toString("hex")}@${config.email.split("@")[1]}`);
  const answers: { known: ReceivedResponse[]; unknown: ReceivedResponse[] } = { known: [], unknown: [] };
  try {
    for (const mail of await inbox()) seen.add(mail.id);
    const wrong = newPassword();
    tools.hide(wrong);
    if (await signIn(wrong)) {
      notes.push("A made-up password signs in to the throwaway account, so a sign-in proves nothing here. Check the sign-in settings.");
      return done(false);
    }
    first = await askToken();
    answers.known.push(first.answer);
    if (!(await takes(first.token, first.link))) {
      notes.push("A reset with a fresh token did not give a password that signs in, so nothing is said about the rest. Check the recovery settings and that the throwaway account exists.");
      return done(false);
    }
  } catch (error) {
    if (!(error instanceof Unclear)) throw error;
    notes.push(`${error.message} So the recovery of the account could not be tested.`);
    return done(false);
  }

  const { token, answer } = first;
  const said = [answer.body, ...Object.values(answer.headers).flat()].join("\n");
  if (token.length < 6) say("answer", "unknown", "The code is too short to be looked for in the answer.");
  else if (said.includes(token) || said.includes(encodeURIComponent(token))) say("answer", "weak", "The answer to the request for a reset held the token that was sent to the mailbox.");
  else say("answer", "sound", "The answer to the request for a reset did not hold the token.");

  await part("reuse", async () => {
    if (await takes(token, first.link)) say("reuse", "weak", "A token that had already been used set another password, and that password signed in.");
    else say("reuse", "sound", "A used token did not work again.");
  });
  await part("made-up", async () => {
    if (config.token.place === "code" && !Object.values(config.reset.fields).includes("{email}")) throw new Unclear("A made-up code could be somebody else's, because the request does not name the account. It was not tried.");
    if (await takes(madeUp(token))) say("made-up", "weak", "A made-up token set a new password, and that password signed in.");
    else say("made-up", "sound", "A made-up token did not work.");
  });

  await part("older", async () => {
    const older = await askToken();
    answers.known.push(older.answer);
    const newer = await askToken();
    const session = await signIn(current);
    const opens = async () => {
      failed = false;
      return session !== null && (await session.opensWith(session.credentials()));
    };
    const before = await opens();
    if (!(await takes(newer.token, newer.link))) throw new Unclear("The second reset did not work, so older tokens and sessions could not be judged.");
    if (!before) say("sessions", "unknown", "No session could be kept open to look at.");
    else if ((await opens()) && (await opens())) say("sessions", "weak", "A session from before the reset still opened the signed-in page after it.");
    else say("sessions", "sound", "A session from before the reset had ended after it.");
    if (older.token === newer.token) return say("older", "unknown", "Two requests gave the same token, so there was no older one.");
    if (await takes(older.token, older.link)) say("older", "weak", "After a reset, an older token that was never used still set a new password, and that password signed in.");
    else say("older", "sound", "An older token did not work after a reset.");
  });
  if (!results.some((one) => one.check === "sessions")) say("sessions", "unknown", "The reset that should have ended the session did not take place.");

  await part("accounts", async () => {
    for (const stranger of strangers) answers.unknown.push(await ask(stranger));
    const plain = (one: ReceivedResponse) =>
      [one.status, String(one.headers.location ?? ""), one.body]
        .join(" ")
        .split(/\s+/)
        .join(" ")
        .replace(/[a-z0-9._%+-]+@[a-z0-9.-]+|[a-z0-9._+-]+%40[a-z0-9.-]+/gi, "")
        .replace(/[\w-]*\d[\w-]*/g, "");
    const [known, unknown] = [answers.known.map(plain), answers.unknown.map(plain)];
    // The status apart: the numbers were just taken out.
    const status = { known: new Set(answers.known.map((one) => one.status)), unknown: new Set(answers.unknown.map((one) => one.status)) };
    if (known.length < 2 || new Set(known).size > 1 || new Set(unknown).size > 1 || status.known.size > 1 || status.unknown.size > 1) throw new Unclear("The answers differ from one request to the next, so they could not be compared.");
    if (known[0] !== unknown[0] || [...status.known][0] !== [...status.unknown][0]) say("accounts", "weak", `For an account that exists the answer was different, twice (${[...status.known][0]}), than for one that does not, twice (${[...status.unknown][0]}).`);
    else say("accounts", "sound", "The answer was the same whether the account exists or not.");
  });

  await part("link-host", async () => {
    if (config.token.place === "code") throw new Unclear("The message holds a code and no link.");
    for (const header of ["x-forwarded-host", "host"]) {
      const named = async () => {
        const host = `qaphela-${randomBytes(6).toString("hex")}.invalid`;
        const sent = await ask(config.email, { [header]: host });
        if (sent.status >= 400) return false;
        const found = tokenIn(await nextMail(), config.token);
        if (found) tools.hide(found.token);
        return found?.link?.hostname === host;
      };
      if ((await named()) && (await named())) return say("link-host", "weak", `The link in the message led to the site that the ${header === "host" ? "Host" : "X-Forwarded-Host"} header of the request named, twice.`);
    }
    say("link-host", "sound", "The link in the message led to the application, whatever site the request named.");
  });

  // A lock or a limit would make everything above look sound.
  const stillOpen = await signIn(current).catch((error: unknown) => {
    if (error instanceof Unclear) return null;
    throw error;
  });
  if (!stillOpen) for (const one of results) if (one.outcome === "sound" && ["reuse", "made-up", "older"].includes(one.check)) Object.assign(one, { outcome: "unknown", detail: "At the end the account no longer signed in with its own password, so a refusal says nothing. It may be locked." });
  return done(true);
}
