/**
 * The second sign-in step of a test account with authenticator codes. Is the password alone enough for
 * something private? Does a code work twice? Does an older one still work after a newer one?
 *
 * Every "it held" needs a control, because an account that is locked or an application that is slow also
 * refuses. So a fresh code has to sign in before the questions and after them. Facts come out: yes, no
 * and where. Never a code, a cookie or a token.
 *
 * Same rules as proxy.ts: no dependencies, no syntax that needs compiling.
 */
import { decodeEntities, findLoginForm, type IdentityConfig, IdentitySession, type ReceivedResponse, type Send } from "./identity.ts";
import { otpCode, otpStep, readOtpKey } from "./otp.ts";

/** An address that gave this account one of its own private texts, when it was signed in. */
export interface PrivatePage {
  path: string;
  texts: string[];
}

export interface SecondStepFacts {
  /**
   * What opened with the password alone, twice. `private`: it held a private text of the account.
   * Null: not tested. Empty: nothing opened.
   */
  skipped: { path: string; private: boolean }[] | null;
  /** True: a code signed in a second time. Null: not known. */
  reused: boolean | null;
  /** True: the code of the time step before signed in, after a newer one had. Null: not known. */
  older: boolean | null;
  /** Plain sentences on what was not tested, and why. */
  notes: string[];
}

const MOST_PAGES = 5;
/** A code that is sent this shortly before it ends can be refused for that. */
const ROOM_MS = 15_000;

class Unclear extends Error {}

export async function checkSecondStep(config: IdentityConfig, pages: PrivatePage[], send: Send, now: () => number, wait: (ms: number) => Promise<void> = (ms) => new Promise((resolve) => setTimeout(resolve, ms))): Promise<SecondStepFacts> {
  const facts: SecondStepFacts = { skipped: null, reused: null, older: null, notes: [] };
  const otp = config.otpSecret ? readOtpKey(config.otpSecret) : null;
  if (!otp || (config.kind !== "form" && config.kind !== "json")) {
    facts.notes.push("The second step was not tested: this identity has no two-factor codes.");
    return facts;
  }
  const otpField = config.otpField ?? "code";
  const session = () => new IdentitySession(config, send, now, () => {}, wait);
  const limited = (answer: ReceivedResponse) => {
    if (answer.status === 429) throw new Unclear("the application asked to wait (429)");
    return answer;
  };

  /** Sign in with one code. True: the signed-in check opened. False: the code was refused. */
  const signsIn = async (code: string): Promise<IdentitySession | null> => {
    const one = session();
    return (await one.signInWith(code)) ? one : null;
  };
  const stepNow = () => otpStep(otp, now());
  /** Wait until a time step begins, so that there is room to send its code more than once. */
  const until = async (step: number) => {
    const at = step * otp.period * 1000 + 500;
    if (now() < at) await wait(at - now());
  };

  // The password alone. A session of its own, so that nothing of a full sign-in is in it.
  const halves = await session().passwordOnly();

  // The scan and the session check signed in a moment ago, so this code and the one after it may be used up.
  // The one of `first` is never sent before the newer one.
  const first = stepNow() + 1;
  await until(first + 1);
  const newer = otpCode(otp, first + 1);
  let full: IdentitySession | null = null;
  try {
    full = await signsIn(newer);
    if (!full) throw new Unclear("a fresh code did not sign in");
  } catch (error) {
    facts.notes.push(`The second step could not be tested: ${error instanceof Error ? error.message.replace(/\.$/, "") : "no answer"}.`);
    return facts;
  }

  // Asked at once, while the code is still good.
  const ask = async (code: string, step: number): Promise<boolean | null> => {
    // Codes differ from step to step, but not always.
    if (code === otpCode(otp, stepNow()) && step !== stepNow()) return null;
    try {
      return (await signsIn(code)) !== null;
    } catch (error) {
      facts.notes.push(`A code could not be tried again: ${error instanceof Error ? error.message.replace(/\.$/, "") : "no answer"}.`);
      return null;
    }
  };
  const inTime = () => stepNow() === first + 1 && (first + 2) * otp.period * 1000 - now() > Math.min(ROOM_MS, (otp.period * 1000) / 3);
  if (inTime()) facts.reused = await ask(newer, first + 1);
  else facts.notes.push("Signing in took so long that the code had ended, so it was not tried twice.");
  // Servers take the code of the step before for people with a slow clock. Two steps back is refused for its age.
  if (stepNow() === first + 1) facts.older = await ask(otpCode(otp, first), first);
  else facts.notes.push("Signing in took so long that an older code was refused for its age, so it was not tried.");

  // The password alone, at the addresses that only the full sign-in should open.
  const visitor = { cookies: {}, headers: {} };
  const signedIn = full.credentials();
  const places: { path: string; texts: string[]; private: boolean }[] = [
    ...pages.filter((page) => page.texts.length > 0 && full.guard(page.path) === null).slice(0, MOST_PAGES).map((page) => ({ ...page, private: true })),
    ...(config.checkText ? [{ path: config.checkPath, texts: [config.checkText], private: false }] : []),
  ];
  if (places.length === 0) facts.notes.push("Whether the second step can be skipped was not tested: the identity has no private text, and no text for its signed-in check.");
  else {
    const holds = async (credentials: { cookies: Record<string, string>; headers: Record<string, string> }, place: (typeof places)[number]) => {
      const answer = limited(await full.open(place.path, credentials));
      // A page that greets somebody and asks for the code is the second step and not what is behind it.
      return answer.status >= 200 && answer.status < 300 && !findLoginForm(answer.body, otpField) && place.texts.some((text) => answer.body.includes(text) || decodeEntities(answer.body).includes(text));
    };
    try {
      const found: NonNullable<SecondStepFacts["skipped"]> = [];
      let judged = 0;
      for (const place of places) {
        if (!(await holds(signedIn, place)) || (await holds(visitor, place))) continue;
        judged++;
        for (const half of halves) {
          if (!(await holds(half, place)) || !(await holds(half, place))) continue;
          found.push({ path: place.path, private: place.private });
          break;
        }
      }
      if (judged > 0) facts.skipped = found;
      else facts.notes.push("Whether the second step can be skipped could not be tested: no address showed its text to the full sign-in and kept it from a visitor.");
    } catch (error) {
      facts.notes.push(`Whether the second step can be skipped could not be tested: ${error instanceof Error ? error.message.replace(/\.$/, "") : "no answer"}.`);
    }
  }

  // The control for what was refused, and it leaves the account with a good sign-in as its last one.
  await until(Math.max(stepNow(), first + 1) + 1);
  const still = await signsIn(otpCode(otp, stepNow())).catch(() => null);
  if (!still) {
    if (facts.reused === false) facts.reused = null;
    if (facts.older === false) facts.older = null;
    facts.notes.push("Afterwards a fresh code did not sign in either, so a refusal says nothing. The account may be locked.");
  }
  return facts;
}
