import { cookieDrafts, toDraft } from "./header-checks";
import { roleAt, sessionCookieGives, sessionNeeds } from "./path-facts";
import type { ObservationDraft } from "./types";

/**
 * What the session check found, written down. Pure. The facts come from the egress proxy, which is the
 * only place that holds a credential, and carry names and answers, never a value.
 */

const TOOL = "session";

export interface CheckedSession {
  cookies: { name: string; attributes: string[]; needed: boolean }[];
  credentials: { kind: "cookie" | "header"; name: string; jwt: { alg: string; lifetime: number | null } | null; accepted: ("garbage" | "signature" | "unsigned" | "expired")[] }[];
  fixation: boolean | null;
  /** Absent: facts from before this was tested. */
  basic?: boolean | null;
  logout: { path: string; method: "GET" | "POST"; status: number; ended: boolean } | null;
  /** GET addresses that are no sign-out and were opened with a session made for it. Absent: facts from before this was tested. */
  gets?: { tested: number; ended: { path: string; why: "held" | "cookie" | "drop" | "name"; status: number; before: number; after: number }[] } | null;
}

/** Longer than a working day: a stolen token outlives the session it was stolen from. */
const LONG = 24 * 60 * 60;
const SHEET = "https://cheatsheetseries.owasp.org/cheatsheets";

function span(seconds: number): string {
  const [n, unit] = seconds >= 2 * 86_400 ? [Math.round(seconds / 86_400), "days"] : [Math.round(seconds / 3600), "hours"];
  return `${n} ${unit}`;
}

export function sessionDrafts(facts: CheckedSession, who: { label: string; checkUrl: string; loginUrl: string; /** The identity signs in with a second step. */ secondStep?: boolean }): ObservationDraft[] {
  const out: ObservationDraft[] = [];
  const check = new URL(who.checkUrl);
  const asked = (note: string) => `GET ${check.pathname}${check.search} HTTP/1.1\nhost: ${check.host}\n(${note})`;
  const add = (d: Omit<Parameters<typeof toDraft>[1], "confidence" | "url" | "category" | "verified"> & { url?: string; verified?: boolean }) => out.push(toDraft(TOOL, { confidence: "high", url: who.checkUrl, category: "auth", verified: true, ...d }));

  for (const cookie of facts.cookies.filter((one) => one.needed)) {
    for (const draft of cookieDrafts(cookie, { url: who.loginUrl, secure: who.loginUrl.startsWith("https:"), certain: true })) {
      out.push(toDraft(TOOL, { ...draft, rule: draft.rule.replace("headers:", "session:"), request: `(the sign-in of ${who.label})`, response: `set-cookie: ${[`${cookie.name}=****`, ...cookie.attributes].join("; ")}` }));
    }
  }

  for (const { kind, name, jwt, accepted } of facts.credentials) {
    const place = kind === "cookie" ? `the cookie ${name}` : `the header ${name}`;
    if (accepted.length > 0) {
      const how = {
        garbage: "random characters of the same length",
        signature: "the same token with a wrong signature",
        unsigned: "the same token with its signature removed and alg set to none",
        expired: "a token that says it ended yesterday, with a wrong signature",
      };
      add({
        rule: "session:forged",
        family: "session-forged",
        title: "A made-up session is accepted",
        cwe: jwt ? "CWE-347" : "CWE-287",
        severity: "critical",
        reasons: [jwt ? "Anyone can write a token with any user's name in it and be that user." : "Anyone can be signed in without an account."],
        param: name,
        description: `The signed-in check opened, twice each, with ${place} holding ${accepted.map((one) => how[one]).join("; and ")}. Without ${kind === "cookie" ? "the cookie" : "the header"} it refuses, so the server looks at it and does not check it.`,
        remediation: jwt ? "Verify the signature of every token before reading anything from it, with a fixed list of algorithms that does not hold none. Then check that it has not ended." : "Look the session up in the server's own store, and refuse one that is not there.",
        reference: jwt ? `${SHEET}/JSON_Web_Token_for_Java_Cheat_Sheet.html` : `${SHEET}/Session_Management_Cheat_Sheet.html`,
        request: asked(`${place} holds ${how[accepted[0] ?? "garbage"]}`),
        response: "The signed-in page. (Not stored.)",
      });
    }
    if (jwt && (jwt.lifetime === null || jwt.lifetime > LONG)) {
      add({
        rule: "session:lifetime",
        family: "session-lifetime",
        title: jwt.lifetime === null ? "A session token never ends" : "A session token is valid for a long time",
        cwe: "CWE-613",
        severity: jwt.lifetime === null ? "medium" : "low",
        reasons: ["Whoever gets hold of the token can use it until it ends.", "Read from the token itself. Whether the server can end it earlier is told by the sign-out test."],
        param: name,
        description: jwt.lifetime === null ? `The token in ${place} has no end date.` : `The token in ${place} is valid for ${span(jwt.lifetime)}.`,
        remediation: "Let the token end after minutes or hours, and renew it with a refresh token that the server can withdraw.",
        reference: `${SHEET}/Session_Management_Cheat_Sheet.html`,
        request: `(the sign-in of ${who.label})`,
        response: `alg: ${jwt.alg}\nexp: ${jwt.lifetime === null ? "not set" : `${jwt.lifetime} seconds after it was issued`}`,
      });
    }
  }

  if (facts.fixation) {
    add({
      rule: "session:fixation",
      family: "session-fixation",
      title: "The session keeps its identifier when someone signs in",
      cwe: "CWE-384",
      severity: "high",
      reasons: ["Someone who can plant a cookie in a victim's browser is signed in as soon as the victim is.", "Planting one takes another flaw, or shared use of a computer."],
      param: "",
      url: who.loginUrl,
      description: `The cookies that ${who.label} had before the password was sent were signed in afterwards, on their own, twice.`,
      remediation: "Make a new session identifier at every sign-in, and forget the old one.",
      reference: "https://owasp.org/www-community/attacks/Session_fixation",
      request: asked(`only the cookies from before ${who.label} signed in`),
      response: "The signed-in page. (Not stored.)",
    });
  }

  if (facts.basic) {
    add({
      rule: "session:basic",
      family: "session-basic",
      title: who.secondStep ? "The name and password alone sign in as HTTP Basic, past the second step" : "The name and password are accepted as HTTP Basic",
      cwe: who.secondStep ? "CWE-308" : "CWE-522",
      severity: who.secondStep ? "high" : "medium",
      reasons: [
        ...(who.secondStep ? [`${who.label} signs in with a second step, and this way in asked for none: the password alone was enough.`] : []),
        "The password then travels with every request and not once. Base64 is a way of writing it, not a way of hiding it, so every proxy that looks into the traffic and every log that keeps headers holds it.",
        "What slows guessing at the sign-in form, such as a lock after wrong passwords or a CAPTCHA, was not tested here and often does not stand before this way in.",
      ],
      param: "authorization",
      description: `The signed-in check refuses a caller without a session. With the name and the password of ${who.label} in an Authorization: Basic header, and no session, it opened, twice. Only the account's own password was sent, and only to the target.`,
      remediation: "Do not take HTTP Basic. Let a caller sign in once and carry a session or a token that ends and can be withdrawn, and for other systems use a key that is made for them and can be made new. Refuse an Authorization: Basic header in the application, or in the proxy in front of it.",
      reference: `${SHEET}/Authentication_Cheat_Sheet.html`,
      request: asked(`Authorization: Basic with the name and password of ${who.label}, and no session`),
      response: "The signed-in page. (Not stored.)",
    });
  }

  if (facts.logout && !facts.logout.ended) {
    const { path, method, status } = facts.logout;
    add({
      rule: "session:logout",
      family: "session-logout",
      title: "Signing out does not end the session on the server",
      cwe: "CWE-613",
      severity: "medium",
      reasons: ["A stolen session keeps working after its owner has signed out."],
      param: "",
      url: new URL(path, who.checkUrl).toString(),
      method,
      description: `${who.label} signed out with ${method} ${path}, which answered ${status}. The session from before then still opened the signed-in check, twice.`,
      remediation: "End the session on the server when someone signs out. With tokens that the server does not store, keep a list of withdrawn ones until they end, and let them end soon.",
      reference: `${SHEET}/Session_Management_Cheat_Sheet.html`,
      request: asked(`the session of ${who.label} from before signing out`),
      response: "The signed-in page. (Not stored.)",
    });
  }
  // One finding for one address, whatever the language or the value in its query was.
  const seen = new Set<string>();
  for (const { path, why, status, before, after } of facts.gets?.ended ?? []) {
    const url = new URL(path, who.checkUrl);
    const route = `${url.pathname}?${[...new Set(url.searchParams.keys())].sort().join("&")}`;
    if (seen.has(route)) continue;
    seen.add(route);
    const how = {
      held: " The scan itself did not open this address: by its name it sets a language or a preference, so it was left for this check.",
      cookie: " During the scan, an answer of this address took a cookie of the session away.",
      drop: " During the scan, the session was found ended shortly after this address was opened.",
      name: "",
    };
    const checked = `GET ${check.pathname}${check.search}`;
    add({
      rule: "session:get-terminates-session",
      family: "session-get-ends",
      title: "A GET request ends the session",
      cwe: "CWE-352",
      severity: "low",
      reasons: [
        "Any page on any site can make the browser of a signed-in person open this address, with a picture or a link, and that person is signed out. A GET carries no token of a form, so the application cannot tell.",
        "It costs the person their work in progress and nothing else: nothing is read and nothing is changed by it.",
        "The address does not say that it signs out, so a link checker, a browser that loads pages ahead or a scan ends the session the same way.",
      ],
      param: "",
      url: url.toString(),
      route: url.toString(),
      method: "GET",
      description: `${who.label} was signed in: ${checked} answered ${before} with the signed-in page. Then GET ${url.pathname}${url.search} was opened with that session and answered ${status}. After it, ${checked} answered ${after} and was no longer the signed-in page, asked twice. What the answers set was kept, as a browser keeps it, so a session that was only given a new identifier would have held. Seen twice, each time after a new sign-in.${how[why]}`,
      remediation: "Do not end the session, and do not lose who is signed in, in a request that only sets a language or a preference: where the session is given a new identifier there, carry the signed-in user over. Let only a POST with the token of its form end a session, and let no GET change what the server keeps.",
      reference: `${SHEET}/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html`,
      request: `GET ${url.pathname}${url.search} HTTP/1.1\nhost: ${url.host}\n(the session of ${who.label})`,
      response: `HTTP ${status}\n\nBefore: ${checked} answered ${before}, the signed-in page.\nAfter: ${checked} answered ${after}, not the signed-in page. Asked twice.\nSeen twice, each time after a new sign-in. (No page is stored.)`,
    });
  }
  // For attack paths: a session that does not end at sign-out is worth more to whoever holds its cookie.
  const held = sessionNeeds(check.origin, facts.cookies.filter((one) => one.needed).map((one) => one.name));
  return out.map((draft) => {
    if (draft.ruleId === "session:logout" && held) return { ...draft, facts: held };
    // Whoever makes up a session is signed in. The cookie of the session, read by a script, is a session too.
    if (draft.ruleId === "session:forged") return { ...draft, facts: { gives: [roleAt(check.origin)] } };
    const cookie = draft.ruleId === "session:cookie-httponly" && draft.location.kind === "url" ? sessionCookieGives(check.origin, draft.location.param ?? "") : undefined;
    return cookie ? { ...draft, facts: cookie } : draft;
  });
}

/** What the test of the second sign-in step found, as the proxy says it. */
export interface CheckedSecondStep {
  skipped: { path: string; private: boolean }[] | null;
  reused: boolean | null;
  older: boolean | null;
}

const MFA_SHEET = `${SHEET}/Multifactor_Authentication_Cheat_Sheet.html`;

export function secondStepDrafts(facts: CheckedSecondStep, who: { label: string; origin: string; loginUrl: string }): ObservationDraft[] {
  const out: ObservationDraft[] = [];
  const add = (d: Pick<Parameters<typeof toDraft>[1], "rule" | "title" | "cwe" | "severity" | "reasons" | "url" | "description" | "remediation" | "request" | "response">) =>
    out.push(toDraft(TOOL, { confidence: "high", category: "auth", verified: true, param: "", family: d.rule.replace(":", "-"), reference: MFA_SHEET, ...d }));

  const [first] = facts.skipped ?? [];
  if (facts.skipped && first) {
    const paths = facts.skipped.map((one) => one.path.split("?")[0] ?? one.path);
    const hidden = facts.skipped.some((one) => one.private);
    add({
      rule: "session:second-step-skipped",
      title: "The second sign-in step can be skipped",
      cwe: "CWE-304",
      severity: "high",
      reasons: ["Whoever knows the password needs no code.", hidden ? "A private text of the account was in the answer." : "The page that shows who is signed in opened."],
      url: new URL(first.path, who.origin).toString(),
      description: `${who.label} sent its password and no code. What that gave opened ${paths.join(", ")}, twice, with ${hidden ? "a private text of the account" : "the text that only a signed-in user sees"}. A visitor does not get it, and the full sign-in does.`,
      remediation: "Treat the account as signed out until the code was accepted, and check that on the server for every page and every API address. Give the full session only after the second step.",
      request: `GET ${paths[0]} HTTP/1.1\nhost: ${new URL(who.origin).host}\n(the session after the password, before the code)`,
      response: "The signed-in page. (Not stored.)",
    });
  }
  if (facts.reused) {
    add({
      rule: "session:code-reuse",
      title: "A two-factor code works twice",
      cwe: "CWE-294",
      severity: "medium",
      reasons: ["Someone who sees a code being typed can use it as well, as long as it is valid.", "They need the password too."],
      url: who.loginUrl,
      description: `${who.label} signed in with a code, and then a second time, in a new session, with the same code.`,
      remediation: "Remember the time step of the last code that was accepted for each account, and refuse that one and every one before it (RFC 6238, section 5.2).",
      request: `(the sign-in of ${who.label}, with a code that had just been used)`,
      response: "Signed in.",
    });
  } else if (facts.older) {
    add({
      rule: "session:code-older",
      title: "An older two-factor code works after a newer one",
      cwe: "CWE-294",
      severity: "low",
      reasons: ["A code that was seen and not used stays good for a little longer than it has to.", "They need the password too, and have about a minute."],
      url: who.loginUrl,
      description: `${who.label} signed in with a code. After that, the code of the time step before it, which had not been used, signed in as well.`,
      remediation: "Remember the time step of the last code that was accepted for each account, and refuse every code from before it.",
      request: `(the sign-in of ${who.label}, with the code of the time step before)`,
      response: "Signed in.",
    });
  }
  return out;
}
