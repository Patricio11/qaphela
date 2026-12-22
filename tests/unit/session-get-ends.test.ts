import net, { type AddressInfo, type Server } from "node:net";
import type http from "node:http";
import { afterAll, describe, expect, it } from "vitest";
import { type CheckedSession, sessionDrafts } from "@/lib/engine/session-findings";
import { proxyConfigFor } from "@/lib/scan/egress";
import { namesPreference, PREFERENCE_REASON, setsPreference, SUSPECT_REASON } from "@/scanner-images/egress-proxy/guard";
import { type IdentityConfig, IdentitySession, type ReceivedResponse, type SentRequest } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, DENIED_HEADER, type ProxyLogEntry, signInWay } from "@/scanner-images/egress-proxy/proxy";
import { checkSession } from "@/scanner-images/egress-proxy/session-check";
import { createHeaderApp, HEADER_USERS } from "../fixtures/header-app.mjs";
import { testLedger } from "./write-setup";

/**
 * A GET that is no sign-out and ends the session all the same, such as an address that sets the language.
 * Against the app with a known answer, in a vulnerable and a fixed copy, through the real proxy, and then
 * against small servers made here for what the app cannot show: an error in between, and a fault that
 * happens once.
 */

const open: Server[] = [];
const listen = (server: Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
async function freePort(): Promise<number> {
  const probe = net.createServer();
  const port = await listen(probe);
  await new Promise((resolve) => probe.close(resolve));
  return port;
}
afterAll(() => {
  for (const server of open) {
    (server as http.Server).closeAllConnections?.();
    server.close();
  }
});

const NOW = Date.parse("2026-12-22T12:00:00Z");
const RULE = "session:get-terminates-session";

async function setup(fixed: boolean) {
  const port = await freePort();
  const app = createHeaderApp(port, { fixed, language: true });
  open.push(app);
  await new Promise<void>((resolve) => app.listen(port, "127.0.0.1", resolve));
  const base = `http://localhost:${port}`;
  const config = { ...proxyConfigFor({ origins: [{ host: "localhost", port }], pathPrefixes: ["/"] }), hostMap: { localhost: "127.0.0.1" }, maxRps: undefined };
  const log: ProxyLogEntry[] = [];
  const carol: IdentityConfig = { id: "carol", label: "carol", origin: base, kind: "form", loginPath: "/login", usernameField: "email", passwordField: "password", username: "carol", secret: HEADER_USERS.carol, checkPath: "/account", checkText: "Signed in as carol", logoutPath: "/leave", logoutMethod: "POST" };
  const sender = () => createSender(config, carol, (entry) => log.push(entry), undefined, signInWay(carol, testLedger().gate));
  const states: string[] = [];
  const session = new IdentitySession(carol, sender(), () => NOW, (state, detail) => states.push(`${state}: ${detail}`));
  await session.start();
  const visitor = createEgressProxy(config, (entry) => log.push(entry));
  const signedIn = createEgressProxy(config, (entry) => log.push(entry), undefined, { session });
  open.push(visitor, signedIn);
  return { app, base, log, carol, sender, session, states, visitor, signedIn };
}

const drafts = (facts: CheckedSession, identity: IdentityConfig) => sessionDrafts(facts, { label: identity.label, checkUrl: identity.origin + identity.checkPath, loginUrl: identity.origin + (identity.loginPath ?? "") });

describe("an address that sets a language or a preference", () => {
  it("is known by its name, in the path and in the route of a Yii app, and never by a parameter of a page", () => {
    for (const path of ["/site/setlanguage", "/site/setlanguage?lang=en", "/site/set-language/fr", "/api/switchLocale", "/user/change_language.php?l=de", "/index.php?r=site/setlanguage&lang=af", "/language/switch?to=nl", "/theme-toggle", "/set/theme/dark", "/setUserLocale", "/%73etlanguage"]) expect(setsPreference(path), path).toBe(true);
    for (const path of ["/", "/settings/language", "/products?lang=en", "/en/products", "/lang/en", "/blog/set-theory", "/reports/change-log", "/docs/languages", "/account?next=/site/setlanguage", "/preferences", "/%zz"]) expect(setsPreference(path), path).toBe(false);
    for (const path of ["/lang/en", "/locale/pt-BR", "/site/language/fr_FR", "/site/setlanguage"]) expect(namesPreference(path), path).toBe(true);
    for (const path of ["/language/english-lessons", "/lang/en/products", "/en", "/theme/dark-mode-guide", "/products?lang=en"]) expect(namesPreference(path), path).toBe(false);
  });
});

describe("a GET that ends the session", () => {
  it("is not opened in the middle of a scan when its name says that it sets a language, and a visitor is not held to that", async () => {
    const at = await setup(false);
    const held = await at.signedIn.ask(`${at.base}/site/setlanguage?lang=fr`);
    expect(held.headers[DENIED_HEADER]).toBe("denied");
    expect(at.log.at(-1)).toMatchObject({ decision: "deny", reason: `not opened: ${PREFERENCE_REASON}`, path: "/site/setlanguage?lang=fr" });
    expect(at.app.planted.languages).toBe(0);
    // The session of the scan holds, and the address waits for the session check.
    expect((await at.signedIn.ask(`${at.base}/account`)).body).toContain("Signed in as carol");
    expect(at.session.getsToTest()).toEqual([{ path: "/site/setlanguage?lang=fr", why: "held" }]);
    expect((await at.visitor.ask(`${at.base}/site/setlanguage?lang=fr`)).status).toBe(302);
    // An address that the guard refuses for another reason is never one for the check, whatever else it is called.
    expect((await at.signedIn.ask(`${at.base}/site/setlanguage/delete`)).headers[DENIED_HEADER]).toBe("denied");
    expect(at.session.getsToTest()).toHaveLength(1);
  });

  it("is found in the vulnerable copy, seen twice, with the request and the check before and after as evidence", async () => {
    const at = await setup(false);
    await at.signedIn.ask(`${at.base}/site/setlanguage?lang=fr`);
    await at.signedIn.ask(`${at.base}/site/setlanguage?lang=pt`);
    // This one says less by its name and is opened: the scan loses its session, signs in again and remembers the address.
    expect((await at.signedIn.ask(`${at.base}/lang/pt`)).status).toBe(302);
    expect(await at.session.verify()).toBe(true);
    expect(at.states).toEqual(["active: The session had ended. Signed in again."]);
    expect(at.session.getsToTest()).toEqual([{ path: "/site/setlanguage?lang=fr", why: "held" }, { path: "/lang/pt", why: "drop" }]);
    // From here on the scan leaves it alone, so one link cannot use up every sign-in of the account.
    const again = await at.signedIn.ask(`${at.base}/lang/pt`);
    expect(again.headers[DENIED_HEADER]).toBe("denied");
    expect(at.log.at(-1)).toMatchObject({ decision: "deny", reason: `not opened: ${SUSPECT_REASON}` });
    expect((await at.signedIn.ask(`${at.base}/account`)).body).toContain("Signed in as carol");

    const before = at.app.planted.languages;
    const facts = await checkSession(at.carol, at.sender(), () => NOW, undefined, at.session.getsToTest());
    expect(facts.gets).toEqual({ tested: 1, ended: [{ path: "/site/setlanguage?lang=fr", why: "held", status: 302, before: 200, after: 302 }] });
    expect(at.app.planted.languages - before).toBe(2);
    expect(facts.notes).toEqual(["1 more GET address was not tested for ending the session: one was found, and seeing it twice took the sign-ins that a check may make."]);
    // The sign-out is still tested, with the session made after it.
    expect(facts.logout).toMatchObject({ path: "/leave", status: 302, ended: false });

    const found = drafts(facts, at.carol).filter((one) => one.ruleId === RULE);
    expect(found).toHaveLength(1);
    expect(found[0]).toMatchObject({ title: "A GET request ends the session", severity: "low", confidence: "high", verification: "verified", category: "auth", cwe: "CWE-352", location: { kind: "url", value: `${at.base}/site/setlanguage?lang=fr`, method: "GET" } });
    expect(found[0]?.evidence).toEqual({
      kind: "http",
      request: `GET /site/setlanguage?lang=fr HTTP/1.1\nhost: ${new URL(at.base).host}\n(the session of carol)`,
      response: "HTTP 302\n\nBefore: GET /account answered 200, the signed-in page.\nAfter: GET /account answered 302, not the signed-in page. Asked twice.\nSeen twice, each time after a new sign-in. (No page is stored.)",
    });
    expect(found[0]?.description).toContain("by its name it sets a language or a preference, so it was left for this check");
    expect(found[0]?.remediation).toContain("POST");
    // The scan signed in twice (once again after /lang/pt), the check three times, and it signed out once. Nothing else was written.
    expect(at.app.planted.writes).toEqual(["POST /login", "POST /login", "POST /login", "POST /login", "POST /login", "POST /leave"]);
    for (const secret of [...at.app.planted.secrets, HEADER_USERS.carol]) expect(JSON.stringify([facts, found, at.log])).not.toContain(secret);
  });

  it("is not found in the fixed copy, where the session is made new and the signed-in user is carried over", async () => {
    const at = await setup(true);
    await at.signedIn.ask(`${at.base}/site/setlanguage?lang=fr`);
    expect((await at.signedIn.ask(`${at.base}/lang/pt`)).status).toBe(302);
    expect(await at.session.verify()).toBe(true);
    expect(at.states).toEqual([]);
    expect(at.session.getsToTest()).toEqual([{ path: "/site/setlanguage?lang=fr", why: "held" }, { path: "/lang/pt", why: "name" }]);
    const facts = await checkSession(at.carol, at.sender(), () => NOW, undefined, at.session.getsToTest());
    expect(facts.gets).toEqual({ tested: 2, ended: [] });
    expect(facts.notes).toEqual([]);
    expect(facts.logout).toMatchObject({ ended: true });
    expect(drafts(facts, at.carol).map((one) => one.ruleId)).toEqual([]);
    // One sign-in for the scan, one for the check.
    expect(at.app.planted.writes).toEqual(["POST /login", "POST /login", "POST /leave"]);
  });

  it("is not looked for where nothing of the scan points to an address", async () => {
    const at = await setup(false);
    const facts = await checkSession(at.carol, at.sender(), () => NOW);
    expect(facts.gets).toBeNull();
    expect(at.app.planted.languages).toBe(0);
    expect(drafts(facts, at.carol).map((one) => one.ruleId)).not.toContain(RULE);
  });
});

/** A server in memory: one session cookie, a check at /me, and addresses whose effect a test decides. `failing`: how many checks answer 503 after an address was opened. */
function fake(effect: (path: string, visits: number) => "ends" | "keeps", failing = 0) {
  let issued = 0;
  let valid = "";
  let toFail = 0;
  const visits = new Map<string, number>();
  const counts = { logins: 0, asked: [] as string[] };
  const send = async ({ method, path, headers }: SentRequest): Promise<ReceivedResponse> => {
    const signedIn = valid !== "" && (headers.cookie ?? "").includes(`sid=${valid}`);
    counts.asked.push(`${method} ${path}`);
    if (path === "/login" && method === "GET") return { status: 200, headers: {}, body: '<form action="/login"><input name="username"><input name="password"></form>' };
    if (path === "/login") {
      counts.logins++;
      valid = `session${++issued}value`;
      return { status: 200, headers: { "set-cookie": [`sid=${valid}; Path=/`] }, body: "" };
    }
    if (path === "/me") {
      return { status: signedIn && toFail-- > 0 ? 503 : signedIn ? 200 : 401, headers: {}, body: "" };
    }
    const n = (visits.get(path) ?? 0) + 1;
    visits.set(path, n);
    toFail = failing;
    if (signedIn && effect(path, n) === "ends") valid = "";
    return { status: 200, headers: {}, body: "" };
  };
  const config: IdentityConfig = { id: "1", label: "user A", origin: "http://a.test", kind: "form", loginPath: "/login", username: "a", secret: "password-of-a", checkPath: "/me" };
  return { send, config, counts };
}
const noWait = () => Promise.resolve();

describe("the control of that test", () => {
  it("does not take an error of the server for the end of the session", async () => {
    // The check answers 503 twice right after the address was opened, then answers as before.
    const at = fake(() => "keeps", 2);
    const facts = await checkSession(at.config, at.send, () => NOW, noWait, [{ path: "/site/setlanguage", why: "held" }]);
    expect(facts.gets).toEqual({ tested: 1, ended: [] });
    expect(at.counts.logins).toBe(1);
    // A check that keeps failing says nothing either way, and that is said.
    const down = fake(() => "keeps", 4);
    const unclear = await checkSession(down.config, down.send, () => NOW, noWait, [{ path: "/site/setlanguage", why: "held" }]);
    expect(unclear.gets).toEqual({ tested: 1, ended: [] });
    expect(unclear.notes.join(" ")).toContain("Whether GET /site/setlanguage ends the session could not be told");
    expect(drafts(unclear, down.config).map((one) => one.ruleId)).not.toContain(RULE);
  });

  it("reports nothing that happened once, goes on to the next address, and stops at the first that is seen twice", async () => {
    const at = fake((path, visits) => (path === "/once" ? (visits === 1 ? "ends" : "keeps") : path === "/always" ? "ends" : "keeps"));
    const facts = await checkSession(at.config, at.send, () => NOW, noWait, [
      { path: "/fine", why: "name" },
      { path: "/once", why: "drop" },
      { path: "/always", why: "cookie" },
      { path: "/never-asked", why: "name" },
    ]);
    expect(facts.gets).toEqual({ tested: 3, ended: [{ path: "/always", why: "cookie", status: 200, before: 200, after: 401 }] });
    expect(facts.notes).toEqual([
      "After GET /once the signed-in check no longer opened, once, and not a second time. It is not reported.",
      "1 more GET address was not tested for ending the session: one was found, and seeing it twice took the sign-ins that a check may make.",
      "Signing out was not tested: the session of the check did not hold after the GET addresses were tested.",
    ]);
    // Never more sign-ins than a check may make, so no account is locked by this.
    expect(at.counts.logins).toBe(3);
    expect(at.counts.asked).not.toContain("GET /never-asked");
    expect(drafts(facts, at.config).filter((one) => one.ruleId === RULE).map((one) => [one.ruleId, one.location.kind === "url" ? one.location.value : ""])).toEqual([[RULE, "http://a.test/always"]]);
  });

  it("opens nothing with a session that Qaphela cannot make again", async () => {
    const asked: string[] = [];
    const config: IdentityConfig = { id: "1", label: "user A", origin: "http://a.test", kind: "cookie", secret: "sid=abc123456", checkPath: "/me" };
    const facts = await checkSession(config, async ({ path, headers }) => {
      asked.push(path);
      return { status: (headers.cookie ?? "").includes("sid=abc123456") ? 200 : 401, headers: {}, body: "" };
    }, () => NOW, noWait, [{ path: "/site/setlanguage", why: "held" }]);
    expect(facts.gets).toBeNull();
    expect(asked).not.toContain("/site/setlanguage");
    expect(facts.notes).toContain("1 GET address that could end the session was not tested: Qaphela cannot make this kind of session again.");
  });
});

describe("what a scan remembers for that test", () => {
  const session = async (config: Partial<IdentityConfig> = {}) => {
    const one = new IdentitySession({ id: "1", label: "user A", origin: "http://a.test", kind: "cookie", secret: "sid=abc123456; csrf=tok123456", checkPath: "/me", ...config }, async ({ headers }) => ({ status: (headers.cookie ?? "").includes("sid=abc123456") ? 200 : 401, headers: {}, body: "" }), () => NOW);
    await one.start();
    return one;
  };

  it("an answer that takes a cookie of the session away, one address for one route, and the strongest reason", async () => {
    const one = await session();
    one.sawGet("/pages/1", ["csrf=fresh999999; Path=/"]);
    one.sawGet("/pages/2", undefined);
    one.sawGet("/lang/en", ["seen=1"]);
    one.sawGet("/switch?to=en", ["sid=deleted; Max-Age=0; Path=/"]);
    one.sawGet("/switch?to=fr", ["other=1"]);
    one.noteGet("/lang/fr", "held");
    one.noteGet("/lang/en", "drop");
    // A cookie that is only given a new value is no sign. /lang/en and /lang/fr are two addresses, /switch is one.
    expect(one.getsToTest()).toEqual([{ path: "/lang/fr", why: "held" }, { path: "/switch?to=en", why: "cookie" }, { path: "/lang/en", why: "drop" }]);
  });

  it("never an address of the identity itself, and never one that holds a secret of the session", async () => {
    const one = await session({ logoutPath: "/leave" });
    for (const path of ["/me?x=1", "/leave", "/lang/en?sid=abc123456", "/lang/fr?t=tok123456", "/lang/de"]) one.noteGet(path, "name");
    expect(one.getsToTest()).toEqual([{ path: "/lang/de", why: "name" }]);
  });

  it("the last addresses that were opened before the session was found ended, and none from before it last held", async () => {
    let valid = true;
    const one = new IdentitySession({ id: "1", label: "user A", origin: "http://a.test", kind: "cookie", secret: "sid=abc123456", checkPath: "/me" }, async ({ headers }) => ({ status: valid && (headers.cookie ?? "").includes("sid=abc123456") ? 200 : 401, headers: {}, body: "" }), () => NOW);
    await one.start();
    one.sawGet("/early", undefined);
    expect(await one.verify()).toBe(true);
    for (const path of ["/a", "/b", "/c", "/d", "/e"]) one.sawGet(path, undefined);
    valid = false;
    expect(await one.verify()).toBe(false);
    expect(one.getsToTest().map((got) => `${got.why} ${got.path}`)).toEqual(["drop /b", "drop /c", "drop /d", "drop /e"]);
    expect(["/a", "/e", "/e?x=1"].map((path) => one.suspected(path))).toEqual([false, true, false]);
  });
});

describe("the finding", () => {
  it("is one for one address, whatever the value in its query", () => {
    const facts: CheckedSession = { cookies: [], credentials: [], fixation: null, logout: null, gets: { tested: 2, ended: [{ path: "/switch?to=en", why: "drop", status: 200, before: 200, after: 401 }, { path: "/switch?to=fr", why: "drop", status: 200, before: 200, after: 401 }] } };
    const found = sessionDrafts(facts, { label: "alice", checkUrl: "https://a.test/account", loginUrl: "https://a.test/login" });
    expect(found.map((one) => one.ruleId)).toEqual([RULE]);
    expect(found[0]?.description).toContain("During the scan, the session was found ended shortly after this address was opened.");
    // Facts of a scan from before this was tested say nothing of it.
    expect(sessionDrafts({ cookies: [], credentials: [], fixation: null, logout: null }, { label: "alice", checkUrl: "https://a.test/account", loginUrl: "https://a.test/login" })).toEqual([]);
  });
});
