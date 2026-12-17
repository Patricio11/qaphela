import { randomBytes } from "node:crypto";
import net, { type AddressInfo, type Server } from "node:net";
import type http from "node:http";
import { afterAll, describe, expect, it } from "vitest";
import { checkHeaders, fromCache, type HeaderAnswer, type HeaderResult } from "@/lib/engine/header-checks";
import { sessionDrafts } from "@/lib/engine/session-findings";
import { proxyConfigFor } from "@/lib/scan/egress";
import { type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, signInWay, DENIED_HEADER, type EgressServer, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";
import { checkSession, readJwt, type SessionFacts } from "@/scanner-images/egress-proxy/session-check";
import { createHeaderApp, HEADER_USERS } from "../fixtures/header-app.mjs";

/**
 * The header and session checks against an app with a known answer, in a vulnerable and a fixed copy,
 * through the real proxy. Real sockets, no Docker. The fixed copy is what measures false alarms.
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

const NOW = Date.parse("2026-12-15T12:00:00Z");

async function setup(options: { fixed?: boolean; cacheIgnoresQuery?: boolean } = {}) {
  const port = await freePort();
  const app = createHeaderApp(port, options);
  open.push(app);
  await new Promise<void>((resolve) => app.listen(port, "127.0.0.1", resolve));
  const base = `http://localhost:${port}`;
  const config = { ...proxyConfigFor({ origins: [{ host: "localhost", port }], pathPrefixes: ["/"] }), hostMap: { localhost: "127.0.0.1" }, maxRps: undefined };
  const log: ProxyLogEntry[] = [];
  const carol: IdentityConfig = { id: "carol", label: "carol", origin: base, kind: "form", loginPath: "/login", usernameField: "email", passwordField: "password", username: "carol", secret: HEADER_USERS.carol, checkPath: "/account", checkText: "Signed in as carol", logoutPath: "/leave", logoutMethod: "POST" };
  const dave: IdentityConfig = { id: "dave", label: "dave", origin: base, kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", username: "dave", secret: HEADER_USERS.dave, checkPath: "/api/me" };
  const sender = (identity: IdentityConfig) => createSender(config, identity, (entry) => log.push(entry), undefined, signInWay(identity, testLedger().gate));
  const session = new IdentitySession(carol, sender(carol), () => NOW);
  await session.start();
  const visitor = createEgressProxy(config, (entry) => log.push(entry));
  const signedIn = createEgressProxy(config, (entry) => log.push(entry), undefined, { session });
  open.push(visitor, signedIn);
  return { app, base, port, log, carol, dave, sender, visitor, signedIn };
}

function run({ base, visitor, signedIn }: { base: string; visitor: EgressServer; signedIn: EgressServer }, active = true): Promise<HeaderResult> {
  return checkHeaders({
    baseUrl: base,
    open: [`${base}/`, `${base}/about`],
    signedIn: ["/vault", "/staff", "/api/me", "/account"].map((path) => ({ url: base + path, as: "carol", label: "carol", cookie: true })),
    active,
    random: () => `q${randomBytes(5).toString("hex")}`,
    probe: async (as, url, headers, key): Promise<HeaderAnswer> => {
      const got = await (as === null ? visitor : signedIn).probe(url, headers, key);
      return { ...got, ...(got.headers[DENIED_HEADER] === undefined ? {} : { blocked: "the proxy answered" }) };
    },
  });
}

const told = (result: HeaderResult) => result.findings.map(({ draft }) => `${draft.ruleId} ${draft.location.kind === "url" ? `${new URL(draft.location.value).pathname} ${draft.location.param ?? ""}`.trim() : ""}`).sort();

describe("the header checks", () => {
  it("find every planted flaw in the vulnerable copy, with proof, and only read", async () => {
    const at = await setup();
    const result = await run(at);
    expect(told(result)).toEqual(
      [
        "headers:bypass /staff referer",
        "headers:bypass /staff x-forwarded-for",
        "headers:bypass /vault x-original-url",
        "headers:cache-poisoning / x-forwarded-host",
        "headers:cors /api/me origin",
        "headers:csp /",
        "headers:framing / x-frame-options",
        "headers:host / host",
        "headers:nosniff / x-content-type-options",
      ].sort(),
    );
    const cors = result.findings.find(({ draft }) => draft.ruleId === "headers:cors");
    expect(cors).toMatchObject({ as: "carol", draft: { severity: "high" } });
    // The cache really was poisoned, on our own key. No visitor was given it, and none is now.
    expect(at.app.planted.poisoned).toBe(0);
    expect((await at.visitor.ask(`${at.base}/`)).body).not.toContain(".invalid");
    // The one write is the sign-in of the test itself.
    expect(at.app.planted.writes).toEqual(["POST /login"]);
    expect(at.log.filter((entry) => entry.kind === "http").every((entry) => entry.method === "GET")).toBe(true);
    // Whose page it was is said. What was on it is not kept.
    expect(JSON.stringify(result.findings)).not.toContain("silver");
    for (const secret of at.app.planted.secrets) expect(JSON.stringify(result.findings)).not.toContain(secret);
  });

  it("report nothing in the fixed copy", async () => {
    const at = await setup({ fixed: true });
    const result = await run(at);
    expect(told(result)).toEqual([]);
    expect(result.requests).toBeGreaterThan(40);
  });

  it("hold back where a cache does not look at the query, and say so", async () => {
    const at = await setup({ cacheIgnoresQuery: true });
    const result = await run(at);
    expect(result.notes.join()).toContain("came from a cache that does not look at the query");
    expect(told(result).filter((one) => /cache-poisoning|headers:host/.test(one))).toEqual([]);
    expect((await at.visitor.ask(`${at.base}/`)).body).not.toContain(".invalid");
    expect(at.app.planted.poisoned).toBe(0);
  });

  it("send no test header on Recon, and still look at the answers", async () => {
    const at = await setup();
    const result = await run(at, false);
    expect(told(result)).toEqual(["headers:csp /", "headers:framing / x-frame-options", "headers:nosniff / x-content-type-options"]);
    expect(result.requests).toBe(2);
  });

  it("file what ZAP also reports under ZAP's own name, so it is one finding", async () => {
    const { normaliseZap } = await import("@/lib/engine/normalisers/zap");
    const at = await setup();
    const result = await run(at, false);
    const alert = (pluginId: number, cwe: number, param: string) => ({ pluginId, alertRef: String(pluginId), name: "x", risk: 2, confidence: 3, cwe, description: "", solution: "", references: [], otherInfo: "", count: 1, instances: [{ uri: `${at.base}/`, method: "GET", param, attack: "", evidence: "", otherInfo: "", requestHeader: "", requestBody: "", responseHeader: "", responseBody: "" }] });
    const zap = normaliseZap([alert(10038, 693, ""), alert(10020, 1021, "x-frame-options"), alert(10021, 693, "x-content-type-options")] as unknown as Parameters<typeof normaliseZap>[0], { origins: [{ host: "localhost", port: at.port }], pathPrefixes: ["/"] });
    expect(zap.drafts.map((d) => d.fingerprint).sort()).toEqual(result.findings.map(({ draft }) => draft.fingerprint).sort());
  });

  it("know an answer from a cache by what caches say", () => {
    const answer = (headers: Record<string, string>): HeaderAnswer => ({ status: 200, headers, body: "", key: "" });
    const hits: Record<string, string>[] = [{ age: "12" }, { "x-cache": "HIT" }, { "x-cache": "Hit from cloudfront" }, { "cf-cache-status": "HIT" }, { "x-nextjs-cache": "STALE" }, { "cache-status": "ExampleCache; hit" }];
    for (const headers of hits) expect(fromCache(answer(headers)), JSON.stringify(headers)).toBe(true);
    const misses: Record<string, string>[] = [{}, { age: "0" }, { "x-cache": "MISS" }, { "cf-cache-status": "DYNAMIC" }, { "cache-control": "max-age=60, stale-while-revalidate=5" }];
    for (const headers of misses) expect(fromCache(answer(headers)), JSON.stringify(headers)).toBe(false);
  });
});

describe("a probe", () => {
  it("always carries a cache key of the proxy's own, also when the address has a query", async () => {
    const at = await setup();
    const first = await at.visitor.probe(`${at.base}/about?a=%20b&c`, { "x-forwarded-host": "x.invalid" });
    expect(first.status).toBe(200);
    expect(at.log.at(-1)?.path).toBe(`/about?a=%20b&c&qaphela=${first.key}`);
    const again = await at.visitor.probe(`${at.base}/about`, {}, first.key);
    expect(again.key).toBe(first.key);
    await expect(at.visitor.probe(`${at.base}/about`, {}, "made-up")).rejects.toThrow("not made by this proxy");
  });

  it("cannot be used to leave the scope, name a real site, set another header or write", async () => {
    const at = await setup();
    const before = at.log.filter((entry) => entry.decision === "allow").length;
    const asked: Record<string, string>[] = [{ "x-forwarded-host": "elsewhere.example" }, { forwarded: "host=elsewhere.example" }, { host: "elsewhere.example" }, { "x-original-url": "http://elsewhere.example/" }, { "x-original-url": "/x?_method=DELETE" }, { "x-forwarded-for": "8.8.8.8" }];
    for (const headers of asked) {
      expect((await at.visitor.probe(`${at.base}/`, headers)).headers[DENIED_HEADER], JSON.stringify(headers)).toBe("denied");
    }
    // Signed in, the guard still stands.
    expect((await at.signedIn.probe(`${at.base}/about`, { "x-original-url": "/logout" })).headers[DENIED_HEADER]).toBe("denied");
    expect((await at.visitor.probe("http://elsewhere.example/")).headers[DENIED_HEADER]).toBe("denied");
    await expect(at.visitor.probe(`${at.base}/`, { "x-http-method-override": "DELETE" })).rejects.toThrow("does not set the header");
    await expect(at.visitor.probe(`${at.base}/`, { cookie: "sid=1" })).rejects.toThrow("does not set the header");
    expect(at.log.filter((entry) => entry.decision === "allow").length).toBe(before);
  });
});

describe("the session check", () => {
  const drafts = (facts: SessionFacts, identity: IdentityConfig) => sessionDrafts(facts, { label: identity.label, checkUrl: identity.origin + identity.checkPath, loginUrl: identity.origin + identity.loginPath });
  const rules = (facts: SessionFacts, identity: IdentityConfig) => drafts(facts, identity).map((d) => d.ruleId).sort();

  it("finds a kept identifier, missing flags and a sign-out that ends nothing", async () => {
    const at = await setup();
    const facts = await checkSession(at.carol, at.sender(at.carol), () => NOW);
    expect(facts).toMatchObject({ cookies: [{ name: "sid", attributes: ["Path=/"], needed: true }], credentials: [{ kind: "cookie", name: "sid", jwt: null, accepted: [] }], fixation: true, logout: { path: "/leave", method: "POST", status: 302, ended: false }, notes: [] });
    expect(rules(facts, at.carol)).toEqual(["session:cookie-httponly", "session:cookie-samesite", "session:fixation", "session:logout"]);
    expect(drafts(facts, at.carol).find((d) => d.ruleId === "session:logout")?.location).toMatchObject({ method: "POST", value: `${at.base}/leave` });
    expect(at.app.planted.logouts).toBe(1);
    // One sign-in for the scan and one for this check, and one signing out. Nothing else was written.
    expect(at.app.planted.writes).toEqual(["POST /login", "POST /login", "POST /leave"]);
    for (const secret of [...at.app.planted.secrets, HEADER_USERS.carol]) expect(JSON.stringify([facts, drafts(facts, at.carol), at.log])).not.toContain(secret);
  });

  it("finds a token whose signature nobody checks, and that never ends", async () => {
    const at = await setup();
    const facts = await checkSession(at.dave, at.sender(at.dave), () => NOW);
    expect(facts.credentials).toEqual([{ kind: "header", name: "authorization", jwt: { alg: "HS256", lifetime: null }, accepted: ["signature", "unsigned", "expired"] }]);
    expect(facts.notes).toEqual(["Signing out was not tested: no sign-out address is set on this identity."]);
    expect(drafts(facts, at.dave).map((d) => [d.ruleId, d.severity])).toEqual([["session:forged", "critical"], ["session:lifetime", "medium"]]);
    for (const secret of at.app.planted.secrets) expect(JSON.stringify([facts, drafts(facts, at.dave)])).not.toContain(secret);
  });

  it("reports nothing in the fixed copy, and proves that signing out works there", async () => {
    const at = await setup({ fixed: true });
    const carol = await checkSession(at.carol, at.sender(at.carol), () => NOW);
    expect(carol).toMatchObject({ fixation: false, logout: { ended: true }, credentials: [{ accepted: [] }] });
    expect(rules(carol, at.carol)).toEqual([]);
    const dave = await checkSession(at.dave, at.sender(at.dave), () => NOW);
    expect(dave.credentials).toEqual([{ kind: "header", name: "authorization", jwt: { alg: "HS256", lifetime: 3600 }, accepted: [] }]);
    expect(rules(dave, at.dave)).toEqual([]);
  });

  it("does not sign out of a session it cannot make again", async () => {
    const at = await setup();
    const copied: IdentityConfig = { ...at.carol, kind: "cookie", secret: `sid=${at.app.planted.secrets[0]}` };
    const facts = await checkSession(copied, at.sender(copied), () => NOW);
    expect(facts.logout).toBeNull();
    expect(facts.notes.join()).toContain("cannot make this kind of session again");
    expect(at.app.planted.logouts).toBe(0);
  });

  it("does not blame a token that decides nothing, or a sign-out that was refused", async () => {
    const at = await setup();
    const idle: IdentityConfig = { ...at.carol, logoutPath: "/nowhere" };
    const facts = await checkSession(idle, at.sender(idle), () => NOW);
    expect(facts.logout).toBeNull();
    expect(facts.notes).toEqual(["Signing out was not tested: /nowhere answered 404 to POST."]);
    // A server that opens for a token or for a cookie: taking either away changes nothing, so neither is judged.
    const both = (request: { headers: Record<string, string> }) => Promise.resolve({ status: request.headers.authorization || request.headers.cookie ? 200 : 401, headers: {}, body: "" });
    const twoWays: IdentityConfig = { ...at.carol, kind: "browser", checkText: undefined, secret: JSON.stringify({ cookies: "sid=abcdef12", headers: { authorization: "Bearer abcdef123456" } }) };
    const loose = await checkSession(twoWays, both, () => NOW);
    expect(loose.credentials).toEqual([]);
    expect(loose.notes.join()).toContain("No single cookie or header decides");
  });

  it("reads a token's end from the token", () => {
    const token = (claims: object) => `${Buffer.from('{"alg":"RS256"}').toString("base64url")}.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;
    expect(readJwt(token({ iat: 100, exp: 700 }), NOW)).toEqual({ alg: "RS256", lifetime: 600 });
    expect(readJwt(token({ exp: NOW / 1000 + 60 }), NOW)).toEqual({ alg: "RS256", lifetime: 60 });
    expect(readJwt(token({}), NOW)).toEqual({ alg: "RS256", lifetime: null });
    expect(readJwt("not.a.token", NOW)).toBeNull();
  });
});
