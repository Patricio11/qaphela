import { randomBytes } from "node:crypto";
import net, { type AddressInfo, type Server } from "node:net";
import type http from "node:http";
import { afterAll, describe, expect, it } from "vitest";
import { checkHeaders, fromCache, type HeaderAnswer, type HeaderResult, internalNames, tokenParams } from "@/lib/engine/header-checks";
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

async function setup(options: { fixed?: boolean; cacheIgnoresQuery?: boolean; pentest?: boolean } = {}) {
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

function run({ base, visitor, signedIn }: { base: string; visitor: EgressServer; signedIn: EgressServer }, active = true, more: string[] = []): Promise<HeaderResult> {
  return checkHeaders({
    baseUrl: base,
    open: [`${base}/`, `${base}/about`],
    signedIn: ["/vault", "/staff", "/api/me", "/account", ...more].map((path) => ({ url: base + path, as: "carol", label: "carol", cookie: true })),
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

describe("what a penetration test of a payment system reported, in the header checks", () => {
  const docs = (at: { app: { planted: { docsToken: string } } }) => `/docs?version=2&viewtoken=${at.app.planted.docsToken}`;

  it("a header that names the machine, and a token in the address that is all that opens a page", async () => {
    const at = await setup({ pentest: true });
    const result = await run(at, true, [docs(at)]);
    expect(told(result).filter((one) => /internal-name|token-in-url/.test(one))).toEqual(["headers:internal-name / x-server-hostname", "headers:token-in-url /docs viewtoken"]);
    const named = result.findings.find(({ draft }) => draft.ruleId === "headers:internal-name")?.draft;
    expect(named).toMatchObject({ severity: "low", confidence: "medium", category: "info_leak", cwe: "CWE-200" });
    expect(named?.description).toBe("The answers carry the header x-server-hostname with the name of a machine: stgportalapp002euwest1. Seen on 2 of the 2 pages looked at.");
    const token = result.findings.find(({ draft }) => draft.ruleId === "headers:token-in-url");
    expect(token).toMatchObject({ as: null, draft: { severity: "medium", confidence: "high", verification: "verified", category: "auth", cwe: "CWE-598", location: { value: `${at.base}/docs`, param: "viewtoken" } } });
    expect(token?.draft.description).toContain("A visitor who is not signed in opened it with that address, twice (200). Without viewtoken it answered 403, and with a made-up value of the same length 403");
    expect(JSON.stringify(token?.draft.evidence)).toContain("viewtoken=<35 characters, not kept>");
    // The token itself is written nowhere, and neither is the page it opens.
    for (const secret of [at.app.planted.docsToken, ...at.app.planted.secrets]) expect(JSON.stringify(result.findings)).not.toContain(secret);
    expect(JSON.stringify(result.findings)).not.toContain("How to take a payment");
    expect(at.log.filter((entry) => entry.kind === "http").every((entry) => entry.method === "GET")).toBe(true);
  });

  it("on Recon the header is still seen, and no address is changed", async () => {
    const at = await setup({ pentest: true });
    const result = await run(at, false, [docs(at)]);
    expect(told(result).filter((one) => /internal-name|token-in-url/.test(one))).toEqual(["headers:internal-name / x-server-hostname"]);
    expect(result.requests).toBe(2);
  });

  it("neither is reported in the fixed copy, where the page asks for the session", async () => {
    const at = await setup({ pentest: true, fixed: true });
    expect(told(await run(at, true, ["/docs", docs(at)]))).toEqual([]);
  });

  it("a page that opens for any token, or without one, is not opened by the token", async () => {
    const answer = (status: number, body = "x".repeat(200)): HeaderAnswer => ({ status, headers: { "content-type": "text/html", "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff" }, body, key: "" });
    const base = "http://wharf.test";
    const url = `${base}/report?token=abcdef0123456789abcdef`;
    const check = (probe: (url: string) => HeaderAnswer) => checkHeaders({ baseUrl: base, open: [], signedIn: [{ url, as: "a", label: "alice", cookie: true }], active: true, random: () => "q1w2e3r4t5", probe: async (_as, asked) => probe(asked) });
    const rules = async (probe: (url: string) => HeaderAnswer) => (await check(probe)).findings.map(({ draft }) => draft.ruleId).filter((rule) => rule === "headers:token-in-url");
    // Any value opens it: the parameter is asked for, and not checked.
    expect(await rules((asked) => (asked.includes("token=") ? answer(200) : answer(403)))).toEqual([]);
    // It opens without: the page is public.
    expect(await rules(() => answer(200))).toEqual([]);
    // It refuses a visitor even with the token: the session is asked for too.
    expect(await rules(() => answer(302))).toEqual([]);
    // Only the real one opens it.
    expect(await rules((asked) => (asked === url ? answer(200) : answer(404, "Not found")))).toEqual(["headers:token-in-url"]);
  });

  it("a parameter is a token by its name and by the form of its value", () => {
    const names = (url: string) => tokenParams(url).map((one) => one.name);
    expect(names("https://a.test/docs?apiVersion=v2&viewtoken=bQ8Tj3MeS1qrI7wjJkjGMhuyvugYnAeeEjnC5")).toEqual(["viewtoken"]);
    expect(names("https://a.test/x?access_token=eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc123&page=2")).toEqual(["access_token"]);
    expect(names("https://a.test/x?api_key=0123456789abcdef0123&sig=a1b2c3d4e5f6a7b8c9d0")).toEqual(["api_key", "sig"]);
    for (const url of ["https://a.test/x?token=short1", "https://a.test/x?page=0123456789abcdef0123", "https://a.test/x?key=aaaaaaaaaaaaaaaaaaaaaaaa", "https://a.test/x?q=a+long+search+for+token+words+2026", "not an address"]) expect(names(url), url).toEqual([]);
  });

  it("a header names a machine by its own name, or by an address of an inner network", () => {
    expect(internalNames({ "x-server-hostname": "uatportalapp005euwest1b", server: "nginx", "content-type": "text/html" }, "uat.example.com")).toEqual([{ name: "x-server-hostname", value: "uatportalapp005euwest1b", how: "name" }]);
    expect(internalNames({ "x-backend-server": "web-03.dc1", via: "1.1 varnish", "x-upstream": "10.2.31.7:8080" }, "shop.example.com").map((one) => [one.name, one.how])).toEqual([["x-backend-server", "name"], ["x-upstream", "address"]]);
    expect(internalNames({ "x-debug": "db at gateway.shop.local failed" }, "shop.example.com")).toEqual([{ name: "x-debug", value: "db at gateway.shop.local failed", how: "address" }]);
    // The name the site is asked by is no secret, a redirect is no header about the server, and a local target says inner addresses everywhere.
    expect(internalNames({ "x-served-by-host": "shop.example.com", "x-hostname": "shop.example.com", location: "http://10.0.0.5/", "set-cookie": "node=10.0.0.5" }, "shop.example.com")).toEqual([]);
    expect(internalNames({ "x-forwarded-for": "192.168.1.20", "x-request-id": "10.1.1.1" }, "localhost")).toEqual([]);
    expect(internalNames({ "x-forwarded-for": "192.168.1.20" }, "192.168.1.5")).toEqual([]);
  });

  it("a redirect from https to plain http on the same site is seen in the answer, and not followed", async () => {
    const asked: string[] = [];
    const secure = { "content-type": "text/html", "content-security-policy": "default-src 'self'; frame-ancestors 'none'", "x-content-type-options": "nosniff", "strict-transport-security": "max-age=31536000" };
    const check = (base: string, location: string, more: Record<string, string> = secure) =>
      checkHeaders({
        baseUrl: base,
        open: [],
        signedIn: [],
        redirects: [{ url: `${base}/agentchannel/update`, as: "a", label: "alice" }, { url: `${base}/agentchannel/update?x=1`, as: "a", label: "alice" }],
        active: false,
        random: () => "q",
        probe: async (as, url) => {
          asked.push(`${as} ${url}`);
          return { status: 302, headers: { ...more, location }, body: "", key: "" };
        },
      });
    const got = await check("https://pay.test", "http://pay.test/agentchannel/update");
    expect(got.findings).toHaveLength(1);
    expect(got.findings[0]).toMatchObject({ as: "alice", draft: { ruleId: "headers:redirect-to-http", severity: "low", confidence: "high", category: "tls", cwe: "CWE-319", location: { value: "https://pay.test/agentchannel/update", param: "location" } } });
    expect(got.findings[0]?.draft.description).toBe("/agentchannel/update answered 302 and sent the browser on to http://pay.test/agentchannel/update, on this same site, without https. The redirect was read and not followed.");
    expect(got.findings[0]?.draft.severityReasons[1]).toContain("does send Strict-Transport-Security");
    // One request for the route, as the one who was sent on, and none to where the redirect points.
    expect(asked).toEqual(["a https://pay.test/agentchannel/update"]);
    expect((await check("https://pay.test", "http://pay.test/x", { "content-type": "text/html" })).findings[0]?.draft.severityReasons[1]).toContain("sends no Strict-Transport-Security");
    for (const [base, location] of [["https://pay.test", "https://pay.test/next"], ["https://pay.test", "/next"], ["https://pay.test", "http://other.test/next"], ["http://pay.test", "http://pay.test/next"]] as const) expect((await check(base, location)).findings, `${base} ${location}`).toEqual([]);
  });
});

describe("the name and the password as HTTP Basic", () => {
  const drafts = (facts: SessionFacts, identity: IdentityConfig, secondStep = false) => sessionDrafts(facts, { label: identity.label, checkUrl: identity.origin + identity.checkPath, loginUrl: identity.origin + identity.loginPath, secondStep });

  it("are found to open the signed-in check with no session, and the password is written nowhere", async () => {
    const at = await setup({ pentest: true });
    const facts = await checkSession(at.carol, at.sender(at.carol), () => NOW);
    expect(facts.basic).toBe(true);
    const found = drafts(facts, at.carol).find((one) => one.ruleId === "session:basic");
    expect(found).toMatchObject({ title: "The name and password are accepted as HTTP Basic", severity: "medium", confidence: "high", verification: "verified", category: "auth", cwe: "CWE-522", location: { value: `${at.base}/account`, param: "authorization" } });
    expect(drafts(facts, at.carol, true).find((one) => one.ruleId === "session:basic")).toMatchObject({ title: "The name and password alone sign in as HTTP Basic, past the second step", severity: "high", cwe: "CWE-308" });
    const basic = Buffer.from(`carol:${HEADER_USERS.carol}`).toString("base64");
    for (const secret of [HEADER_USERS.carol, basic, ...at.app.planted.secrets]) expect(JSON.stringify([facts, drafts(facts, at.carol), at.log])).not.toContain(secret);
    // Reads only, but for the sign-ins and the signing out that the session check does anyway.
    expect(at.app.planted.writes).toEqual(["POST /login", "POST /login", "POST /leave"]);
  });

  it("are not found where the target refuses them, and are not tried for a session that Qaphela cannot make", async () => {
    for (const options of [{ pentest: true, fixed: true }, {}]) {
      const at = await setup(options);
      const facts = await checkSession(at.carol, at.sender(at.carol), () => NOW);
      expect(facts.basic, JSON.stringify(options)).toBe(false);
      expect(drafts(facts, at.carol).map((one) => one.ruleId)).not.toContain("session:basic");
    }
    const at = await setup({ pentest: true });
    const pasted: IdentityConfig = { id: "erin", label: "erin", origin: at.base, kind: "header", headerName: "authorization", secret: "Bearer x", checkPath: "/api/me" };
    expect((await checkSession(pasted, at.sender(pasted), () => NOW).catch(() => ({ basic: null }))).basic).toBeNull();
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
