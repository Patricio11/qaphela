import { X509Certificate } from "node:crypto";
import http from "node:http";
import https from "node:https";
import net, { type AddressInfo } from "node:net";
import tls from "node:tls";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { systemClock } from "@/lib/clock";
import { createScanAuthority } from "@/scanner-images/egress-proxy/certs";
import { CookieJar, findLoginForm, guardReason, visitorGuardReason, type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { ACTIVE_NEVER_REASON, ACTIVE_PREFERENCE_REASON, ACTIVE_REASON, activeRefusal, openableChange, REAL_WORLD_REASON } from "@/scanner-images/egress-proxy/guard";
import { readActiveRules } from "@/lib/targets/active-rules";
import { createEgressProxy, createSender, signInWay, type ProxyConfig, type ProxyLogEntry, type RecordedExchange } from "@/scanner-images/egress-proxy/proxy";
import { testLedger } from "./write-setup";

/** The proxy inside TLS and signed in. Real sockets, no Docker. */

const listen = (server: net.Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
const NOW = systemClock.now();

interface Reply {
  status: number;
  headers: http.IncomingHttpHeaders;
  body: string;
}

/** A request through the proxy: plain for http, a tunnel with TLS inside for https. `ca` makes the tool check the certificate. */
async function ask(proxyPort: number, url: string, options: { method?: string; headers?: Record<string, string>; ca?: string } = {}): Promise<Reply> {
  const target = new URL(url);
  const read = (res: http.IncomingMessage, resolve: (reply: Reply) => void) => {
    let body = "";
    res.on("data", (chunk) => (body += chunk));
    res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, body }));
  };
  const { method = "GET", headers = {} } = options;
  if (target.protocol === "http:") {
    return new Promise((resolve, reject) => {
      http.request({ host: "127.0.0.1", port: proxyPort, method, path: url, headers: { host: target.host, ...headers }, agent: false }, (res) => read(res, resolve)).on("error", reject).end();
    });
  }
  return new Promise((resolve, reject) => {
    http
      .request({ host: "127.0.0.1", port: proxyPort, method: "CONNECT", path: target.host, agent: false })
      .on("connect", (res, socket) => {
        if (res.statusCode !== 200) return resolve({ status: res.statusCode ?? 0, headers: res.headers, body: "" });
        const secure = tls.connect({ socket, servername: target.hostname, ...(options.ca ? { ca: options.ca } : {}) });
        secure.on("error", reject);
        http
          .request({ createConnection: () => secure, method, path: target.pathname + target.search, headers: { host: target.host, connection: "close", ...headers } }, (r) => read(r, resolve))
          .on("error", reject)
          .end();
      })
      .on("error", reject)
      .end();
  });
}

describe("the scan's certificate authority", () => {
  it("makes certificates a strict client accepts for the registered name, and for no other", () => {
    const authority = createScanAuthority(NOW);
    const ca = new X509Certificate(authority.caPem);
    expect(ca.ca).toBe(true);
    expect(ca.verify(ca.publicKey)).toBe(true);
    expect(new Date(ca.validTo).getTime() - NOW.getTime()).toBeLessThan(3 * 24 * 60 * 60 * 1000);
    expect(authority.contextFor("app.test")).toBe(authority.contextFor("app.test"));
    expect(createScanAuthority(NOW).caPem).not.toBe(authority.caPem);
  });
});

describe("inside TLS", () => {
  const seen: { method: string; url: string; host: string }[] = [];
  const log: ProxyLogEntry[] = [];
  let upstream: https.Server;
  let proxy: http.Server;
  let upstreamPort = 0;
  let proxyPort = 0;
  const authority = createScanAuthority(NOW);

  beforeAll(async () => {
    // The target's own certificate: made by an authority nobody trusts, as a self-signed one is.
    const targetAuthority = createScanAuthority(NOW);
    upstream = https.createServer({ SNICallback: (name, done) => done(null, targetAuthority.contextFor(name)) }, (req, res) => {
      seen.push({ method: req.method ?? "", url: req.url ?? "", host: req.headers.host ?? "" });
      res.setHeader("content-type", "text/plain");
      res.end("secret area");
    });
    upstreamPort = await listen(upstream);
    const config: ProxyConfig = { allow: [{ host: "localhost", port: upstreamPort }], pathPrefixes: ["/app"], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"] };
    proxy = createEgressProxy(config, (entry) => log.push(entry), undefined, { authority });
    proxyPort = await listen(proxy);
  });
  afterAll(() => {
    proxy.closeAllConnections();
    upstream.closeAllConnections();
    proxy.close();
    upstream.close();
  });

  it("forwards a read, to a tool that checks the scan's authority, and reports the target's real certificate problem", async () => {
    const reply = await ask(proxyPort, `https://localhost:${upstreamPort}/app/x?a=1`, { ca: authority.caPem });
    expect(reply).toMatchObject({ status: 200, body: "secret area" });
    expect(log.at(-1)).toMatchObject({ kind: "http", secure: true, method: "GET", path: "/app/x?a=1", decision: "allow", status: 200 });
    expect(log.at(-1)?.certError).toMatch(/SELF_SIGNED|UNABLE|certificate/i);
  });

  it("holds the method, the path and the Host header to the profile, which a tunnel used to hide", async () => {
    const before = seen.length;
    const at = (path: string) => `https://localhost:${upstreamPort}${path}`;
    const ca = authority.caPem;
    expect((await ask(proxyPort, at("/app/item/1"), { ca, method: "DELETE" })).status).toBe(403);
    expect((await ask(proxyPort, at("/admin"), { ca })).status).toBe(403);
    expect((await ask(proxyPort, at("/app"), { ca, headers: { host: "neighbour.example" } })).status).toBe(403);
    expect(seen.length).toBe(before);
    expect(log.slice(-3).map((e) => e.reason)).toEqual(["method not allowed on this profile: DELETE", "path not in scope", "host header not in scope: neighbour.example"]);
  });

  it("breaks the connection when the target speaks no TLS, so a tool that tries https first falls back to http", async () => {
    const plain = http.createServer((_req, res) => void res.end("plain"));
    const port = await listen(plain);
    const other = createEgressProxy({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, () => {}, undefined, { authority });
    const otherPort = await listen(other);
    await expect(ask(otherPort, `https://localhost:${port}/`, { ca: authority.caPem })).rejects.toThrow();
    expect((await ask(otherPort, `http://localhost:${port}/`)).body).toBe("plain");
    for (const server of [plain, other]) {
      server.closeAllConnections();
      server.close();
    }
  });

  it("says so when a tool does not trust the authority, and sends nothing on", async () => {
    const before = seen.length;
    await expect(ask(proxyPort, `https://localhost:${upstreamPort}/app`)).rejects.toThrow();
    expect(seen.length).toBe(before);
  });
});

describe("a signed-in identity", () => {
  const PASSWORD = "correct-horse-battery";
  let sessionValue = "";
  let logins = 0;
  /** So many of the next answers of `/me` are an error of the server. */
  let failing = 0;
  const got: { method: string; url: string; cookie: string; auth: string }[] = [];
  const app = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const cookie = req.headers.cookie ?? "";
      const auth = req.headers.authorization ?? "";
      got.push({ method: req.method ?? "", url: req.url ?? "", cookie, auth });
      const signedIn = (sessionValue !== "" && cookie.includes(`sid=${sessionValue}`)) || auth === `Bearer tok-${sessionValue}`;
      const issue = () => {
        logins++;
        sessionValue = `session-${logins}-abcdef`;
      };
      if (req.url === "/login" && req.method === "GET") return void res.writeHead(200, { "content-type": "text/html" }).end(`<form action="/search"><input name="q"></form><form method="post" action="/do-login"><input type="hidden" name="csrf" value="c&amp;1"><input name="email"><input name="pw" type="password"></form>`);
      if (req.url === "/do-login") {
        const fields = new URLSearchParams(body);
        if (fields.get("csrf") !== "c&1" || fields.get("email") !== "a@test" || fields.get("pw") !== PASSWORD) return void res.writeHead(401).end("no");
        issue();
        return void res.writeHead(302, { location: "/me", "set-cookie": `sid=${sessionValue}; Path=/; HttpOnly` }).end();
      }
      if (req.url === "/api/login") {
        if ((JSON.parse(body) as { password?: string }).password !== PASSWORD) return void res.writeHead(401).end("{}");
        issue();
        return void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ data: { token: `tok-${sessionValue}` } }));
      }
      if (req.url === "/open") return void res.writeHead(200).end("anyone");
      if (req.url === "/me" && failing > 0) return void res.writeHead((failing--, 500)).end("the server failed");
      if (!signedIn) return void res.writeHead(401).end("sign in");
      res.writeHead(200, { "content-type": "text/plain", "set-cookie": `sid=${sessionValue}; Path=/; HttpOnly` }).end(`hello A, your session is ${sessionValue}`);
    });
  });
  let port = 0;
  const log: ProxyLogEntry[] = [];
  let config: ProxyConfig;
  const identity = (over: Partial<IdentityConfig> = {}): IdentityConfig => ({
    id: "id-a", label: "user A", origin: `http://localhost:${port}`, kind: "form", loginPath: "/login", usernameField: "email", passwordField: "pw", username: "a@test", secret: PASSWORD, checkPath: "/me", checkText: "hello A", ...over,
  });
  const clock = 0;
  const states: string[] = [];
  const open = (over?: Partial<IdentityConfig>) => {
    const full = identity(over);
    return new IdentitySession(full, createSender(config, full, (entry) => log.push(entry), undefined, signInWay(full, testLedger().gate)), () => clock, (state, detail) => states.push(`${state}: ${detail}`));
  };
  beforeAll(async () => {
    port = await listen(app);
    config = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"] };
  });
  afterAll(() => {
    app.closeAllConnections();
    app.close();
  });

  it("signs in with a form and its CSRF field, or with JSON and a token, and proves it", async () => {
    await open().start();
    await open({ kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password" }).start();
    expect(got.at(-1)?.auth).toBe(`Bearer tok-${sessionValue}`);
    expect(log.every((entry) => entry.kind === "login" && entry.identity === "user A")).toBe(true);
    expect(JSON.stringify(log)).not.toContain(PASSWORD);
  });

  it("refuses a check that proves nothing, a wrong password and a path out of scope, in plain words without the secret", async () => {
    const reason = async (over: Partial<IdentityConfig>) => open(over).start().then(() => "", (e: Error) => e.message);
    expect(await reason({ checkPath: "/open", checkText: undefined })).toMatch(/passes without signing in/);
    const wrong = await reason({ secret: "wrong-password-1" });
    expect(wrong).toMatch(/answered 401/);
    expect(wrong).not.toContain("wrong-password-1");
    expect(await reason({ kind: "cookie", secret: "sid=stale" })).toMatch(/did not pass/);
    config = { ...config, pathPrefixes: ["/me"] };
    expect(await reason({})).toMatch(/outside the target's scope/);
    config = { ...config, pathPrefixes: ["/"] };
  });

  it("adds the session on its own port, hides it from the tool, only reads, and refuses to sign out", async () => {
    const session = open();
    await session.start();
    const exchanges: RecordedExchange[] = [];
    const proxy = createEgressProxy(config, (entry) => log.push(entry), undefined, { session, recorder: () => (exchange) => exchanges.push(exchange) });
    const proxyPort = await listen(proxy);
    const url = (path: string) => `http://localhost:${port}${path}`;

    const reply = await ask(proxyPort, url("/me?b=2"), { headers: { cookie: "sid=mine; theme=dark" } });
    expect(reply.body).toContain("hello A");
    expect(got.at(-1)?.cookie).toBe(`sid=${sessionValue}; theme=dark`);
    expect(reply.headers["set-cookie"]).toEqual(["sid=****; Path=/; HttpOnly"]);
    expect(log.at(-1)).toMatchObject({ identity: "user A", decision: "allow" });

    // The same again is not recorded twice. Other values are, up to three, and a custom header makes it another request.
    for (const query of ["b=2", "b=3", "b=4", "b=5"]) await ask(proxyPort, url(`/me?${query}`));
    await ask(proxyPort, url("/me?b=2"), { headers: { "x-account-id": "7" } });
    expect(exchanges.map((e) => `${e.url.split("?")[1]} ${e.requestHeaders["x-account-id"] ?? ""}`)).toEqual(["b=2 ", "b=3 ", "b=4 ", "b=2 7"]);
    expect(exchanges[0]).toMatchObject({ identity: "id-a", method: "GET", url: url("/me?b=2"), status: 200, body: "hello A, your session is ****" });
    expect(JSON.stringify(exchanges)).not.toContain(sessionValue);

    const before = got.length;
    expect((await ask(proxyPort, url("/logout"))).status).toBe(403);
    expect((await ask(proxyPort, url("/me"), { method: "POST" })).status).toBe(403);
    expect(got.length).toBe(before);
    expect(log.at(-2)?.reason).toBe("not opened: it would end the session");
    proxy.close();
  });

  it("sends a POST as the identity only where a person allowed it, writes it down first, and still refuses what signs out, deletes, pays or messages", async () => {
    const session = open();
    await session.start();
    const ledger = testLedger();
    const url = (path: string) => `http://localhost:${port}${path}`;
    const active: ProxyConfig = { ...config, activeSignedIn: true, methods: ["GET", "HEAD", "OPTIONS", "POST"] };
    const proxy = createEgressProxy(active, (entry) => log.push(entry), undefined, { session, gate: ledger.gate });
    const proxyPort = await listen(proxy);

    const posted = await ask(proxyPort, url("/me"), { method: "POST" });
    expect(posted.status).toBe(200);
    expect(got.at(-1)).toMatchObject({ method: "POST", url: "/me", cookie: `sid=${sessionValue}` });
    expect([...ledger.saved.values()]).toMatchObject([{ kind: "scan", op: "probe", method: "POST", url: url("/me"), identity: "user A" }]);
    expect(JSON.stringify([...ledger.saved.values()])).not.toContain(sessionValue);

    const before = got.length;
    for (const path of ["/logout", "/items/5/delete", "/orders/9/refund", "/payments/new", "/account/password", "/users/3/role", "/messages", "/settings/2fa"]) {
      expect((await ask(proxyPort, url(path), { method: "POST" })).status, path).toBe(403);
      expect(log.at(-1), path).toMatchObject({ decision: "deny", identity: "user A" });
    }
    // The lists of the target: a name is opened; a money name is the floor and stays shut even on the may list; signout stays shut.
    const ruled = createEgressProxy({ ...active, activeRules: { never: ["/me"], may: ["/account/password", "/payments", "/logout"] } }, (entry) => log.push(entry), undefined, { session, gate: ledger.gate });
    const ruledPort = await listen(ruled);
    expect((await ask(ruledPort, url("/account/password"), { method: "POST" })).status).toBe(200);
    expect((await ask(ruledPort, url("/payments/new"), { method: "POST" })).status).toBe(403);
    expect((await ask(ruledPort, url("/me"), { method: "POST" })).status).toBe(403);
    expect((await ask(ruledPort, url("/me"))).status).not.toBe(403);
    expect((await ask(ruledPort, url("/logout"), { method: "POST" })).status).toBe(403);
    expect(got.length).toBe(before + 2);
    got.length = before;
    ledger.saved.delete([...ledger.saved.keys()].at(-1)!);
    ruled.close();

    // What the source says of a form that is sent: shut for more than a read, whatever the address is called, until a person opens the path by name.
    const sourceSends = [{ route: "/notes/tell", why: "mail->send" }, { route: "/notes/open", why: "a POST to another system" }];
    const told = createEgressProxy({ ...active, sourceSends, activeRules: { may: ["/notes/open"] } }, (entry) => log.push(entry), undefined, { session, gate: ledger.gate });
    const toldPort = await listen(told);
    expect((await ask(toldPort, url("/notes/tell"), { method: "POST" })).status).toBe(403);
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: expect.stringContaining("leaves the application (mail->send)") });
    expect((await ask(toldPort, url("/notes/tell"))).status).not.toBe(403);
    expect((await ask(toldPort, url("/notes/open"), { method: "POST" })).status).toBe(200);
    expect(got.length).toBe(before + 2);
    got.length = before;
    ledger.saved.delete([...ledger.saved.keys()].at(-1)!);
    told.close();

    // Other methods stay shut on every profile, and nothing of all this reached the target or the ledger.
    for (const method of ["PUT", "DELETE", "PATCH"]) expect((await ask(proxyPort, url("/me"), { method })).status, method).toBe(403);
    expect(got.length).toBe(before);
    expect(ledger.saved.size).toBe(1);
    // To read such a page is still a read.
    expect((await ask(proxyPort, url("/account/password"))).status).not.toBe(403);
    proxy.close();

    // Without a ledger nothing but a read leaves, whatever was allowed.
    const bare = createEgressProxy(active, (entry) => log.push(entry), undefined, { session });
    const barePort = await listen(bare);
    expect((await ask(barePort, url("/me"), { method: "POST" })).status).toBe(403);
    expect(log.at(-1)?.reason).toContain("there is no ledger");
    bare.close();
  });

  it("fires a destructive change to the owner's own system with the deep switch, and never money or a person even then", async () => {
    const session = open();
    await session.start();
    const ledger = testLedger();
    const url = (path: string) => `http://localhost:${port}${path}`;
    const deep: ProxyConfig = { ...config, activeSignedIn: true, activeDeep: true, methods: ["GET", "HEAD", "OPTIONS", "POST"] };
    const proxy = createEgressProxy(deep, (entry) => log.push(entry), undefined, { session, gate: ledger.gate });
    const proxyPort = await listen(proxy);
    const before = got.length;
    // Own-system destructive and account-power routes are fired and written down.
    for (const path of ["/items/5/delete", "/users/3/deactivate", "/api/tokens/9/revoke", "/users/3/role", "/account/password"]) {
      expect((await ask(proxyPort, url(path), { method: "POST" })).status, path).toBe(200);
      expect(log.at(-1), path).toMatchObject({ decision: "allow", identity: "user A", change: expect.any(String) });
    }
    // The real-world floor holds even with the switch on, and signing out still stays shut.
    for (const path of ["/orders/9/refund", "/payments/new", "/messages", "/invoice/7/send-email", "/api/webhooks", "/logout"]) {
      expect((await ask(proxyPort, url(path), { method: "POST" })).status, path).toBe(403);
      expect(log.at(-1), path).toMatchObject({ decision: "deny", identity: "user A" });
    }
    expect(got.length).toBe(before + 5);
    proxy.close();
  });

  it("opens no address that looks like it changes something for a visitor either", async () => {
    const proxy = createEgressProxy(config, (entry) => log.push(entry));
    const proxyPort = await listen(proxy);
    const before = got.length;
    for (const path of ["/items/delete-items", "/%73uspend/4", "/user/remove-did", "/x?do=refund"]) {
      expect((await ask(proxyPort, `http://localhost:${port}${path}`)).status, path).toBe(403);
      expect(log.at(-1)).toMatchObject({ decision: "deny", reason: "not opened: it looks like it changes something" });
    }
    expect(got.length).toBe(before);
    await ask(proxyPort, `http://localhost:${port}/reset-password`);
    expect(got.length).toBe(before + 1);
    proxy.close();
  });

  it("asks again when the check answers with an error of the server, and does not take that for the end of the session", async () => {
    const full = identity();
    const waits: number[] = [];
    const session = new IdentitySession(full, createSender(config, full, (entry) => log.push(entry), undefined, signInWay(full, testLedger().gate)), () => clock, (state, detail) => states.push(`${state}: ${detail}`), async (ms) => void waits.push(ms));
    await session.start();
    states.length = 0;
    const before = logins;
    failing = 2;
    expect(await session.verify()).toBe(true);
    expect(waits).toEqual([2000, 5000]);
    // Nothing was signed in again, and nothing was said to have ended.
    expect(logins).toBe(before);
    expect(states).toEqual([]);
    expect(session.state).toBe("active");
    failing = 0;
  });

  it("signs in again when the session drops, then gives up and stops asking, so an account is not locked out", async () => {
    const session = open();
    logins = 100;
    await session.start();
    states.length = 0;
    for (let round = 0; round < 2; round++) {
      sessionValue = "ended-by-the-server";
      expect(await session.verify()).toBe(true);
    }
    sessionValue = "ended-by-the-server";
    const tried = logins;
    expect(await session.verify()).toBe(false);
    expect(await session.verify()).toBe(false);
    expect(logins).toBe(tried);
    expect(session.state).toBe("lost");
    expect(states).toEqual(["active: The session had ended. Signed in again.", "active: The session had ended. Signed in again.", "lost: The session ended and could not be renewed."]);

    const proxy = createEgressProxy(config, (entry) => log.push(entry), undefined, { session });
    const proxyPort = await listen(proxy);
    const before = got.length;
    expect((await ask(proxyPort, `http://localhost:${port}/me`)).status).toBe(403);
    expect(got.length).toBe(before);
    proxy.close();
  });

  it("sends no credential to a host whose certificate is not trusted", async () => {
    const authority = createScanAuthority(NOW);
    let reached = 0;
    const secure = https.createServer({ SNICallback: (name, done) => done(null, authority.contextFor(name)) }, (_req, res) => {
      reached++;
      res.end("x");
    });
    const securePort = await listen(secure);
    const remote: ProxyConfig = { allow: [{ host: "staging.test", port: securePort }], hostMap: { "staging.test": "127.0.0.1" } };
    const full = identity({ origin: `https://staging.test:${securePort}` });
    const session = new IdentitySession(full, createSender(remote, full, () => {}, undefined, signInWay(full, testLedger().gate)), () => 0);
    await expect(session.start()).rejects.toThrow("The target's certificate is not trusted, so no credential was sent to it.");
    expect(reached).toBe(0);
    secure.close();
  });
});

describe("an attack request as a signed-in identity (level 2)", () => {
  it("never sends to an address that moves money, reaches a person or changes another system, whatever the person allows", () => {
    for (const path of ["/payments/new", "/pay", "/checkout/confirm", "/api/v1/payouts", "/wallet/transfer", "/billing/topUp", "/team/invite", "/messages", "/invoice/7/send-email", "/notify/all", "/api/webhooks", "/Sms/Send", "/orders/9/refund", "/payment/void"])
      expect(activeRefusal(path), path).toBe(REAL_WORLD_REASON);
    // The deep switch and the may list do not open the real world.
    expect(activeRefusal("/pay", {}, true)).toBe(REAL_WORLD_REASON);
    expect(activeRefusal("/api/webhooks", { may: ["/api/webhooks"] })).toBe(REAL_WORLD_REASON);
    // Only the path is read: what a parameter is called is what is tested.
    for (const path of ["/", "/search", "/profile/update", "/orders/5/notes", "/reports/list?email=a%40b.test&password=x", "/products?sort=pay", "/pages/repayable", "/company/address"]) expect(activeRefusal(path), path).toBeNull();
  });

  it("changes what an account is or may do only with the deep switch, and never the real world even then", () => {
    for (const path of ["/account/password", "/users/3/role", "/admin/permissions/7", "/settings/2fa", "/settings/two-factor", "/profile/change%2Dpassword", "/user/impersonate/4"]) {
      expect(activeRefusal(path), path).toBe(ACTIVE_REASON);
      expect(activeRefusal(path, {}, true), path).toBeNull();
    }
    // A destructive own-system change is held without the switch and fired with it; the real world is not.
    for (const path of ["/items/5/delete", "/users/3/deactivate", "/api/tokens/9/revoke", "/account/suspend"]) expect(openableChange(path), path).toBe(true);
    for (const path of ["/logout", "/orders/9/refund", "/payouts/8/cancel", "/invoice/send", "/account/settle"]) expect(openableChange(path), path).toBe(false);
  });

  it("keeps an attack request from an address that sets a language or a preference, until a person opens it by name", () => {
    for (const path of ["/site/setlanguage", "/index.php?r=site/setlanguage", "/language/switch", "/user/change-locale", "/setTheme.php"]) expect(activeRefusal(path), path).toBe(ACTIVE_PREFERENCE_REASON);
    for (const path of ["/languages", "/products?lang=en", "/settings/profile", "/reports/set"]) expect(activeRefusal(path), path).toBeNull();
    expect(activeRefusal("/site/setlanguage", { may: ["/site/setlanguage"] })).toBeNull();
  });

  it("goes by the two lists of a target, and a path is opened only as far as it is written", () => {
    const rules = { never: ["/reports/export", "/orders/search/all/"], may: ["/orders/search", "/api/notes"] };
    for (const path of ["/reports/export", "/reports/export/csv?x=1", "/orders/search/all", "/orders/search/all/now"]) expect(activeRefusal(path, rules), path).toBe(ACTIVE_NEVER_REASON);
    for (const path of ["/orders/search", "/orders/search/by-date?from=1", "/api/notes/find", "/reports/exports"]) expect(activeRefusal(path, rules), path).toBeNull();
    // Beside what was opened, the names decide as before. A money or message name is the real-world floor.
    for (const path of ["/payment/searches", "/payment/new", "/api/message", "/payments"]) expect(activeRefusal(path, rules), path).toBe(REAL_WORLD_REASON);
    expect(activeRefusal("/payment/search", {})).toBe(REAL_WORLD_REASON);
  });

  it("reads the two lists as a person writes them, and opens nothing that signs out or deletes", () => {
    expect(readActiveRules({ never: " /reports/export \n\n/reports/export\n/admin", may: "/payment/search" })).toEqual({ ok: true, rules: { never: ["/reports/export", "/admin"], may: ["/payment/search"] } });
    expect(readActiveRules({ never: "", may: " \n" })).toEqual({ ok: true, rules: null });
    for (const bad of ["/", "payment", "//other.example/x", "/a?b=1", "/a b", "https://other.example/a", `/${"a".repeat(201)}`]) expect(readActiveRules({ never: bad, may: "" }).ok, bad).toBe(false);
    for (const shut of ["/logout", "/items/delete", "/orders/9/refund"]) expect(readActiveRules({ never: "", may: shut }), shut).toMatchObject({ ok: false });
    expect(readActiveRules({ never: "/a", may: "/a" })).toMatchObject({ ok: false });
    expect(readActiveRules({ never: Array.from({ length: 31 }, (_, i) => `/p${i}`).join("\n"), may: "" }).ok).toBe(false);
  });
});

describe("the signed-in guard", () => {
  it("refuses addresses that end the session or look like they change something", () => {
    for (const path of ["/logout", "/auth/sign-out", "/api/logOut", "/user?action=logoff", "/log_out?next=/", "/items/5/delete", "/items/deleteItem?id=3", "/account/cancel-subscription", "/x?do=remove"]) expect(guardReason(path), path).not.toBeNull();
    for (const path of ["/", "/login", "/blog/outside", "/orders/cancelled", "/api/undeleted", "/catalogue?sort=removed", "/presets/1", "/%zz"]) expect(guardReason(path), path).toBeNull();
    for (const path of ["/organisation/schedule-suspend", "/rpp-transaction/resend-items", "/payment/void", "/payments/reverse/3", "/send-invoice?id=2", "/refundOrder"]) expect(guardReason(path), path).not.toBeNull();
    for (const path of ["/list?sort=reverse", "/payouts/batch", "/refunds", "/reports/suspended", "/docs/how-to-send"]) expect(guardReason(path), path).toBeNull();
    for (const path of ["/logout", "/reset-password", "/password/reset", "/password_reset"]) expect(visitorGuardReason(path), path).toBeNull();
    for (const path of ["/account/reset", "/reset-password/delete", "/delete?then=reset-password"]) expect(visitorGuardReason(path), path).not.toBeNull();
    expect(guardReason("/billing/cards", ["/billing"])).toBe("on the identity's avoid list");
    expect(guardReason("/billings", ["/billing"])).toBeNull();
  });
});

describe("sign-in parts", () => {
  it("signs in with a fixed header or a copied cookie, over what the tool sent, and never retries either", async () => {
    const cases = [
      { kind: "header" as const, headerName: "X-Api-Key", secret: "key-123456", sent: { "x-api-key": "key-123456", "user-agent": "Qaphela" } },
      { kind: "cookie" as const, secret: "sid=abc123456; theme=dark", sent: { cookie: "lang=en; sid=abc123456; theme=dark", "user-agent": "Qaphela" } },
    ];
    for (const { sent, ...config } of cases) {
      let valid = true;
      let checks = 0;
      const session = new IdentitySession({ id: "1", label: "user A", origin: "http://a.test", checkPath: "/me", ...config }, async ({ method, headers }) => {
        expect(method).toBe("GET");
        checks++;
        const signedIn = headers["x-api-key"] === "key-123456" || (headers.cookie ?? "").includes("sid=abc123456");
        return { status: signedIn && valid ? 200 : 401, headers: {}, body: "" };
      }, () => 0);
      await session.start();
      const headers: http.OutgoingHttpHeaders = config.kind === "cookie" ? { cookie: "sid=from-the-tool; lang=en" } : { "x-api-key": "from-the-tool" };
      session.apply(headers);
      if (config.kind === "cookie") expect(String(headers.cookie).split("; ").sort()).toEqual(sent.cookie?.split("; ").sort());
      else expect(headers).toEqual(sent);
      valid = false;
      const before = checks;
      expect(await session.verify()).toBe(false);
      expect(await session.verify()).toBe(false);
      expect(checks - before).toBe(1);
      expect(session.state).toBe("lost");
    }
  });
  it("picks the form that holds the password field", () => {
    const html = `<form action="/a"><input name=q></form><form action='/b?x=1&amp;y=2'><input type=hidden name=t value='1'><input name="p" type="password"></form>`;
    expect(findLoginForm(html, "p")).toEqual({ action: "/b?x=1&y=2", hidden: [["t", "1"]], fields: ["t", "p"] });
    expect(findLoginForm(html, "missing")).toBeNull();
  });

  it("keeps, replaces and expires cookies", () => {
    const jar = new CookieJar();
    jar.absorb(["a=1; Path=/", "b=2; Max-Age=60", "c=3; Expires=Thu, 01 Jan 1970 00:00:00 GMT"], Date.parse("2026-12-15"));
    expect(jar.header("a=tool; d=4")).toBe("a=1; d=4; b=2");
    jar.absorb(["a=; Max-Age=0"], 0);
    expect(jar.header()).toBe("b=2");
  });
});
