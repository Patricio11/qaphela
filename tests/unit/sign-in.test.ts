import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { findBrowser, openSignIn, type SignInWindow, signInHeaders } from "@/lib/identities/browser";
import { actionLinks, type IdentityConfig, IdentitySession, type ReceivedResponse, type SentRequest } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { otpCode, type OtpSettings, otpStep, readOtpKey } from "@/scanner-images/egress-proxy/otp";

/** Two-factor codes, sign-ins a person does, and links that say more than their address does. */

const KEY = "JBSWY3DPEHPK3PXP";

describe("authenticator codes", () => {
  it("gives the codes of the standard (RFC 6238, appendix B)", () => {
    const seeds = { sha1: 20, sha256: 32, sha512: 64 };
    const expected: [number, Record<keyof typeof seeds, string>][] = [
      [59, { sha1: "94287082", sha256: "46119246", sha512: "90693936" }],
      [1111111109, { sha1: "07081804", sha256: "68084774", sha512: "25091201" }],
      [20000000000, { sha1: "65353130", sha256: "77737706", sha512: "47863826" }],
    ];
    for (const [seconds, codes] of expected) {
      for (const algorithm of ["sha1", "sha256", "sha512"] as const) {
        const settings: OtpSettings = { key: Buffer.from("1234567890".repeat(7).slice(0, seeds[algorithm])), digits: 8, period: 30, algorithm };
        expect(otpCode(settings, otpStep(settings, seconds * 1000))).toBe(codes[algorithm]);
      }
    }
  });
  it("reads a setup key the way apps show it, and the address in the QR code", () => {
    const plain = readOtpKey(KEY);
    expect(plain?.key.toString("latin1")).toBe("Hello!\xde\xad\xbe\xef");
    expect(readOtpKey("jbsw y3dp-ehpk 3pxp")).toEqual(plain);
    expect(readOtpKey(`otpauth://totp/App:a%40b.test?secret=${KEY}&issuer=App&algorithm=SHA256&digits=8&period=60`)).toMatchObject({ digits: 8, period: 60, algorithm: "sha256" });
    for (const bad of ["", "123456", "not a key!", `otpauth://hotp/x?secret=${KEY}`, `otpauth://totp/x?secret=${KEY}&algorithm=md5`, "otpauth://totp/x"]) expect(readOtpKey(bad), bad).toBeNull();
  });
});

describe("signing in with a code", () => {
  const settings = readOtpKey(KEY) as OtpSettings;
  /** A server that takes each code once, like a careful one does. `used` is a code it has seen before this scan. */
  function server(shape: "two-forms" | "one-form" | "two-requests", usedAtStart = false) {
    let time = 1_700_000_000_000;
    const used = new Set(usedAtStart ? [otpCode(settings, otpStep(settings, time))] : []);
    const codes: string[] = [];
    const accept = (code: string | null | undefined) => {
      codes.push(code ?? "");
      if (!code || used.has(code) || code !== otpCode(settings, otpStep(settings, time))) return false;
      used.add(code);
      return true;
    };
    const reply = (status: number, body = "", headers: http.IncomingHttpHeaders = {}): ReceivedResponse => ({ status, body, headers });
    const codeForm = `<form method="post" action="/code"><input type="hidden" name="csrf" value="c2"><input name="code"></form>`;
    const send = async ({ method, path, headers, body = "" }: SentRequest): Promise<ReceivedResponse> => {
      const cookie = headers.cookie ?? "";
      if (path === "/me") return cookie.includes("sid=full") || headers.authorization === "Bearer full-token" ? reply(200, "me") : reply(401);
      if (path === "/login" && method === "GET") return reply(200, `<form method="post"><input name="email"><input name="password" type="password">${shape === "one-form" ? '<input name="code">' : ""}</form>`);
      if (path === "/login" && shape === "two-requests") return JSON.parse(body).password === "pw" ? reply(401, JSON.stringify({ status: "totp_token_required", data: { tmpToken: "half" } })) : reply(401, "Invalid email or password.");
      if (path === "/verify") {
        const sent = JSON.parse(body) as { tmpToken: string; code: string };
        return sent.tmpToken === "half" && accept(sent.code) ? reply(200, JSON.stringify({ token: "full-token" })) : reply(401);
      }
      const form = new URLSearchParams(body);
      if (path === "/login") {
        if (form.get("password") !== "pw") return reply(200, "wrong");
        if (shape === "one-form") return accept(form.get("code")) ? reply(302, "", { location: "/me", "set-cookie": ["sid=full"] }) : reply(200, `<form><input name="password"><input name="code"></form>`);
        return reply(302, "", { location: "/code", "set-cookie": ["sid=half"] });
      }
      if (path === "/code" && method === "GET") return reply(200, codeForm);
      if (path === "/code") return form.get("csrf") === "c2" && cookie.includes("sid=half") && accept(form.get("code")) ? reply(302, "", { location: "/me", "set-cookie": ["sid=full"] }) : reply(200, codeForm);
      return reply(404);
    };
    const session = (config: Partial<IdentityConfig> = {}) =>
      new IdentitySession(
        { id: "1", label: "user A", origin: "http://a.test", kind: shape === "two-requests" ? "json" : "form", loginPath: "/login", usernameField: "email", passwordField: "password", username: "a", secret: "pw", checkPath: "/me", otpSecret: KEY, otpField: "code", ...(shape === "two-requests" ? { otpPath: "/verify" } : {}), ...config },
        send,
        () => time,
        undefined,
        async (ms) => void (time += ms),
      );
    return { session, codes };
  }

  it.each(["two-forms", "one-form", "two-requests"] as const)("works with %s", async (shape) => {
    const { session, codes } = server(shape);
    const identity = session();
    await identity.start();
    expect(codes).toHaveLength(1);
    expect(identity.secrets()).toContain(KEY);
  });
  it.each(["two-forms", "one-form", "two-requests"] as const)("waits for the next code when this one was used already (%s)", async (shape) => {
    const { session, codes } = server(shape, true);
    await session().start();
    expect(codes).toHaveLength(2);
    expect(codes[0]).not.toBe(codes[1]);
  });
  it("tries a wrong setup key twice and no more, and names what to check without naming the key", async () => {
    const { session, codes } = server("two-forms");
    const error = await session({ otpSecret: "GEZDGNBVGY3TQOJQ" }).start().catch((e: Error) => e);
    expect(String(error)).toMatch(/code was not accepted.*setup key.*clock/);
    expect(String(error)).not.toContain("GEZD");
    expect(codes).toHaveLength(2);
  });
  it("does not spend a code, or a second attempt, on a wrong password", async () => {
    for (const shape of ["two-forms", "two-requests"] as const) {
      const { session, codes } = server(shape);
      await expect(session({ secret: "wrong" }).start()).rejects.toThrow(/password/);
      expect(codes).toEqual([]);
    }
  });
});

describe("links that say more than their address", () => {
  const find = (html: string) => Object.fromEntries(actionLinks(html, "https://a.test/orders?page=1"));
  it("finds the ones that delete, cancel or sign out, by text, title, label or picture", () => {
    expect(
      find(`<a href="/o/7?x=1"><b>Delete</b> order</a> <a href="/o/8" title="Cancel order">x</a> <a href='/o/9' aria-label="Remove"><svg></svg></a>
            <a href="/o/10"><img src="bin.png" alt="Delete"></a> <a href="/bye">Log out</a> <a href="/bye2">Sign&nbsp;out</a>
            <form action="/o/11"><button>Delete account</button></form> <form action="/o/12"><input type="submit" value="Reset"></form>`),
    ).toEqual({ "/o/7?x=1": "Delete order", "/o/8": "Cancel order", "/o/9": "Remove", "/o/10": "Delete", "/bye": "Log out", "/bye2": "Sign out", "/o/11": "Delete account", "/o/12": "Reset" });
  });
  it("leaves ordinary links alone", () => {
    expect(
      find(`<a href="/help/1">How to cancel an order</a> <a href="/o/7">Order 7</a> <a href="/">Delete</a> <a href="/orders?page=1">Reset</a>
            <a href="https://b.test/x">Delete</a> <a href="javascript:void(0)">Delete</a> <form method="post" action="/o/1"><button>Delete</button></form>`),
    ).toEqual({});
  });
});

describe("the link guard in the proxy", () => {
  it("refuses an innocent address after a signed-in page called it Delete, and passes the page on unchanged", async () => {
    const big = `<p>${"x".repeat(3 * 1024 * 1024)}</p>`;
    const opened: string[] = [];
    const app = http.createServer((req, res) => {
      opened.push(req.url ?? "");
      if (req.url === "/cut") {
        res.writeHead(200, { "content-type": "text/html", "content-length": "100" });
        res.write("<p>half");
        return void setTimeout(() => res.destroy(), 20);
      }
      res.setHeader("content-type", "text/html; charset=utf-8");
      res.end(req.url === "/big" ? big : `<p>\u00fc</p><a href="/o/7">Delete order</a>`);
    });
    const listen = (server: http.Server) => new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
    const port = await listen(app);
    const log: ProxyLogEntry[] = [];
    const learned = new Map<string, string>();
    const config = { allow: [{ host: "127.0.0.1", port }] };
    const session = new IdentitySession({ id: "1", label: "user A", origin: `http://127.0.0.1:${port}`, kind: "cookie", checkPath: "/me", secret: "sid=abcdef1" }, async () => ({ status: 200, headers: {}, body: "" }), () => 0);
    const [signedIn, visitor] = [createEgressProxy(config, (e) => log.push(e), undefined, { session, learned }), createEgressProxy(config, (e) => log.push(e), undefined, { learned })];
    const ports = [await listen(signedIn), await listen(visitor)] as const;
    const get = (proxyPort: number, path: string) =>
      new Promise<{ status: number; body: string }>((resolve, reject) => {
        http
          .get({ host: "127.0.0.1", port: proxyPort, path: `http://127.0.0.1:${port}${path}`, headers: { host: `127.0.0.1:${port}` }, agent: false }, (res) => {
            const chunks: Buffer[] = [];
            res.on("data", (chunk: Buffer) => chunks.push(chunk));
            res.on("error", reject);
            res.on("end", () => resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
          })
          .on("error", reject);
      });

    expect((await get(ports[0], "/list")).body).toBe(`<p>\u00fc</p><a href="/o/7">Delete order</a>`);
    expect((await get(ports[0], "/o/7")).status).toBe(403);
    expect(opened).not.toContain("/o/7");
    expect(log.at(-1)).toMatchObject({ decision: "deny", reason: expect.stringContaining('its link says "Delete order"') });
    // An address that does not ask who is calling would do it for a visitor as well.
    expect((await get(ports[1], "/o/7")).status).toBe(403);
    expect(opened).not.toContain("/o/7");
    expect((await get(ports[0], "/big")).body === big).toBe(true);
    // Half a page must not look like a whole one.
    await expect(get(ports[0], "/cut")).rejects.toThrow();
    for (const server of [app, signedIn, visitor]) {
      server.closeAllConnections();
      server.close();
    }
  });
});

describe("a sign-in by hand", () => {
  it("keeps the headers that carry a sign-in to the target, and nothing sent to anyone else", () => {
    const sent = { Authorization: "Bearer abc", "X-CSRF-Token": "t1", Accept: "*/*", "User-Agent": "x", "X-Requested-With": "fetch" };
    expect(signInHeaders("https://a.test/api", sent, "https://a.test")).toEqual({ authorization: "Bearer abc", "x-csrf-token": "t1" });
    expect(signInHeaders("https://sso.test/api", sent, "https://a.test")).toEqual({});
    expect(signInHeaders("data:text/plain,x", sent, "https://a.test")).toEqual({});
  });
  it("finds an installed browser, or the one that was named", () => {
    const edge = "C:\\P\\Microsoft\\Edge\\Application\\msedge.exe";
    expect(findBrowser({ PROGRAMFILES: "C:\\P" } as unknown as NodeJS.ProcessEnv, (file) => file === edge)).toBe(edge);
    expect(findBrowser({ QAPHELA_BROWSER: "/opt/x" } as unknown as NodeJS.ProcessEnv, (file) => file === "/opt/x")).toBe("/opt/x");
    expect(findBrowser({} as NodeJS.ProcessEnv, () => false)).toBeNull();
  });
  it("puts the kept session on requests, and says so when nobody has signed in yet", async () => {
    const config: IdentityConfig = { id: "1", label: "user A", origin: "http://a.test", kind: "browser", checkPath: "/me", secret: JSON.stringify({ cookies: "sid=abcdef1", headers: { Authorization: "Bearer zyxwvu" } }) };
    const send = async ({ headers }: SentRequest) => ({ status: headers.cookie === "sid=abcdef1" && headers.authorization === "Bearer zyxwvu" ? 200 : 401, headers: {}, body: "" });
    const session = new IdentitySession(config, send, () => 0);
    await session.start();
    expect(session.secrets()).toEqual(expect.arrayContaining(["abcdef1", "zyxwvu"]));
    // One name for everything that is sent as the identity, whatever a tool calls itself: the browser's where one signed in.
    const named = async (saved: object) => {
      const agents: (string | undefined)[] = [];
      const one = new IdentitySession({ ...config, secret: JSON.stringify({ cookies: "sid=abcdef1", ...saved }) }, async ({ headers }: SentRequest) => (agents.push(headers["user-agent"]), { status: headers.cookie ? 200 : 401, headers: {}, body: "" }), () => 0);
      await one.start();
      const sent: Record<string, string> = { "user-agent": "SomeTool/1.0" };
      one.apply(sent);
      return [...new Set([...agents, sent["user-agent"]])];
    };
    expect(await named({ userAgent: "Mozilla/5.0 (X11) Chrome/141" })).toEqual(["Mozilla/5.0 (X11) Chrome/141"]);
    expect(await named({})).toEqual(["Qaphela"]);
    expect(await named({ userAgent: "bad\nline" })).toEqual(["Qaphela"]);
    await expect(new IdentitySession({ ...config, secret: "{}" }, send, () => 0).start()).rejects.toThrow(/Nobody has signed in by hand yet/);
  });

  const browser = findBrowser();
  describe.skipIf(!browser)("in a real browser", () => {
    const servers: http.Server[] = [];
    const listen = async (handler: http.RequestListener) => {
      const server = http.createServer(handler);
      servers.push(server);
      await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
      return (server.address() as AddressInfo).port;
    };
    let app = "";
    let arrived: () => void = () => {};
    beforeAll(async () => {
      // The provider is another site (localhost, not 127.0.0.1), with a cookie and a token of its own.
      const provider = await listen((req, res) => {
        res.setHeader("set-cookie", "provider=private-to-sso; Path=/");
        res.setHeader("content-type", "text/html");
        const back = new URL(req.url ?? "/", "http://localhost").searchParams.get("back");
        res.end(`<script>fetch("/x", { headers: { authorization: "Bearer sso-only" } }).then(() => { location = ${JSON.stringify(`${back}?ticket=ok`)} })</script>`);
      });
      const port = await listen((req, res) => {
        const url = new URL(req.url ?? "/", app);
        if (url.pathname === "/login") return void res.writeHead(302, { location: `http://localhost:${provider}/?back=${encodeURIComponent(`${app}/back`)}` }).end();
        if (url.pathname === "/back") return void res.writeHead(302, { location: "/home", "set-cookie": "sid=from-sso; HttpOnly; Path=/" }).end();
        if (url.pathname === "/api") arrived();
        res.setHeader("content-type", "text/html");
        res.end(`<script>fetch("/api", { headers: { authorization: "Bearer page-token" } })</script>`);
      });
      app = `http://127.0.0.1:${port}`;
    });
    // What is kept does not wait for the browser to end: on a busy computer that end was measured at up to a
    // minute after the session had been read, and with it inside the test, the test ran out of its time now and then.
    // Each test asks only for the session. The windows are waited for here, with time of their own.
    const windows: SignInWindow[] = [];
    const open = (done: () => Promise<void>) => {
      const window = openSignIn({ browser: browser ?? "", origin: app, startUrl: `${app}/login`, checkUrl: `${app}/me`, done, headless: true });
      windows.push(window);
      return window.session;
    };
    afterAll(async () => {
      await Promise.all(windows.map((window) => window.tidied));
      servers.forEach((server) => server.close());
    }, 240_000);

    it("keeps what the target is sent after single sign-on, HttpOnly cookies included, and nothing of the provider's", async () => {
      const signedIn = new Promise<void>((resolve) => (arrived = resolve));
      const session = await open(() => signedIn);
      expect(session).toEqual({ cookies: "sid=from-sso", headers: { authorization: "Bearer page-token" }, userAgent: expect.stringMatching(/^Mozilla\/5\.0 /) });
    }, 60_000);
    it("keeps nothing when the person cancels", async () => {
      await expect(open(() => Promise.reject(new Error("cancelled")))).rejects.toThrow("cancelled");
    }, 60_000);
  });
});
