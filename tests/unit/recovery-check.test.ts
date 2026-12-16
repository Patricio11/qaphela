import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { recoveryDrafts } from "@/lib/engine/recovery-findings";
import { type ProxyConfig, type ProxyLogEntry, recoveryOf } from "@/scanner-images/egress-proxy/proxy";
import { type Mail, tokenIn } from "@/scanner-images/egress-proxy/recovery-check";
import { isNobodysAddress, RECOVERY_CHECKS, type RecoveryConfig, recoveryProblem } from "@/scanner-images/egress-proxy/recovery-rules";
import { createWriteApp, type FixtureMail, RECOVERY_WEAK, THROWAWAY } from "../fixtures/write-app.mjs";

/** The recovery check through the real proxy code, over real sockets, against the known-answer app and a small stand-in for Mailpit. */

const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});
const listen = async (server: http.Server) => {
  open.push(server);
  return new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
};

/** Answers the two reads of Mailpit's API that are used. A search there is "contains", so it also gives other people's messages. */
function fakeMailpit() {
  const held: (FixtureMail & { id: string })[] = [];
  const asked: string[] = [];
  const server = http.createServer((req, res) => {
    asked.push(`${req.method} ${req.url}`);
    const json = (value: unknown) => void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(value));
    const to = (mail: FixtureMail) => [{ Name: "", Address: mail.to }];
    const { pathname } = new URL(req.url ?? "/", "http://localhost");
    if (pathname === "/api/v1/search") return json({ messages: held.map((mail) => ({ ID: mail.id, To: to(mail) })).reverse() });
    const one = held.find((mail) => pathname === `/api/v1/message/${mail.id}`);
    if (one) return json({ ID: one.id, To: to(one), Text: one.text, HTML: one.html });
    res.writeHead(404).end();
  });
  return { server, asked, add: (mail: FixtureMail) => void held.push({ ...mail, id: `m${held.length + 1}` }) };
}

const signIn: RecoveryConfig["signIn"] = { kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", checkPath: "/me" };
const settings: RecoveryConfig = {
  email: THROWAWAY,
  mailbox: "http://localhost:8025",
  request: { path: "/api/forgot", type: "json", fields: { email: "{email}" } },
  reset: { path: "/api/reset", type: "json", fields: { token: "{token}", password: "{password}", email: "{email}" } },
  token: { place: "query", name: "token" },
  signIn,
};

async function run(options: { fixed?: boolean; weak?: string[] } = {}, over: Partial<RecoveryConfig> = {}, deliver?: (add: (mail: FixtureMail) => void) => (mail: FixtureMail) => void) {
  const box = fakeMailpit();
  const boxPort = await listen(box.server);
  box.add({ to: `not-${THROWAWAY}`, text: "http://localhost/reset?token=somebody-elses-token", html: "" });
  const app = createWriteApp(0, { ...options, deliver: deliver ? deliver(box.add) : box.add });
  const port = await listen(app);
  const origin = `http://localhost:${port}`;
  const log: ProxyLogEntry[] = [];
  const config: ProxyConfig = {
    allow: [{ host: "localhost", port }],
    hostMap: { localhost: "127.0.0.1" },
    methods: ["GET", "HEAD", "OPTIONS"],
    recovery: { ...settings, mailbox: `http://localhost:${boxPort}`, origin, mailboxVia: "127.0.0.1", ...over },
  };
  const facts = await recoveryOf(config, (entry) => void log.push(entry), async () => {});
  return { app, box, log, facts, origin };
}
const outcomes = (facts: Awaited<ReturnType<typeof run>>["facts"]) => Object.fromEntries(facts.results.map((one) => [one.check, one.outcome]));
const all = (outcome: string) => Object.fromEntries(RECOVERY_CHECKS.map((check) => [check, outcome]));

describe("the recovery check", () => {
  it("finds every weak point of the vulnerable copy, and none in the fixed one", async () => {
    const bad = await run();
    expect(bad.facts.worked, bad.facts.notes.join(" ")).toBe(true);
    const good = await run({ fixed: true });
    expect(good.facts.worked, good.facts.notes.join(" ")).toBe(true);
    expect(outcomes(good.facts)).toEqual(all("sound"));
    expect(outcomes(bad.facts)).toEqual(all("weak"));
    const at = { origin: bad.origin, requestPath: "/api/forgot", resetPath: "/api/reset" };
    expect(recoveryDrafts(bad.facts, at).map((one) => one.ruleId).sort()).toEqual(RECOVERY_CHECKS.map((check) => `recovery:${check}`).sort());
    expect(new Set(recoveryDrafts(bad.facts, at).map((one) => one.fingerprint)).size).toBe(RECOVERY_CHECKS.length);
    expect(recoveryDrafts(good.facts, at)).toEqual([]);
  });
  it.each(RECOVERY_WEAK)("finds %s by itself, and blames nothing else for it", async (weak) => {
    const { facts } = await run({ weak: [weak] });
    // A token in the answer is only there for an account that exists, so it tells that as well.
    expect(outcomes(facts)).toEqual({ ...all("sound"), [weak]: "weak", ...(weak === "answer" ? { accounts: "weak" } : {}) });
  });

  it("asks only for the throwaway account and made-up ones, reads only its own messages, and keeps no secret", async () => {
    for (const fixed of [false, true]) {
      const { app, box, log, facts } = await run({ fixed });
      for (const email of app.planted.resetsAskedFor) expect(email === THROWAWAY || /^qaphela-[0-9a-f]{12}@example\.com$/.test(email), email).toBe(true);
      expect(app.planted.resetsAskedFor.length).toBeLessThanOrEqual(20);
      expect(box.asked.every((one) => one.startsWith("GET /api/v1/"))).toBe(true);
      expect(box.asked.some((one) => one.includes("/message/m1"))).toBe(false);
      const text = JSON.stringify([log, facts]);
      for (const secret of app.planted.secrets) expect(text.includes(secret)).toBe(false);
      expect(new Set(log.map((entry) => entry.kind))).toEqual(new Set(["recovery", "mailbox"]));
      expect(log.filter((entry) => entry.decision !== "allow")).toEqual([]);
    }
  });

  it("says nothing when the first reset does not work, or no message comes", async () => {
    const silent = await run({ fixed: true }, {}, () => () => {});
    expect(silent.facts).toMatchObject({ worked: false, results: [] });
    expect(silent.facts.notes.join(" ")).toContain("No message arrived");
    const wrong = await run({ fixed: true }, { reset: { path: "/api/nothing", type: "json", fields: { token: "{token}", password: "{password}" } } });
    expect(wrong.facts).toMatchObject({ worked: false, results: [] });
    const elsewhere = await run({ fixed: true }, { token: { place: "query", name: "code" } });
    expect(elsewhere.facts.notes.join(" ")).toContain("no token was found");
  });
  it("strikes a token out of the log when the application takes it in the address", async () => {
    const { app, log } = await run({ fixed: true }, { reset: { path: "/api/reset/{token}", type: "json", fields: { password: "{password}" } } });
    expect(log.some((entry) => entry.path === "/api/reset/****")).toBe(true);
    for (const secret of app.planted.secrets) expect(JSON.stringify(log).includes(secret)).toBe(false);
  });
  it("is refused by the proxy itself where it may not run", async () => {
    const config = (over: Partial<ProxyConfig>, recovery: Partial<RecoveryConfig & { origin: string }> = {}): ProxyConfig => ({ allow: [{ host: "localhost", port: 1 }], hostMap: {}, recovery: { ...settings, origin: "http://localhost:1", ...recovery }, ...over });
    const refused = (one: ProxyConfig) => recoveryOf(one, () => {}, async () => {});
    await expect(refused(config({ recovery: undefined }))).rejects.toThrow("not set up");
    await expect(refused(config({ allow: [{ host: "shop.example.org", port: 443 }] }))).rejects.toThrow("only on this computer");
    await expect(refused(config({}, { origin: "https://shop.example.org" }))).rejects.toThrow("only on this computer");
    await expect(refused(config({}, { email: "owner@gmail.com" }))).rejects.toThrow("never be a person's");
    await expect(refused(config({}, { mailbox: "http://mail.example.org:8025" }))).rejects.toThrow("on this computer");
  });
});

describe("the recovery settings", () => {
  it("take only an address that can be nobody's", () => {
    for (const email of ["a@example.com", "a.b+c@shop.test", "x@a.b.example", "x@localhost", "x@y.invalid"]) expect(isNobodysAddress(email), email).toBe(true);
    for (const email of ["a@gmail.com", "a@example.com.evil.org", "a@myexample.com", "a@example.co", "a@b@example.com", "a\r\nto: b@example.com", 'a"@example.com', "@example.com"]) expect(isNobodysAddress(email), email).toBe(false);
  });
  it("are held to what they are for", () => {
    const problem = (over: Partial<RecoveryConfig>) => recoveryProblem({ ...settings, ...over });
    expect(problem({})).toBeNull();
    expect(problem({ mailbox: "http://localhost:8025/api" })).toContain("nothing after it");
    expect(problem({ mailbox: "https://localhost:8025" })).not.toBeNull();
    expect(problem({ request: { ...settings.request, fields: { email: "someone@gmail.com" } } })).not.toBeNull();
    expect(problem({ request: { ...settings.request, path: "/api/forgot?x=1" } })).toContain("plain path");
    expect(problem({ request: { ...settings.request, path: "/api/../forgot" } })).toContain("plain path");
    expect(problem({ reset: { ...settings.reset, fields: { password: "{password}" } } })).toContain("the token has to go");
    expect(problem({ reset: { path: "/reset/{token}", type: "form", fields: { password: "{password}" } } })).toBeNull();
    expect(problem({ reset: { ...settings.reset, fields: { ...settings.reset.fields, role: "admin" } } })).toContain("cannot have a fixed value");
  });
});

describe("the token of a message", () => {
  const mail = (over: Partial<Mail>): Mail => ({ id: "1", text: "", html: "", ...over });
  it("is read from a link's parameter, a link's path, or a number", () => {
    expect(tokenIn(mail({ html: '<a href="http://a.test/r?x=1&amp;token=abc123">go</a>' }), { place: "query", name: "token" })?.token).toBe("abc123");
    expect(tokenIn(mail({ text: "Open http://a.test/reset/abcdef0123456789abcd." }), { place: "path" })?.token).toBe("abcdef0123456789abcd");
    expect(tokenIn(mail({ text: "Your code is 482913. It ends at 12:30." }), { place: "code" })?.token).toBe("482913");
    expect(tokenIn(mail({ text: "On 2026-12-16 from http://a.test:8025/99887766 code 4829" }), { place: "code" })?.token).toBe("4829");
    expect(tokenIn(mail({ text: "Nothing here" }), { place: "query", name: "token" })).toBeNull();
    expect(tokenIn(mail({ text: "http://a.test/%E0%A4%A" }), { place: "path" })).toBeNull();
  });
});
