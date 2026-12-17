import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { recoveryDrafts } from "@/lib/engine/recovery-findings";
import { createMailReader, type ProxyConfig, type ProxyLogEntry, recoveryOf } from "@/scanner-images/egress-proxy/proxy";
import { type Mail, tokenIn } from "@/scanner-images/egress-proxy/recovery-check";
import { isNobodysAddress, type LeftToken, RECOVERY_CHECKS, type RecoveryConfig, type RecoveryFacts, recoveryProblem, waitedMinutes } from "@/scanner-images/egress-proxy/recovery-rules";
import { createWriteApp, type FixtureMail, RECOVERY_WEAK, SECOND_THROWAWAY, THROWAWAY } from "../fixtures/write-app.mjs";

import { testLedger } from "./write-setup";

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
  let count = 0;
  return { server, asked, empty: () => void held.splice(0), add: (mail: FixtureMail) => void held.push({ ...mail, id: `m${++count}` }) };
}

const signIn: RecoveryConfig["signIn"] = { kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", checkPath: "/me" };
const settings: RecoveryConfig = {
  email: THROWAWAY,
  second: SECOND_THROWAWAY,
  lifetimeMinutes: 1,
  mailbox: "http://localhost:8025",
  request: { path: "/api/forgot", type: "json", fields: { email: "{email}" } },
  reset: { path: "/api/reset", type: "json", fields: { token: "{token}", password: "{password}", email: "{email}" } },
  token: { place: "query", name: "token" },
  signIn,
};

async function run(options: { fixed?: boolean; weak?: string[]; codes?: boolean; lifetimeMs?: number; refusal?: number; dead?: boolean } = {}, over: Partial<RecoveryConfig> = {}, deliver?: (add: (mail: FixtureMail) => void, waited: () => boolean) => (mail: FixtureMail) => void) {
  const box = fakeMailpit();
  const boxPort = await listen(box.server);
  box.add({ to: `not-${THROWAWAY}`, text: "http://localhost/reset?token=somebody-elses-token", html: "" });
  // The app's clock moves as far as the check waits.
  let late = 0;
  const app = createWriteApp(0, { ...options, now: () => late, deliver: deliver ? deliver(box.add, () => late > 0) : box.add });
  const port = await listen(app);
  const origin = `http://localhost:${port}`;
  const log: ProxyLogEntry[] = [];
  const config: ProxyConfig = {
    allow: [{ host: "localhost", port }],
    hostMap: { localhost: "127.0.0.1" },
    methods: ["GET", "HEAD", "OPTIONS"],
    recovery: { ...settings, mailbox: `http://localhost:${boxPort}`, origin, mailboxVia: "127.0.0.1", ...over },
  };
  const ledger = testLedger();
  const facts = await recoveryOf(config, (entry) => void log.push(entry), ledger.gate, async (ms) => void (ms >= 60_000 && (late += ms)));
  return { app, box, log, facts, origin, ledger };
}
const outcomes = (facts: Awaited<ReturnType<typeof run>>["facts"]) => Object.fromEntries(facts.results.map((one) => [one.check, one.outcome]));
/** The fixture sends a link, so a limit on wrong codes is not for it. */
const all = (outcome: string) => Object.fromEntries(RECOVERY_CHECKS.map((check) => [check, check === "guessing" ? "unknown" : outcome]));
const LINKED = RECOVERY_CHECKS.filter((check) => check !== "guessing");

describe("the recovery check", () => {
  it("finds every weak point of the vulnerable copy, and none in the fixed one", async () => {
    const bad = await run();
    expect(bad.facts.worked, bad.facts.notes.join(" ")).toBe(true);
    const good = await run({ fixed: true });
    expect(good.facts.worked, good.facts.notes.join(" ")).toBe(true);
    expect(outcomes(good.facts)).toEqual(all("sound"));
    expect(outcomes(bad.facts)).toEqual(all("weak"));
    const at = { origin: bad.origin, requestPath: "/api/forgot", resetPath: "/api/reset" };
    expect(recoveryDrafts(bad.facts, at).map((one) => one.ruleId).sort()).toEqual(LINKED.map((check) => `recovery:${check}`).sort());
    expect(new Set(recoveryDrafts(bad.facts, at).map((one) => one.fingerprint)).size).toBe(LINKED.length);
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
      for (const email of app.planted.resetsAskedFor) expect(email === THROWAWAY || email === SECOND_THROWAWAY || /^qaphela-[0-9a-f]{12}@example\.com$/.test(email), email).toBe(true);
      expect(app.planted.resetsAskedFor.length).toBeLessThanOrEqual(20);
      expect(box.asked.every((one) => one.startsWith("GET /api/v1/"))).toBe(true);
      expect(box.asked.some((one) => one.endsWith("/message/m1"))).toBe(false);
      const text = JSON.stringify([log, facts]);
      for (const secret of app.planted.secrets) expect(text.includes(secret)).toBe(false);
      expect(new Set(log.map((entry) => entry.kind))).toEqual(new Set(["recovery", "mailbox"]));
      expect(log.filter((entry) => entry.decision !== "allow")).toEqual([]);
    }
  });

  it("looks for a limit on wrong codes with ten of them, and no more", async () => {
    const reset = (log: ProxyLogEntry[]) => log.filter((entry) => entry.path === "/api/reset").length;
    const bad = await run({ weak: ["guessing"], codes: true }, { token: { place: "code" } });
    expect(outcomes(bad.facts)).toMatchObject({ guessing: "weak", "link-host": "unknown", reuse: "sound", "made-up": "sound", "other-account": "sound", lifetime: "sound" });
    expect(bad.facts.results.find((one) => one.check === "guessing")?.detail).toContain("After 10 wrong codes in a row");
    const good = await run({ weak: [], codes: true }, { token: { place: "code" } });
    expect(outcomes(good.facts)).toMatchObject({ guessing: "sound", reuse: "sound", "made-up": "sound" });
    for (const { log, app, facts } of [bad, good]) {
      expect(reset(log)).toBeLessThanOrEqual(22);
      for (const secret of app.planted.secrets) expect(JSON.stringify([log, facts]).includes(secret)).toBe(false);
    }
  });
  it("tries as many wrong codes as a person asked for, and stops at the first limit", async () => {
    const resets = (log: ProxyLogEntry[]) => log.filter((entry) => entry.path === "/api/reset").length;
    const bad = await run({ weak: ["guessing"], codes: true }, { token: { place: "code" }, wrongCodes: 100 });
    expect(bad.facts.results.find((one) => one.check === "guessing")).toMatchObject({ outcome: "weak", detail: expect.stringContaining("After 100 wrong codes in a row") as string });
    expect(resets(bad.log)).toBeGreaterThan(100);
    expect(resets(bad.log)).toBeLessThanOrEqual(112);
    const good = await run({ weak: [], codes: true }, { token: { place: "code" }, wrongCodes: 100 });
    expect(outcomes(good.facts)).toMatchObject({ guessing: "sound" });
    const limited = await run({ weak: [], codes: true, refusal: 429 }, { token: { place: "code" }, wrongCodes: 100 });
    expect(limited.facts.results.find((one) => one.check === "guessing")).toMatchObject({ outcome: "sound", detail: expect.stringContaining("asked to wait") as string });
    expect(resets(limited.log)).toBeLessThan(30);
  });

  describe("with a lifetime longer than a scan waits", () => {
    const DAY = 24 * 60;
    const HOUR_MS = 3_600_000;
    /** One application and one mailbox, scanned again and again. Its clock and that of the check are the same. */
    async function scans(options: Parameters<typeof createWriteApp>[1], over: Partial<RecoveryConfig> = {}) {
      const box = fakeMailpit();
      const mailbox = `http://localhost:${await listen(box.server)}`;
      let at = Date.parse("2026-12-17T10:00:00Z");
      const app = createWriteApp(0, { ...options, now: () => at, deliver: box.add });
      const port = await listen(app);
      const waits: number[] = [];
      const log: ProxyLogEntry[] = [];
      const scan = (earlier?: LeftToken, now: Partial<RecoveryConfig> = {}) =>
        recoveryOf(
          { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET"], recovery: { ...settings, lifetimeMinutes: DAY, mailbox, origin: `http://localhost:${port}`, mailboxVia: "127.0.0.1", ...over, ...now, ...(earlier ? { earlier } : {}) } },
          (entry) => void log.push(entry), testLedger().gate, async (ms) => void waits.push(ms), () => at,
        );
      return { app, box, log, waits, scan, later: (hours: number) => void (at += hours * HOUR_MS) };
    }
    const lifetime = (facts: RecoveryFacts) => facts.results.filter((one) => one.check === "lifetime");

    it("leaves a token and waits for nothing, and the next scan finds out", async () => {
      for (const weak of [true, false]) {
        const { app, log, waits, scan, later } = await scans({ weak: weak ? ["lifetime"] : [], lifetimeMs: DAY * 60_000 });
        const first = await scan();
        expect(lifetime(first)).toMatchObject([{ outcome: "unknown", detail: expect.stringContaining("The first scan after 2026-12-18 10:00 UTC tries it.") as string }]);
        expect(first.left).toEqual({ mail: expect.stringMatching(/^[0-9a-f]{64}$/) as string, at: "2026-12-17T10:00:00.000Z" });
        later(25);
        const second = await scan(first.left);
        expect(lifetime(second), String(weak)).toMatchObject([{ outcome: weak ? "weak" : "sound", detail: expect.stringContaining(weak ? "still set a new password 25 hours after" : "no longer worked after 25 hours, and a fresh one did") as string }]);
        // And it leaves one for the scan after it.
        expect(second.left?.mail).not.toBe(first.left?.mail);
        expect(second.notes.join(" ")).toContain("left unused in the test mailbox");
        expect(waits.every((ms) => ms < 1000)).toBe(true);
        for (const secret of app.planted.secrets) expect(JSON.stringify([log, first, second]).includes(secret)).toBe(false);
      }
    });
    it("says nothing when the scan came too early, the message is gone, or another one was asked for since", async () => {
      const early = await scans({ weak: ["lifetime"] });
      const one = await early.scan();
      early.later(23);
      const two = await early.scan(one.left);
      expect(lifetime(two)).toMatchObject([{ outcome: "unknown", detail: expect.stringContaining("so the wait starts again") as string }]);
      expect(two.left?.at).toBe("2026-12-18T09:00:00.000Z");

      const gone = await scans({ fixed: true });
      const { left } = await gone.scan();
      gone.later(25);
      gone.box.empty();
      expect(lifetime(await gone.scan(left))).toMatchObject([{ outcome: "unknown", detail: expect.stringContaining("no longer in the mailbox") as string }]);

      const other = await scans({ fixed: true });
      const before = await other.scan();
      other.later(25);
      other.box.add({ to: THROWAWAY, text: "http://localhost/reset?token=another", html: "" });
      expect(lifetime(await other.scan(before.left))).toMatchObject([{ outcome: "unknown", detail: expect.stringContaining("Somebody asked for another reset") as string }]);
    });
    it("strikes the token of the last scan out of the log of this one", async () => {
      const { app, log, scan, later } = await scans({ fixed: true });
      const { left } = await scan();
      later(25);
      log.splice(0);
      await scan(left, { reset: { path: "/api/reset/{token}", type: "json", fields: { password: "{password}" } } });
      // The old one, and then the fresh one that this scan asked for.
      expect(log.filter((entry) => entry.path === "/api/reset/****").length).toBe(2);
      for (const secret of app.planted.secrets) expect(JSON.stringify(log).includes(secret)).toBe(false);
    });
    it("blames no age when fresh tokens do not work either", async () => {
      const { scan, later } = await scans({ fixed: true, dead: true });
      const first = await scan();
      later(25);
      expect(await scan(first.left ?? { mail: "0".repeat(64), at: "2026-12-17T10:00:00.000Z" })).toMatchObject({ worked: false, results: [] });
    });
  });
  it("judges an application that refuses with a server error, as crAPI does", async () => {
    const code = { token: { place: "code" } } as const;
    const bad = await run({ weak: ["guessing"], codes: true, refusal: 500 }, code);
    expect(outcomes(bad.facts)).toMatchObject({ guessing: "weak", reuse: "sound", "made-up": "sound", older: "sound", "other-account": "sound", lifetime: "sound" });
    expect(bad.facts.results.find((one) => one.check === "reuse")?.detail).toContain("(500), and a valid one worked afterwards");
    expect(outcomes((await run({ weak: [], codes: true, refusal: 503 }, code)).facts)).toMatchObject({ guessing: "sound", "made-up": "sound" });
    // With nothing after it that needs a valid token, one is tried for the purpose.
    expect(outcomes((await run({ fixed: true, refusal: 500 }, { second: undefined, lifetimeMinutes: undefined })).facts)).toMatchObject({ reuse: "sound", older: "sound" });
    for (const weak of ["reuse", "made-up", "older", "other-account", "lifetime"]) expect(outcomes((await run({ weak: [weak], refusal: 500 })).facts), weak).toEqual({ ...all("sound"), [weak]: "weak" });
  });
  it("does not call an application safe that is out of order", async () => {
    const { facts } = await run({ fixed: true, refusal: 500, dead: true });
    expect(facts.worked).toBe(true);
    for (const check of ["reuse", "made-up", "older", "other-account", "lifetime"]) expect(outcomes(facts)[check], check).toBe("unknown");
  });
  it("says what it did not try, and blames nobody for an account that is not there", async () => {
    const bare = await run({ fixed: true }, { second: undefined, lifetimeMinutes: undefined });
    expect(outcomes(bare.facts)).toEqual({ ...all("sound"), "other-account": "unknown", lifetime: "unknown" });
    const missing = await run({ fixed: true }, { second: "nobody@example.com" });
    expect(missing.facts.results.find((one) => one.check === "other-account")).toMatchObject({ outcome: "unknown" });
    // Twice as long as a person said is a weakness. As long as they said is not.
    expect(outcomes((await run({ weak: [], lifetimeMs: 120_000 })).facts).lifetime).toBe("weak");
    expect(outcomes((await run({ weak: [], lifetimeMs: 120_000 }, { lifetimeMinutes: 2 })).facts).lifetime).toBe("sound");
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
  it("concludes nothing from a refusal when an account's own fresh token is refused too", async () => {
    const spoiled = (mail: FixtureMail) => ({ ...mail, text: mail.text.replace(/token=\w{6}/, "token=000000"), html: mail.html.replace(/token=\w{6}/, "token=000000") });
    const of = (facts: Awaited<ReturnType<typeof run>>["facts"], check: string) => facts.results.find((one) => one.check === check);
    const second = await run({ fixed: true }, {}, (add) => (mail) => add(mail.to === SECOND_THROWAWAY ? spoiled(mail) : mail));
    expect(of(second.facts, "other-account")).toMatchObject({ outcome: "unknown", detail: expect.stringContaining("token of its own") as string });
    const later = await run({ fixed: true }, {}, (add, waited) => (mail) => add(waited() ? spoiled(mail) : mail));
    expect(of(later.facts, "lifetime")).toMatchObject({ outcome: "unknown", detail: expect.stringContaining("fresh token did not work either") as string });
  });
  it("reads the mailbox for the two throwaway accounts and for nobody else", async () => {
    const box = fakeMailpit();
    const port = await listen(box.server);
    const read = createMailReader({ ...settings, mailbox: `http://localhost:${port}`, mailboxVia: "127.0.0.1", origin: "http://localhost:1" }, () => {});
    expect(await read(THROWAWAY)).toEqual([]);
    expect(await read(SECOND_THROWAWAY)).toEqual([]);
    const before = box.asked.length;
    await expect(read("alice@example.com")).rejects.toThrow("not a throwaway account");
    expect(box.asked.length).toBe(before);
  });
  it("is refused by the proxy itself where it may not run", async () => {
    const config = (over: Partial<ProxyConfig>, recovery: Partial<RecoveryConfig & { origin: string }> = {}): ProxyConfig => ({ allow: [{ host: "localhost", port: 1 }], hostMap: {}, recovery: { ...settings, origin: "http://localhost:1", ...recovery }, ...over });
    const refused = (one: ProxyConfig) => recoveryOf(one, () => {}, testLedger().gate, async () => {});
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
    expect(problem({ second: "someone@gmail.com" })).toContain("never be a person's");
    expect(problem({ second: THROWAWAY.toUpperCase() })).toContain("another one than the first");
    for (const lifetimeMinutes of [0, 10_081, 1.5, Number.NaN]) expect(problem({ lifetimeMinutes }), String(lifetimeMinutes)).toContain("from 1 to 10080");
    for (const wrongCodes of [0, 9, 101, 10.5, Number.NaN]) expect(problem({ wrongCodes }), String(wrongCodes)).toContain("from 10 to 100");
    expect([problem({ lifetimeMinutes: 10_080, wrongCodes: 100 }), waitedMinutes({ lifetimeMinutes: 60 }), waitedMinutes({ lifetimeMinutes: 61 }), waitedMinutes({})]).toEqual([null, 60, 0, 0]);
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
