import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { secondStepDrafts } from "@/lib/engine/session-findings";
import { accountView } from "@/lib/findings/access-view";
import type { IdentityConfig, ReceivedResponse, Send, SentRequest } from "@/scanner-images/egress-proxy/identity";
import { otpCode, type OtpSettings, otpStep, readOtpKey } from "@/scanner-images/egress-proxy/otp";
import { createSender, type ProxyLogEntry, signInWay } from "@/scanner-images/egress-proxy/proxy";
import { checkSecondStep, type SecondStepFacts } from "@/scanner-images/egress-proxy/second-step";
import { ALICE_PAPER, ALICE_PASSWORD, createSignInApp, OTP_KEY } from "../fixtures/sign-in-app.mjs";
import { testLedger } from "./write-setup";

/** The second sign-in step (Phase 3E), through the proxy's own sender against the planted app, with one clock for both. */

const open: http.Server[] = [];
afterEach(() => {
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});

const PAGES = [{ path: "/papers", texts: [ALICE_PAPER] }];
const START = 1_700_000_010_000;

async function run(weak: string[], over: Partial<IdentityConfig> = {}, options: { pages?: typeof PAGES; through?: (send: Send, clock: { time: number }) => Send } = {}) {
  const clock = { time: START };
  const { app, planted } = createSignInApp(0, 0, { weak, now: () => clock.time });
  open.push(app);
  const port = await new Promise<number>((resolve) => app.listen(0, "127.0.0.1", () => resolve((app.address() as AddressInfo).port)));
  const identity: IdentityConfig = { id: "a", label: "alice", origin: `http://localhost:${port}`, kind: "form", loginPath: "/login", usernameField: "email", passwordField: "password", username: "alice", secret: ALICE_PASSWORD, checkPath: "/home", checkText: "Hello alice", otpSecret: OTP_KEY, otpField: "code", ...over };
  const log: ProxyLogEntry[] = [];
  const ledger = testLedger();
  const send = createSender({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, identity, (entry) => void log.push(entry), undefined, signInWay(identity, ledger.gate));
  const facts = await checkSecondStep(identity, options.pages ?? PAGES, options.through?.(send, clock) ?? send, () => clock.time, async (ms) => void (clock.time += ms));
  return { facts, planted, log, ledger, waited: clock.time - START, drafts: secondStepDrafts(facts, { label: "alice", origin: identity.origin, loginUrl: `${identity.origin}/login` }) };
}
const rules = (one: Awaited<ReturnType<typeof run>>) => one.drafts.map((draft) => [draft.ruleId, draft.severity]);

describe("the second sign-in step", () => {
  it("holds in the careful copy, and nothing is reported", async () => {
    const good = await run([]);
    expect(good.facts).toEqual({ skipped: [], reused: false, older: false, notes: [] });
    expect(good.drafts).toEqual([]);
    // One for the questions, two that are refused, and one for the control.
    expect([good.planted.codesUsed, good.planted.codesRefused]).toEqual([2, 2]);
    expect(good.waited).toBeLessThan(120_000);
  });
  it("is found to be skipped, with the private text as the proof", async () => {
    const bad = await run(["skip"]);
    expect(bad.facts).toEqual({ skipped: [{ path: "/papers", private: true }, { path: "/home", private: false }], reused: false, older: false, notes: [] });
    expect(rules(bad)).toEqual([["session:second-step-skipped", "high"]]);
    expect(bad.drafts[0]).toMatchObject({ location: { value: expect.stringMatching(/\/papers$/) as string }, description: expect.stringContaining("/papers, /home, twice, with a private text") as string });
  });
  it("is found to take a code twice, and an older one", async () => {
    const reuse = await run(["reuse"]);
    expect(reuse.facts).toMatchObject({ skipped: [], reused: true, older: false });
    expect(rules(reuse)).toEqual([["session:code-reuse", "medium"]]);
    const older = await run(["older"]);
    expect(older.facts).toMatchObject({ skipped: [], reused: false, older: true });
    expect(rules(older)).toEqual([["session:code-older", "low"]]);
    // One cause and one fix, so one finding.
    expect(rules(await run(["older", "reuse"]))).toEqual([["session:code-reuse", "medium"]]);
  });
  it("keeps every secret out of the log, the ledger and what it reports", async () => {
    const all = await run(["skip", "reuse", "older"]);
    const settings = readOtpKey(OTP_KEY) as OtpSettings;
    const codes = Array.from({ length: 8 }, (_, i) => otpCode(settings, otpStep(settings, START) + i - 1));
    const text = JSON.stringify([all.facts, all.drafts, all.log, [...all.ledger.saved.values()].map((one) => ({ ...one, id: "" }))]);
    for (const secret of [OTP_KEY, ALICE_PASSWORD, ALICE_PAPER, ...all.planted.sessions.keys(), ...codes.map((code) => `"${code}"`), ...codes.map((code) => `=${code}`)]) expect(text.includes(secret), secret).toBe(false);
    expect(all.ledger.saved.size).toBeGreaterThan(6);
    expect(all.log.filter((entry) => entry.method === "POST").every((entry) => entry.change !== undefined)).toBe(true);
  });

  it("is not called skipped without a text to tell by, or by a page that asks for the code", async () => {
    const bare = await run(["skip"], { checkText: undefined }, { pages: [] });
    expect(bare.facts.skipped).toBeNull();
    expect(bare.facts.notes.join(" ")).toContain("no private text");
    const asking: (send: Send) => Send = (send) => async (request) => {
      const answer = await send(request);
      return request.path === "/home" && answer.status === 302 ? { ...answer, status: 200, body: '<h1>Hello alice</h1><form method="post" action="/code"><input name="code"></form>' } : answer;
    };
    expect((await run([], {}, { pages: [], through: asking })).facts.skipped).toEqual([]);
  });
  it("says nothing of an address that a visitor opens too, or that did not show its text to the full sign-in", async () => {
    const shown: (send: Send) => Send = (send) => async (request) => (request.path === "/papers" ? { status: 200, headers: {}, body: ALICE_PAPER } : send(request));
    const open = await run([], { checkText: undefined }, { through: shown });
    expect(open.facts.skipped).toBeNull();
    const other = await run(["skip"], { checkText: undefined }, { pages: [{ path: "/papers", texts: ["not on this page"] }] });
    expect(other.facts.skipped).toBeNull();
    expect(other.facts.notes.join(" ")).toContain("no address showed its text");
  });
  it("needs it twice", async () => {
    let seen = 0;
    const once: (send: Send) => Send = (send) => async (request) => {
      const answer = await send(request);
      return request.path === "/papers" && answer.status === 302 && request.headers.cookie && ++seen === 1 ? { status: 200, headers: {}, body: ALICE_PAPER } : answer;
    };
    expect((await run([], {}, { through: once })).facts.skipped).toEqual([]);
    expect(seen).toBeGreaterThan(1);
  });
  it("does not open what the identity must avoid", async () => {
    const kept = await run(["skip"], { avoidPaths: ["/papers"] });
    expect(kept.facts.skipped).toEqual([{ path: "/home", private: false }]);
    expect(kept.log.some((entry) => entry.path === "/papers")).toBe(false);
  });

  /** From the n-th code on, the application answers this instead. */
  const after = (n: number, answer: ReceivedResponse) => {
    let codes = 0;
    return (send: Send): Send => (request: SentRequest) => (request.method === "POST" && request.path === "/code" && ++codes >= n ? Promise.resolve(answer) : send(request));
  };
  it("concludes nothing from a refusal when the account is locked afterwards", async () => {
    const locked = await run([], {}, { through: after(2, { status: 403, headers: {}, body: "Locked" }) });
    expect(locked.facts).toMatchObject({ reused: null, older: null });
    expect(locked.facts.notes.join(" ")).toContain("may be locked");
    expect(locked.drafts).toEqual([]);
  });
  it("does not take being asked to wait, or an error, for a refusal", async () => {
    for (const status of [429, 503]) {
      const { facts } = await run([], {}, { through: after(2, { status, headers: {}, body: "" }) });
      expect(facts, String(status)).toMatchObject({ reused: null, older: null });
      expect(facts.notes.join(" ")).toContain(`answered ${status}`);
    }
  });
  it("does not call the step sound when a page asked to wait", async () => {
    let seen = 0;
    const busy: (send: Send) => Send = (send) => (request) => (request.path === "/papers" && ++seen > 2 ? Promise.resolve({ status: 429, headers: {}, body: "" }) : send(request));
    const { facts } = await run(["skip"], { checkText: undefined }, { through: busy });
    expect(facts.skipped).toBeNull();
    expect(facts.notes.join(" ")).toContain("asked to wait (429)");
  });
  it("stops when a fresh code does not sign in, and when there is no second step", async () => {
    const wrong = await run([], { otpSecret: "GEZDGNBVGY3TQOJQ" });
    expect(wrong.facts).toMatchObject({ skipped: null, reused: null, older: null, notes: [expect.stringContaining("a fresh code did not sign in")] });
    expect(wrong.planted.codesRefused).toBe(1);
    const none = await run([], { otpSecret: undefined });
    expect(none.facts.notes.join(" ")).toContain("no two-factor codes");
    expect(none.planted.requests).toBe(0);
  });
  it("never sends a code that the scan itself may have used a moment before", async () => {
    const sent: (string | null)[] = [];
    const listening: (send: Send) => Send = (send) => (request) => {
      if (request.method === "POST" && request.path === "/code") sent.push(new URLSearchParams(request.body).get("code"));
      return send(request);
    };
    await run([], {}, { through: listening });
    const settings = readOtpKey(OTP_KEY) as OtpSettings;
    const code = (later: number) => otpCode(settings, otpStep(settings, START) + later);
    expect(sent).toEqual([code(2), code(2), code(1), code(3)]);
  });
  it("does not try an old code when signing in was too slow for it to say anything", async () => {
    const slow = (send: Send, clock: { time: number }): Send => async (request) => {
      if (request.method === "POST" && request.path === "/code") clock.time += 31_000;
      return send(request);
    };
    const { facts } = await run([], {}, { through: slow });
    expect(facts).toMatchObject({ reused: null, older: null });
    expect(facts.notes.join(" ")).toContain("took so long");
  });
});

describe("the second step of a JSON sign-in", () => {
  const settings = readOtpKey(OTP_KEY) as OtpSettings;
  /** `half`: what the answer to the password holds. `full`: which token opens the account. */
  async function json(shape: "two-requests" | "one-request", weak: boolean) {
    let time = START;
    let last = -1;
    const reply = (status: number, body: object = {}) => Promise.resolve({ status, headers: {}, body: JSON.stringify(body) });
    const send: Send = ({ path, headers, body = "" }) => {
      const token = /^Bearer (.+)$/.exec(headers.authorization ?? "")?.[1];
      if (path === "/api/me") return token === "full-token-000001" || (weak && token === "half-token-000001") ? reply(200, { paper: ALICE_PAPER }) : reply(401);
      const sent = JSON.parse(body) as Record<string, string>;
      const step = otpStep(settings, time);
      const good = [step, step - 1].find((one) => one > last && sent.code === otpCode(settings, one));
      if (good !== undefined) last = good;
      if (path === "/api/login" && shape === "two-requests") return reply(401, { mfa: { mfaToken: "half-token-000001" } });
      if (path === "/api/verify" && sent.mfaToken !== "half-token-000001") return reply(400);
      if (weak && shape === "one-request" && sent.code === undefined) return reply(200, { token: "full-token-000001" });
      return good === undefined ? reply(401) : reply(200, { token: "full-token-000001" });
    };
    const identity: IdentityConfig = { id: "a", label: "alice", origin: "http://a.test", kind: "json", loginPath: "/api/login", username: "a", secret: "pw", checkPath: "/api/me", otpSecret: OTP_KEY, otpField: "code", ...(shape === "two-requests" ? { otpPath: "/api/verify" } : {}) };
    return checkSecondStep(identity, [{ path: "/api/me", texts: [ALICE_PAPER] }], send, () => time, async (ms) => void (time += ms));
  }
  it.each(["two-requests", "one-request"] as const)("is tested for %s", async (shape) => {
    const held: SecondStepFacts = { skipped: [], reused: false, older: false, notes: [] };
    expect(await json(shape, false)).toEqual(held);
    expect(await json(shape, true)).toEqual({ ...held, skipped: [{ path: "/api/me", private: true }] });
  });
});

describe("an account that may do more and needs no second step", () => {
  const view = (role: string, likely: "elevated" | "ordinary" | null, passwordOnly?: boolean) => accountView({ id: "a", label: "a", role, likely, evidence: [], ...(passwordOnly ? { passwordOnly } : {}) }, []).secondStep;
  it("is put before a person, and an ordinary or unknown one is not", () => {
    expect(view("admin", null, true)).toContain("is given as an administrator's account");
    expect(view("", "elevated", true)).toContain("looks like an administrator's account");
    expect([view("user", "elevated", true), view("", null, true), view("", "ordinary", true), view("admin", "elevated")]).toEqual([null, null, null, null]);
  });
});
