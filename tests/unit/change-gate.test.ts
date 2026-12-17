import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { CHANGE_WORD, cleanupWord, isUnsettled, needsPerson, whatToDo, type Change } from "@/lib/writes/change-words";
import { scannerText } from "@/lib/writes/changes";
import { type ChangeEvent, ChangeGate, describeBody, type HeldChange, namesOnly } from "@/scanner-images/egress-proxy/hold";
import { IdentitySession } from "@/scanner-images/egress-proxy/identity";
import { createEgressProxy, createSender, type ProxyConfig, type ProxyLogEntry, recoveryOf, signInWay } from "@/scanner-images/egress-proxy/proxy";
import { createWriteApp, type FixtureMail, SECOND_THROWAWAY, THROWAWAY } from "../fixtures/write-app.mjs";
import { files, memos } from "../fixtures/write-recipes";
import { closeAll, setup, testLedger } from "./write-setup";

/** Nothing that can change the target leaves the proxy before its entry is saved (Phase 3F, step 3). */

const open: http.Server[] = [];
afterEach(() => {
  closeAll();
  for (const server of open.splice(0)) {
    server.closeAllConnections();
    server.close();
  }
});
const listen = async (server: http.Server) => {
  open.push(server);
  return new Promise<number>((resolve) => server.listen(0, "127.0.0.1", () => resolve((server.address() as AddressInfo).port)));
};

const change = (over: Partial<HeldChange> = {}): HeldChange => ({ id: "c1", kind: "write", op: "create", method: "POST", url: "http://localhost/notes", ...over });

describe("the gate", () => {
  const gated = (options: { saveMs?: number; silentMs?: number; nowMs?: () => number } = {}) => {
    const told: ChangeEvent[] = [];
    return { told, gate: new ChangeGate({ tell: (event) => void told.push(event), ...options }) };
  };
  it("lets a request go only for a yes to that request", async () => {
    const { gate, told } = gated();
    let gone = false;
    const held = gate.hold(change()).then(() => (gone = true));
    gate.answer("another", true);
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(gone).toBe(false);
    gate.answer("c1", true);
    await held;
    gate.ended("c1", { outcome: "answered", status: 200 });
    gate.ended("c1", { outcome: "lost", reason: "late" });
    expect(told.map((one) => one.event)).toEqual(["change", "change-end"]);
  });
  it("refuses on a no, and says that it never left", async () => {
    const { gate, told } = gated();
    const held = gate.hold(change());
    gate.answer("c1", false, "the disk is full");
    await expect(held).rejects.toThrow("the disk is full");
    expect(told.at(-1)).toEqual({ event: "change-end", id: "c1", end: { outcome: "not_sent", reason: "the disk is full" } });
  });
  it("refuses when no answer comes, and a late yes changes nothing", async () => {
    const { gate } = gated({ saveMs: 20 });
    const held = gate.hold(change());
    await expect(held).rejects.toThrow("did not confirm it in time");
    gate.answer("c1", true);
    const again = gate.hold(change({ id: "c2" }));
    await expect(again).rejects.toThrow("in time");
  });
  it("takes nothing more once the worker went silent, also when it comes back", async () => {
    let now = 0;
    const { gate, told } = gated({ silentMs: 1000, nowMs: () => now });
    now = 1001;
    await expect(gate.hold(change())).rejects.toThrow("the worker is gone");
    gate.heard();
    await expect(gate.hold(change({ id: "c2" }))).rejects.toThrow("the worker is gone");
    expect(told).toEqual([]);
  });
  it("lets nothing go that waits when it is closed", async () => {
    const { gate } = gated();
    const held = gate.hold(change());
    gate.close("the worker is gone");
    await expect(held).rejects.toThrow("the worker is gone");
  });
});

describe("what an entry holds", () => {
  it("is a short start of the body, and its hash", () => {
    expect(describeBody(undefined)).toEqual({});
    const long = describeBody("x".repeat(5000));
    expect(long.excerpt).toHaveLength(600);
    expect(long).toMatchObject({ bodyBytes: 5000, bodySha256: expect.stringMatching(/^[0-9a-f]{64}$/) as string });
  });
  it("is only the names where the values are secrets", () => {
    expect(namesOnly('{"email":"a@example.com","password":"Qa7!x","n":5}', "application/json", ["a@example.com"])).toBe('{"email":"a@example.com","password":"****","n":"****"}');
    expect(namesOnly("email=a%40example.com&password=Qa7%21x&_csrf=abc", "application/x-www-form-urlencoded", ["a@example.com"])).toBe("email=a@example.com&password=****&_csrf=****");
    expect(namesOnly('["secret"]', "application/json", [])).toBe("****");
    expect(namesOnly("not json: secret", "application/json", [])).toBe("****");
  });
});

describe("the write tests", () => {
  it("send nothing without a saved entry, and every change that arrives has one", async () => {
    const ledger = testLedger();
    const arrivedUnsaved: string[] = [];
    const { writer, input, log, app, ids } = await setup([files, memos], { ledger });
    app.prependListener("request", (req: http.IncomingMessage) => {
      if (req.method === "GET" || req.url?.startsWith("/api/login")) return;
      if (![...ledger.saved.values()].some((one) => one.url.endsWith(req.url ?? "") && one.method === req.method && !ledger.ends.has(one.id))) arrivedUnsaved.push(`${req.method} ${req.url}`);
    });
    const made = await input.create(files, { id: "alice", label: "alice" });
    expect(made.id).not.toBeNull();
    expect((await writer.remove(made.marker)).gone).toBe(true);
    expect(arrivedUnsaved).toEqual([]);
    expect(ids.size).toBe(1);
    const sent = log.filter((entry) => entry.kind === "write" && entry.decision === "allow");
    expect(sent.length).toBeGreaterThan(1);
    const about = [...ledger.saved.values()].filter((one) => one.kind === "write");
    expect(sent.map((entry) => entry.change).sort()).toEqual(about.map((one) => one.id).sort());
    const [create] = about;
    const remove = [...ledger.saved.values()].find((one) => one.op === "delete");
    expect(create).toMatchObject({ op: "create", marker: made.marker, identity: "alice" });
    expect(create?.cleanup).toBeUndefined();
    expect(create?.excerpt).toContain(made.marker);
    expect(remove).toMatchObject({ op: "delete", cleanup: true, marker: made.marker, record: made.id });
    expect([...ledger.checks.values()].map((one) => one.effect)).toEqual(["seen", "seen"]);
  });
  it("send nothing when the entry cannot be saved", async () => {
    const ledger = testLedger((one) => (one.kind === "write" ? "its entry could not be saved" : null));
    const { input, app, log } = await setup([files], { ledger });
    const made = await input.create(files, { id: "alice", label: "alice" });
    expect(made).toMatchObject({ state: "not_made", id: null });
    expect(made.note).toContain("its entry could not be saved");
    expect(app.planted.changes).toEqual([]);
    expect(log.filter((entry) => entry.kind === "write" && entry.decision === "allow")).toEqual([]);
  });
  it("send nothing from a proxy that has no gate", async () => {
    let arrived = 0;
    const port = await listen(http.createServer((_req, res) => void (arrived++, res.end("ok"))));
    const log: ProxyLogEntry[] = [];
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, (entry) => void log.push(entry));
    const answer = await proxy.change("POST", `http://localhost:${port}/notes`, {}, "x", { op: "create" });
    expect(answer).toMatchObject({ status: 403, body: expect.stringContaining("no ledger") as string });
    expect([arrived, log.at(-1)?.decision]).toEqual([0, "deny"]);
  });
  it("call a lost answer lost, and do not send it again", async () => {
    let arrived = 0;
    const port = await listen(http.createServer((req) => void (arrived++, req.socket.destroy())));
    const ledger = testLedger();
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, () => {}, undefined, { gate: ledger.gate });
    for (const body of ["x", undefined]) await proxy.change("DELETE", `http://localhost:${port}/notes/1`, {}, body, { op: "delete" });
    expect(arrived).toBe(2);
    expect([...ledger.ends.values()].map((one) => one.outcome)).toEqual(["lost", "lost"]);
  });
  it("say that it was not sent when no connection was opened", async () => {
    const server = http.createServer();
    const port = await listen(server);
    await new Promise((resolve) => server.close(resolve));
    const ledger = testLedger();
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } }, () => {}, undefined, { gate: ledger.gate });
    await proxy.change("POST", `http://localhost:${port}/notes`, {}, "x", { op: "create" });
    expect([...ledger.ends.values()]).toMatchObject([{ outcome: "not_sent" }]);
  });
});

describe("what scanners send", () => {
  const through = (port: number, to: string, method: string, body = "", headers: http.OutgoingHttpHeaders = {}) =>
    new Promise<number>((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port, method, path: to, agent: false, headers: { host: new URL(to).host, ...headers, ...(body ? { "content-length": Buffer.byteLength(body) } : {}) } }, (res) => res.resume().on("end", () => resolve(res.statusCode ?? 0)));
      req.on("error", reject);
      req.end(body);
    });
  async function deep(ledger?: ReturnType<typeof testLedger>) {
    const arrived: string[] = [];
    const port = await listen(http.createServer((req, res) => void (arrived.push(`${req.method} ${req.url}`), req.url === "/drop" ? req.socket.destroy() : res.end("ok"))));
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS", "POST"] }, () => {}, undefined, ledger ? { gate: ledger.gate } : {});
    return { arrived, at: await listen(proxy), origin: `http://localhost:${port}` };
  }
  it("waits for its entry when it is a POST, and not when it reads", async () => {
    const ledger = testLedger();
    const { arrived, at, origin } = await deep(ledger);
    expect(await through(at, `${origin}/a?x=1`, "POST", "q=1")).toBe(200);
    expect(await through(at, `${origin}/a`, "GET")).toBe(200);
    expect(await through(at, `${origin}/drop`, "POST", "\0")).toBe(502);
    expect(arrived).toEqual(["POST /a?x=1", "GET /a", "POST /drop"]);
    expect([...ledger.saved.values()]).toMatchObject([{ kind: "scan", op: "probe", url: `${origin}/a?x=1`, excerpt: "q=1" }, { kind: "scan", excerpt: "\uFFFD" }]);
    expect([...ledger.ends.values()].map((one) => one.outcome)).toEqual(["answered", "lost"]);
  });
  it("is not sent when nothing can be saved, or without a ledger", async () => {
    for (const ledger of [testLedger(() => "the database is gone"), undefined]) {
      const { arrived, at, origin } = await deep(ledger);
      expect(await through(at, `${origin}/a`, "POST", "q=1")).toBe(403);
      expect(await through(at, `${origin}/a`, "GET")).toBe(200);
      expect(arrived).toEqual(["GET /a"]);
    }
  });
  it("is kept without the values that have the name of a secret", () => {
    const kept = (excerpt: string, url = "http://localhost/a?token=hunter22&q=1") => scannerText({ url, excerpt, bodySha256: "h", bodyBytes: excerpt.length });
    for (const body of ["user=x&password=hunter22&_csrf=hunter22", '{"user":"x","password":"hunter22","n":{"token": "hunter22"}}', '--b\r\nContent-Disposition: form-data; name="password"\r\n\r\nhunter22\r\n--b--']) {
      expect(JSON.stringify(kept(body)), body).not.toContain("hunter22");
      expect(kept(body).bodySha256).toBeNull();
    }
    expect(kept("q=1&name=x")).toMatchObject({ bodyExcerpt: "q=1&name=x", bodySha256: "h" });
  });
});

describe("the sign-in of an identity", () => {
  const identity = { id: "alice", label: "alice", kind: "json" as const, loginPath: "/api/login", usernameField: "email", passwordField: "password", username: "alice", checkPath: "/me", secret: "hunter22-hunter22" };
  async function attempt(ledger?: ReturnType<typeof testLedger>, cleaning?: () => boolean) {
    const arrived: string[] = [];
    const port = await listen(http.createServer((req, res) => void (arrived.push(`${req.method} ${req.url}`), res.writeHead(req.method === "POST" || req.headers.cookie ? 200 : 401, req.method === "POST" ? { "set-cookie": "sid=abcdefgh" } : {}).end("{}"))));
    const full = { ...identity, origin: `http://localhost:${port}` };
    const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" } };
    const session = new IdentitySession(full, createSender(config, full, () => {}, undefined, ledger ? signInWay(full, ledger.gate, cleaning) : null), () => 0);
    return { arrived, done: session.start() };
  }
  it("has an entry with the names of its fields, and no password or name", async () => {
    const ledger = testLedger();
    const { arrived, done } = await attempt(ledger);
    await done;
    expect(arrived.filter((one) => one.startsWith("POST"))).toEqual(["POST /api/login"]);
    expect([...ledger.saved.values()]).toMatchObject([{ kind: "login", op: "sign-in", identity: "alice", excerpt: '{"email":"****","password":"****"}' }]);
  });
  it("says that it is for cleaning up, and only then", async () => {
    for (const cleaning of [true, false]) {
      const ledger = testLedger();
      await (await attempt(ledger, () => cleaning)).done;
      expect([...ledger.saved.values()].map((one) => one.cleanup)).toEqual([cleaning ? true : undefined]);
    }
  });
  it("is not sent without one", async () => {
    for (const ledger of [testLedger(() => "the database is gone"), undefined]) {
      const { arrived, done } = await attempt(ledger);
      await expect(done).rejects.toThrow("was not sent");
      expect(arrived.filter((one) => one.startsWith("POST"))).toEqual([]);
    }
  });
});

describe("the account recovery", () => {
  async function recover(ledger: ReturnType<typeof testLedger>) {
    const mails: FixtureMail[] = [];
    const box = await listen(
      http.createServer((req, res) => {
        const json = (value: unknown) => void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(value));
        const id = Number(/message\/m(\d+)$/.exec(req.url ?? "")?.[1]);
        const one = mails[id];
        if (one) return json({ Text: one.text, HTML: one.html });
        json({ messages: mails.map((mail, n) => ({ ID: `m${n}`, To: [{ Address: mail.to }] })).reverse() });
      }),
    );
    const app = createWriteApp(0, { fixed: true, deliver: (mail) => void mails.push(mail) });
    const posts: string[] = [];
    const bodies: string[] = [];
    app.prependListener("request", (req: http.IncomingMessage) => {
      if (req.method !== "POST") return;
      posts.push(req.url ?? "");
      req.on("data", (chunk: Buffer) => bodies.push(chunk.toString()));
    });
    const port = await listen(app);
    const config: ProxyConfig = {
      allow: [{ host: "localhost", port }],
      hostMap: { localhost: "127.0.0.1" },
      recovery: {
        email: THROWAWAY,
        second: SECOND_THROWAWAY,
        mailbox: `http://localhost:${box}`,
        mailboxVia: "127.0.0.1",
        origin: `http://localhost:${port}`,
        request: { path: "/api/forgot", type: "json", fields: { email: "{email}" } },
        reset: { path: "/api/reset", type: "json", fields: { token: "{token}", password: "{password}", email: "{email}" } },
        token: { place: "query", name: "token" },
        signIn: { kind: "json", loginPath: "/api/login", usernameField: "email", passwordField: "password", checkPath: "/me" },
      },
    };
    const facts = await recoveryOf(config, () => {}, ledger.gate, async () => {});
    return { facts, posts, bodies };
  }
  it("has an entry for every POST, sign-ins included, and no secret in any", async () => {
    const ledger = testLedger();
    const { facts, posts, bodies } = await recover(ledger);
    expect(facts.worked, facts.notes.join(" ")).toBe(true);
    expect(posts.length).toBeGreaterThan(10);
    expect([...ledger.saved.values()].map((one) => new URL(one.url).pathname)).toEqual(posts);
    expect(ledger.ends.size).toBe(posts.length);
    expect([...ledger.checks.values()].every((one) => one.effect === "seen")).toBe(true);
    const ops = new Set([...ledger.checks.keys()].map((id) => ledger.saved.get(id)?.op));
    expect(ops).toEqual(new Set(["reset-request", "reset"]));
    const secrets = bodies.flatMap((body) => Object.entries(JSON.parse(body) as Record<string, string>).flatMap(([name, value]) => (name === "email" ? [] : [value])));
    expect(secrets.length).toBeGreaterThan(10);
    const kept = JSON.stringify([[...ledger.saved.values()], [...ledger.checks.values()]]);
    for (const secret of secrets) expect(kept).not.toContain(secret);
  });
  it("sends no POST when nothing can be saved", async () => {
    const { facts, posts } = await recover(testLedger(() => "the database is gone"));
    expect(facts.worked).toBe(false);
    expect(posts).toEqual([]);
  });
});

describe("what a person is told", () => {
  const row = (over: Partial<Change>) => ({ kind: "write", op: "create", state: "unresolved", cleanup: "manual", artefact: null, marker: "qaphela-1", method: "POST", url: "http://localhost/notes", reportedBy: null, ...over }) as Change;
  it("never takes an answer, or the word of a person, for a check", () => {
    expect(CHANGE_WORD.response_received).not.toMatch(/change|success|effect/i);
    expect(cleanupWord(row({ cleanup: "reported", reportedBy: "Thandi" }))).toBe("Removed according to Thandi");
    expect(cleanupWord(row({ cleanup: "removed" }))).toBe("Removal checked");
  });
  it("an unresolved change stops the next one until it is settled, and a known leftover does not", () => {
    expect(isUnsettled(row({}))).toBe(true);
    expect(isUnsettled(row({ state: "attempted", cleanup: "none" }))).toBe(true);
    for (const cleanup of ["removed", "reported"] as const) expect([isUnsettled(row({ cleanup })), needsPerson(row({ cleanup }))]).toEqual([false, false]);
    expect([isUnsettled(row({ state: "effect_verified" })), needsPerson(row({ state: "effect_verified" }))]).toEqual([false, true]);
    expect(needsPerson(row({ state: "response_received", cleanup: "none" }))).toBe(false);
  });
  it("a lost request of a scanner or a sign-in is unresolved, and stops nothing", () => {
    for (const kind of ["scan", "login"] as const) expect([isUnsettled(row({ kind, cleanup: "none" })), needsPerson(row({ kind, cleanup: "none" }))]).toEqual([false, false]);
    expect(isUnsettled(row({ kind: "recovery", cleanup: "none" }))).toBe(true);
  });
  it("says where to look", () => {
    expect(whatToDo(row({}))).toContain("qaphela-1");
    expect(whatToDo(row({ artefact: "http://localhost/notes/7" }))).toContain("http://localhost/notes/7");
    expect(whatToDo(row({ kind: "recovery", op: "reset", cleanup: "none" }))).toContain("throwaway account");
    expect(whatToDo(row({ cleanup: "reported" }))).toBeNull();
  });
});
