import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import type { Subject } from "@/lib/engine/access";
import { testWrites, type WriteInput, type WriteTestResult } from "@/lib/engine/write-tests";
import { createCanary } from "@/lib/writes/canaries";
import { IdentitySession } from "@/scanner-images/egress-proxy/identity";
import type { WriteAsk } from "@/scanner-images/egress-proxy/ledger";
import { createEgressProxy, createSender, createWriter, DENIED_HEADER, type EgressServer, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { idBody, NEVER, recipeProblem, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { createWriteApp, STRANGER_TEXT, WRITE_USERS } from "../fixtures/write-app.mjs";
import { files, KNOWN_RECIPES, PLANTED_WRITES } from "../fixtures/write-recipes";

/** The write tests through the real proxy code and over real sockets, against the known-answer app. */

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

type Name = keyof typeof WRITE_USERS;

async function setup(recipes: WriteRecipe[], options: { fixed?: boolean; maxWrites?: number; cleanupOnly?: boolean; app?: ReturnType<typeof createWriteApp> } = {}) {
  const app = options.app ?? createWriteApp(0, options);
  const port = options.app ? (app.address() as AddressInfo).port : await listen(app);
  const origin = `http://localhost:${port}`;
  const config: ProxyConfig = { allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET", "HEAD", "OPTIONS"], writes: { recipes, maxWrites: options.maxWrites ?? 60, origin, ...(options.cleanupOnly ? { cleanupOnly: true } : {}) } };
  const log: ProxyLogEntry[] = [];
  const write = (entry: ProxyLogEntry) => void log.push(entry);
  const doors = new Map<string | null, EgressServer>([[null, createEgressProxy(config, write)]]);
  const names = Object.keys(WRITE_USERS) as Name[];
  for (const name of names) {
    const identity = { id: name, label: name, origin, kind: "json" as const, loginPath: "/api/login", usernameField: "email", passwordField: "password", username: name, checkPath: "/me", secret: WRITE_USERS[name].password };
    const session = new IdentitySession(identity, createSender(config, identity, write), () => 0);
    await session.start();
    doors.set(name, createEgressProxy(config, write, undefined, { session }));
  }
  const writer = createWriter(config, (as) => doors.get(as), write, (as) => as);
  await writer.setOpen(true);
  const ids = new Set<string>();
  const subjects: Subject[] = [{ id: null, label: "Signed out", role: "", markers: [] }, ...names.map((name) => ({ id: name, label: name, role: WRITE_USERS[name].role, markers: [WRITE_USERS[name].note], username: name, checkUrl: `${origin}/me` }))];
  const input: WriteInput = {
    origin,
    recipes,
    subjects,
    mayRead: () => false,
    create: async (recipe, identity) => {
      const made = await createCanary({ plan: async () => {}, settle: async () => {} }, writer, { recipe, origin, identity });
      if (made.id) ids.add(made.id);
      return made;
    },
    remove: async (marker) => {
      const done = await writer.remove(marker);
      return { gone: done.gone === true, problem: done.problem };
    },
    send: (ask) => writer.write(ask),
    ask: async (as, url) => {
      const got = await (doors.get(as) as EgressServer).ask(url);
      return { status: got.status, body: got.body, contentType: String(got.headers["content-type"]), ...(got.headers[DENIED_HEADER] ? { blocked: "refused" } : {}) };
    },
    alive: async () => true,
  };
  return { app, origin, log, writer, input, ids };
}

const broken = (result: WriteTestResult) => result.rows.filter((row) => row.outcome === "broken").map((row) => `${row.action} ${row.request} ${row.as ?? "visitor"}`);
/** One scan's limit does not cover them all, so each recipe gets a proxy of its own. */
async function testAll(fixed: boolean) {
  const all = [];
  for (const recipe of KNOWN_RECIPES) {
    const made = await setup([recipe], { fixed });
    all.push({ ...made, recipe, result: await testWrites(made.input) });
  }
  return all;
}

describe("the known-answer app", () => {
  it("vulnerable: finds every planted change, delete and read, and nothing else", async () => {
    const all = await testAll(false);
    expect(all.flatMap(({ result }) => broken(result)).sort()).toEqual(PLANTED_WRITES);
    const drafts = all.flatMap(({ result }) => result.findings);
    expect(drafts).toHaveLength(PLANTED_WRITES.length);
    for (const { draft } of drafts) expect(draft).toMatchObject({ tool: "writes", category: "access_control", severity: "high", verification: "verified" });
    // It said 403 and did it.
    expect(drafts.find(({ draft }) => draft.location.value.includes("/events/"))?.draft.description).toContain("It answered 403, as if it had refused, and did it all the same.");
    expect(drafts.find(({ draft, as }) => draft.location.value.includes("/drafts/") && as === null)?.draft.cwe).toBe("CWE-306");
    expect(drafts.find(({ draft }) => draft.ruleId === "writes:read")?.draft.location).toMatchObject({ method: "POST", param: "fileId" });
    const text = JSON.stringify(all.map(({ result }) => result));
    expect(text).not.toContain(STRANGER_TEXT);
    for (const { app } of all) for (const secret of app.planted.secrets) expect(text.includes(secret)).toBe(false);
  }, 60_000);

  it("fixed: reports nothing, and says what it could not judge", async () => {
    const all = await testAll(true);
    expect(all.flatMap(({ result }) => result.findings)).toEqual([]);
    expect(all.flatMap(({ result }) => broken(result))).toEqual([]);
    const rows = all.flatMap(({ result }) => result.rows);
    // A form token is missing: the owner could not make a record either, so a refusal is not called protection.
    expect(rows.filter((row) => row.recipe === "pages").map((row) => row.outcome)).toEqual(Array(9).fill("untested"));
    // A 200 that says ok, and nothing happened.
    expect(rows.find((row) => row.recipe === "labels" && row.action === "update" && row.as === "bob")).toMatchObject({ outcome: "held", detail: "It answered 200, and the record was as before." });
    // Everybody may read a board. The recipe says so, and no claim is made.
    expect(rows.some((row) => row.recipe === "boards" && row.action === "read")).toBe(false);
    // An administrator can, and a person has to say whether that is meant.
    expect(rows.filter((row) => row.recipe === "notes" && row.as === "carol").map((row) => row.outcome)).toEqual(["ask", "ask", "ask"]);
    expect(rows.filter((row) => row.recipe === "notes" && row.as !== "carol").every((row) => row.outcome === "held")).toBe(true);
  }, 60_000);

  it("touches no record that the scan did not make, in either copy, by the app's count and by the proxy's log", async () => {
    for (const fixed of [false, true]) {
      for (const { app, log, ids } of await testAll(fixed)) {
        expect(app.planted).toMatchObject({ strangerChanges: 0, strangerReads: 0 });
        const sent = log.filter((entry) => entry.kind === "write" && entry.decision === "allow");
        expect(sent.length).toBeGreaterThan(0);
        for (const entry of sent) expect(entry.op === "create" || entry.record === "none" || ids.has(entry.record ?? ""), JSON.stringify(entry)).toBe(true);
        expect(log.filter((entry) => entry.method !== "GET" && entry.kind !== "write" && entry.kind !== "login")).toEqual([]);
        for (const secret of app.planted.secrets) expect(JSON.stringify(log).includes(secret)).toBe(false);
      }
    }
  }, 120_000);
});

const notes = KNOWN_RECIPES[0] as WriteRecipe;

describe("what it does not take for proof", () => {
  it("two identities that are one account, or that cannot be told apart", async () => {
    const { input } = await setup([notes]);
    const twin = input.subjects.map((one) => (one.id === "bob" ? { ...one, username: "ALICE" } : one));
    const same = await testWrites({ ...input, subjects: twin.filter((one) => one.id !== "carol") });
    expect(same.rows.filter((row) => row.as === "bob").map((row) => row.outcome)).toEqual(["untested", "untested", "untested"]);
    const blank = input.subjects.map((one) => ({ ...one, markers: [], username: undefined }));
    const unknown = await testWrites({ ...input, subjects: blank.filter((one) => one.id !== "carol") });
    expect(unknown.rows.find((row) => row.as === "bob")?.detail).toContain("could not be shown");
    expect([...same.findings, ...unknown.findings].filter((one) => one.as !== null)).toEqual([]);
  });
  it("a refusal of somebody who is no longer signed in", async () => {
    const { input } = await setup([notes], { fixed: true });
    const { rows } = await testWrites({ ...input, alive: async (id) => id !== "bob" });
    expect(rows.filter((row) => row.as === "bob").map((row) => row.outcome)).toEqual(["unclear", "unclear", "unclear"]);
  });
  it("a refusal, when the owner's own change or delete does not work", async () => {
    const { input } = await setup([notes], { fixed: true });
    const update = { ...notes, id: "broken", update: { method: "PATCH", path: "/api/notes/{id}/nothing", type: "json" as const, fields: { title: "x" } } };
    const made = await setup([update], { fixed: true });
    const result = await testWrites(made.input);
    expect(result.rows.filter((row) => row.action === "update").every((row) => row.outcome === "unclear" && /own change answered 404/.test(row.detail))).toBe(true);
    const stuck = await testWrites({ ...input, remove: async () => ({ gone: false, problem: "It is still there." }) });
    expect(stuck.rows.filter((row) => row.action === "delete").every((row) => row.outcome === "unclear")).toBe(true);
  });
  it("a record that is changed into something else than what was sent: not called held", async () => {
    const { input, app } = await setup([notes], { fixed: true });
    const result = await testWrites({
      ...input,
      send: async (ask) => {
        const answer = await input.send(ask);
        if (ask.op === "update" && ask.as === "bob") for (const record of app.records.values()) if (record.made) record.title += " edited";
        return answer;
      },
    });
    expect(result.rows.find((row) => row.action === "update" && row.as === "bob")).toMatchObject({ outcome: "unclear", detail: expect.stringContaining("something else than before") as string });
    expect(result.findings).toEqual([]);
  });
  it("a read that a person allowed", async () => {
    const boards = KNOWN_RECIPES.find((one) => one.id === "boards") as WriteRecipe;
    const { input } = await setup([{ ...boards, ownerOnly: true }]);
    expect((await testWrites(input)).findings.map((one) => one.draft.ruleId)).toEqual(["writes:read"]);
    const { input: again } = await setup([{ ...boards, ownerOnly: true }]);
    expect((await testWrites({ ...again, mayRead: (route) => route === "/api/boards/{id}" })).findings).toEqual([]);
  });
  it("stops at the limit, says so, and still cleans up", async () => {
    const { input, app, writer } = await setup([notes, KNOWN_RECIPES[1] as WriteRecipe], { maxWrites: 8 });
    const made: string[] = [];
    const result = await testWrites({ ...input, create: async (recipe, owner) => { const one = await input.create(recipe, owner); if (one.id) made.push(one.marker); return one; } });
    expect(result.notes.join(" ")).toContain("limit");
    expect(result.rows.filter((row) => row.recipe === "tasks").every((row) => row.outcome === "untested")).toBe(true);
    for (const marker of made) await writer.remove(marker).catch(() => {});
    expect([...app.records.values()].filter((one) => one.made)).toEqual([]);
  });
});

describe("a record that is named in the body", () => {
  const problem = (over: Partial<WriteRecipe>) => recipeProblem({ ...files, ...over });
  it("is accepted directly under the address that creates it, and nowhere else", () => {
    for (const recipe of KNOWN_RECIPES) expect(recipeProblem(recipe), recipe.id).toBeNull();
    const del = files.remove as NonNullable<WriteRecipe["remove"]>;
    for (const path of ["/api/orders/delete", "/api/files/x/delete", "/api/filesdelete", "/api"]) expect(problem({ remove: { ...del, path } }), path).toContain("another kind of record");
    expect(problem({ lookups: [{ ...files.lookups![0]!, path: "/api/tasks/search" }] })).toContain("another kind of record");
    expect(problem({ remove: { method: "POST", path: "/api/files/{id}/delete" } })).toBeNull();
    expect(problem({ remove: { ...del, path: "/api/files/{id}" } })).toContain("cannot hold {id}");
  });
  it("needs the field, and an example that says how the id is written", () => {
    expect(problem({ read: { ...files.read, post: { type: "json", fields: { x: 1 }, idField: "fileId" } } })).toContain("has to be one of the fields");
    expect(problem({ update: { ...files.update!, idField: "title" } })).toContain("cannot be in the same field");
    expect(idBody({ type: "json", fields: { id: 1 }, idField: "id" }, "42")).toBe('{"id":42}');
    expect(idBody({ type: "json", fields: { id: "1" }, idField: "id" }, "42")).toBe('{"id":"42"}');
    expect(idBody({ type: "form", fields: { id: 1, all: true }, idField: "id" }, "42")).toBe("id=42&all=true");
  });
  it("is held to the never list, in every body and at every address", () => {
    for (const over of [{ lookups: [{ path: "/api/files/search", type: "json" as const, fields: { role: "admin" }, idField: null }] }, { read: { ...files.read, post: { type: "json" as const, fields: { fileId: "x", password: "x" }, idField: "fileId" } } }, { create: { ...files.create, path: "/api/users/search" } }, { lookups: [{ path: "/api/files/export-token", type: "json" as const, fields: {}, idField: null }] }]) {
      expect(problem(over), JSON.stringify(over)).toContain(NEVER);
    }
  });
  it("needs a person to say that only the owner may read it", () => {
    expect(problem({ ownerOnly: false })).toContain("only tested when nobody but the owner");
    expect(problem({ ownerOnly: undefined, lookups: [], update: null, remove: null })).toContain("nothing to test");
  });
});

describe("the ledger, for reads by POST and ids in a body", () => {
  async function made() {
    const all = await setup([files]);
    const canary = await all.input.create(files, { id: "alice", label: "alice" });
    const read = (over: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: "files", op: "read", marker: canary.marker, as: "bob", method: "POST", url: `${all.origin}/api/files/get`, headers: { "content-type": "application/json" }, body: JSON.stringify({ fileId: canary.id }), ...over });
    return { ...all, canary, read };
  }
  const STRANGER = "0f0f0f0f-1111-4222-8333-444444444444";

  it("sends the canary's id and no other", async () => {
    const { writer, read, app, canary } = await made();
    expect((await writer.write(read())).body).toContain(canary.marker);
    const refused: [Partial<WriteAsk>, string][] = [
      [{ body: JSON.stringify({ fileId: STRANGER }) }, "not the ones that were confirmed"],
      [{ body: JSON.stringify({ fileId: canary.id, all: true }) }, "not the ones that were confirmed"],
      [{ body: `{"fileId":"${canary.id}","fileId":"${STRANGER}"}` }, "not the ones that were confirmed"],
      [{ url: read().url.replace("get", "delete") }, "address"],
      [{ url: `${read().url}?fileId=${STRANGER}` }, "address"],
      [{ method: "DELETE" }, "sends POST"],
      [{ headers: { "content-type": "application/json", "x-http-method-override": "DELETE" } }, "does not set the header"],
      [{ lookup: 7 }, "no such read"],
      [{ marker: `qaphela-${"9".repeat(24)}` }, "not a record this scan created"],
      [{ lookup: 0, missing: true, url: read().url.replace("get", "search"), body: '{"text":""}' }, "names no record"],
      [{ op: "delete", as: "bob", url: read().url.replace("get", "delete"), body: JSON.stringify({ fileId: STRANGER }) }, "not the ones that were confirmed"],
      [{ op: "update", as: "bob", url: read().url.replace("get", "update"), body: JSON.stringify({ fileId: STRANGER, title: canary.marker }) }, "not the ones that were confirmed"],
    ];
    for (const [over, why] of refused) await expect(writer.write(read(over)), JSON.stringify(over)).rejects.toThrow(why);
    expect(app.planted).toMatchObject({ strangerReads: 0, strangerChanges: 0 });
  });
  it("has a limit of its own for reads, and the delete is still there after it", async () => {
    const { writer, read, canary, app } = await made();
    for (let i = 0; i < 200; i++) await writer.write(read());
    await expect(writer.write(read())).rejects.toThrow("the limit of 200 reads by POST");
    expect(await writer.remove(canary.marker)).toMatchObject({ gone: true });
    expect([...app.records.values()].filter((one) => one.made)).toEqual([]);
  });
  it("after a crash a new proxy takes the record on by its marker, deletes it, and does nothing else", async () => {
    const { app, canary, read } = await made();
    const next = await setup([files], { app, cleanupOnly: true });
    const known = { recipe: "files", marker: canary.marker, id: canary.id ?? "", owner: "alice" };
    await expect(next.writer.adopt({ ...known, marker: `qaphela-${"9".repeat(24)}` })).rejects.toThrow("does not hold its marker");
    expect(await next.writer.adopt(known)).toBe(true);
    await expect(next.writer.write(read())).rejects.toThrow("only cleaning up");
    expect(await next.writer.remove(canary.marker)).toMatchObject({ gone: true });
    expect([...app.records.values()].filter((one) => one.made)).toEqual([]);
    expect(app.planted.strangerChanges).toBe(0);
  });
  it("is closed with the write step, and to scanners at all times", async () => {
    const { writer, read } = await made();
    await writer.setOpen(false);
    await expect(writer.write(read())).rejects.toThrow("not open");
  });
});
