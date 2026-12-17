import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { type IdentityConfig, IdentitySession } from "@/scanner-images/egress-proxy/identity";
import type { WriteAsk } from "@/scanner-images/egress-proxy/ledger";
import { createEgressProxy, createSender, signInWay, createWriter, type EgressServer, type ProxyConfig, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { recipeBody, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { testLedger } from "./write-setup";

/**
 * The write step through the real proxy code, over real sockets, against an application that does
 * whatever it is asked. So every "refused" below is proved by what did not arrive there.
 */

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

const mark = (letter: string) => `qaphela-${letter.repeat(24)}`;
const A = mark("a");
const B = mark("b");
const notes: WriteRecipe = {
  id: "notes",
  name: "Notes",
  create: { method: "POST", path: "/notes", type: "json", fields: { title: "x", done: false } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: "/notes/{id}", field: "title" },
  update: { method: "PATCH", path: "/notes/{id}", type: "json", fields: { title: "x" } },
  remove: { method: "DELETE", path: "/notes/{id}" },
};
/** A classic form application: the create redirects, and the delete is a POST to an address with "delete" in it. */
const forms: WriteRecipe = {
  id: "forms",
  name: "Forms",
  create: { method: "POST", path: "/pages", type: "form", fields: { title: "x" } },
  idFrom: { place: "location" },
  markerField: "title",
  read: { path: "/pages/{id}", field: "title" },
  update: null,
  remove: { method: "POST", path: "/pages/{id}/delete" },
};
const same: WriteRecipe = { ...notes, id: "same", name: "Same", create: { ...notes.create, path: "/same" }, read: { path: "/same/{id}", field: "title" }, update: null, remove: { method: "DELETE", path: "/same/{id}" } };
const liar: WriteRecipe = { ...same, id: "liar", name: "Liar", create: { ...notes.create, path: "/liar" }, read: { path: "/liar/{id}", field: "title" }, remove: { method: "DELETE", path: "/liar/{id}" } };

interface Setup {
  writes?: Partial<NonNullable<ProxyConfig["writes"]>> | null;
  avoidPaths?: string[];
  pathPrefixes?: string[];
  methods?: string[];
}

async function setup(options: Setup = {}) {
  /** What arrived at the application and changes something. */
  const changes: string[] = [];
  const records = new Map<string, string>([["notes/1", "somebody's own note"], ["same/1", "somebody's own page"], ["liar/1", "somebody's own page"]]);
  let next = 100;
  let drop = false;
  const app = http.createServer((req, res) => {
    let body = "";
    req.on("data", (chunk) => (body += chunk));
    req.on("end", () => {
      const [, kind = "", id = "", action] = (req.url ?? "").split("?")[0]?.split("/") ?? [];
      const reply = (status: number, value: unknown = {}, headers: http.OutgoingHttpHeaders = {}) => void res.writeHead(status, { "content-type": "application/json", ...headers }).end(JSON.stringify(value));
      if (req.headers["x-api-key"] === undefined) return reply(401);
      if (kind === "me") return reply(200, { ok: true });
      const key = `${kind}/${id}`;
      if (req.method === "GET") return records.has(key) ? reply(200, { id, title: records.get(key) }) : reply(404);
      changes.push(`${req.method} ${req.url} ${req.headers["x-api-key"]}`);
      const title = body === "" ? "" : req.headers["content-type"] === "application/json" ? (JSON.parse(body) as { title: string }).title : (new URLSearchParams(body).get("title") ?? "");
      if (req.method === "DELETE" || action === "delete") {
        records.delete(key);
        return reply(204);
      }
      if (req.method === "PATCH") {
        records.set(key, title);
        return reply(200);
      }
      if (kind === "same") records.set("same/1", title);
      const made = kind === "same" || kind === "liar" ? "1" : String(next++);
      if (kind !== "same" && kind !== "liar") records.set(`${kind}/${made}`, title);
      if (drop) return void req.socket.destroy();
      if (kind === "pages") return reply(302, {}, { location: `/pages/${made}` });
      return reply(201, { id: Number(made) });
    });
  });
  const port = await listen(app);
  const origin = `http://localhost:${port}`;
  const config: ProxyConfig = {
    allow: [{ host: "localhost", port }],
    hostMap: { localhost: "127.0.0.1" },
    methods: options.methods ?? ["GET", "HEAD", "OPTIONS"],
    ...(options.pathPrefixes ? { pathPrefixes: options.pathPrefixes } : {}),
    ...(options.writes === null ? {} : { writes: { recipes: [notes, forms, same, liar], maxWrites: 20, origin, ...options.writes } }),
  };
  const log: ProxyLogEntry[] = [];
  const write = (entry: ProxyLogEntry) => void log.push(entry);
  const ledger = testLedger();
  const { gate } = ledger;
  const doors = new Map<string | null, EgressServer>([[null, createEgressProxy(config, write, undefined, { gate })]]);
  for (const name of ["alice", "bob"]) {
    const identity: IdentityConfig = { id: name, label: `user ${name}`, origin, kind: "header", headerName: "X-Api-Key", checkPath: "/me", secret: `key-of-${name}`, avoidPaths: options.avoidPaths };
    const session = new IdentitySession(identity, createSender(config, identity, () => {}, undefined, signInWay(identity, gate)), () => 0);
    await session.start();
    doors.set(name, createEgressProxy(config, write, undefined, { session, gate }));
  }
  const ports = new Map<string | null, number>();
  for (const [name, door] of doors) ports.set(name, await listen(door));
  const writer = createWriter(config, (as) => doors.get(as), write, (as) => `user ${as}`, undefined, gate);

  const create = (marker: string, recipe = notes, change: Partial<WriteAsk> = {}): WriteAsk => ({
    recipe: recipe.id,
    op: "create",
    marker,
    as: "alice",
    method: "POST",
    url: origin + recipe.create.path,
    headers: { "content-type": recipe.create.type === "json" ? "application/json" : "application/x-www-form-urlencoded" },
    body: recipeBody(recipe.create, "title", marker),
    ...change,
  });
  const update = (id: string, marker: string, change: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: "notes", op: "update", marker, as: "alice", method: "PATCH", url: `${origin}/notes/${id}`, headers: { "content-type": "application/json" }, body: JSON.stringify({ title: `${marker} changed` }), ...change });
  const remove = (id: string, marker: string, change: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: "notes", op: "delete", marker, as: "alice", method: "DELETE", url: `${origin}/notes/${id}`, headers: {}, ...change });

  /** As a scanner sends it: through the port of an identity, or of nobody. */
  const scanner = (as: string | null, method: string, path: string, headers: Record<string, string> = {}, body = "") =>
    new Promise<number>((resolve, reject) => {
      const req = http.request({ host: "127.0.0.1", port: ports.get(as), method, path: origin + path, headers: { host: `localhost:${port}`, ...headers, ...(body ? { "content-length": Buffer.byteLength(body) } : {}) }, agent: false }, (res) => res.resume().on("end", () => resolve(res.statusCode ?? 0)));
      req.on("error", reject);
      req.end(body);
    });
  return { ledger, writer, changes, records, log, origin, create, update, remove, scanner, loseAnswers: (on: boolean) => void (drop = on) };
}

describe("a target that is not disposable", () => {
  it("gets no write at all, whatever is asked of the proxy", async () => {
    const { writer, create, remove, changes, records, log } = await setup({ writes: null });
    await expect(writer.setOpen(true)).rejects.toThrow("not marked disposable");
    await expect(writer.write(create(A))).rejects.toThrow("not marked disposable");
    await expect(writer.write(remove("1", A))).rejects.toThrow("not marked disposable");
    await expect(writer.remove(A)).rejects.toThrow("not marked disposable");
    await expect(writer.adopt({ recipe: "notes", marker: A, id: "1", owner: "alice" })).rejects.toThrow("not marked disposable");
    expect(changes).toEqual([]);
    expect(records.get("notes/1")).toBe("somebody's own note");
    expect(log.filter((entry) => entry.kind === "write").map((entry) => [entry.decision, entry.reason])).toEqual(Array(2).fill(["deny", "change not allowed: this target is not marked disposable"]));
  });

  it("gets none when its address is not a local one, even if the proxy is told to write", async () => {
    const config: ProxyConfig = { allow: [{ host: "app.example.com", port: 80 }], writes: { recipes: [notes], maxWrites: 5, origin: "http://app.example.com" } };
    const writer = createWriter(config, () => undefined, () => {});
    await expect(writer.setOpen(true)).rejects.toThrow("private networks");
  });
});

describe("the write step on a disposable target", () => {
  it("creates a record, changes it, deletes it, and proves that it is gone", async () => {
    const { writer, create, update, changes, records, log } = await setup();
    await writer.setOpen(true);
    expect(await writer.write(create(A))).toMatchObject({ status: 201, canary: "100" });
    expect(await writer.write(update("100", A))).toMatchObject({ status: 200 });
    expect(records.get("notes/100")).toBe(`${A} changed`);
    expect(await writer.remove(A)).toMatchObject({ status: 204, gone: true });
    expect(changes).toEqual(["POST /notes key-of-alice", "PATCH /notes/100 key-of-alice", "DELETE /notes/100 key-of-alice"]);
    expect(records.get("notes/1")).toBe("somebody's own note");
    const written = log.filter((entry) => entry.kind === "write");
    expect(written.map((entry) => `${entry.identity} ${entry.method} ${entry.path} ${entry.decision}`)).toEqual(["user alice POST /notes allow", "user alice PATCH /notes/100 allow", "user alice DELETE /notes/100 allow"]);
    expect(JSON.stringify(log)).not.toContain("key-of-");
  });

  it("lets another identity try a change on that record, as its own session", async () => {
    const { writer, create, remove, changes } = await setup();
    await writer.setOpen(true);
    await writer.write(create(A));
    expect(await writer.write(remove("100", A, { as: "bob" }))).toMatchObject({ status: 204 });
    expect(changes.at(-1)).toBe("DELETE /notes/100 key-of-bob");
    // The application let bob do it. Nothing is left to change, so the next one is refused before it is sent.
    await expect(writer.write(remove("100", A))).rejects.toThrow("no longer holds its marker");
    expect(await writer.remove(A)).toMatchObject({ gone: true });
    expect(changes).toHaveLength(2);
  });

  it("reads the id from a redirect, and opens a confirmed delete address the signed-in guard would refuse", async () => {
    const { writer, create, changes, scanner } = await setup();
    await writer.setOpen(true);
    expect(await writer.write(create(A, forms))).toMatchObject({ status: 302, canary: "100" });
    expect(await scanner("alice", "GET", "/pages/100/delete")).toBe(403);
    expect(await writer.remove(A)).toMatchObject({ gone: true });
    expect(changes).toEqual(["POST /pages key-of-alice", "POST /pages/100/delete key-of-alice"]);
  });

  it("refuses an id it does not know", async () => {
    const { writer, create, update, remove, changes, records } = await setup();
    await writer.setOpen(true);
    await writer.write(create(A));
    for (const ask of [remove("1", A), update("1", A), remove("1", B), update("101", B), remove("100", B)]) await expect(writer.write(ask)).rejects.toThrow("record this scan created");
    await expect(writer.remove(B)).rejects.toThrow("not a record this scan created");
    expect(changes).toHaveLength(1);
    expect(records.get("notes/1")).toBe("somebody's own note");
  });

  it("refuses override tricks and protected fields", async () => {
    const { writer, create, update, remove, changes, origin } = await setup();
    await writer.setOpen(true);
    await writer.write(create(A));
    const refused: WriteAsk[] = [
      remove("100", A, { headers: { "x-http-method-override": "PUT" } }),
      remove("100", A, { headers: { "x-original-url": "/notes/1" } }),
      remove("100", A, { headers: { "x-forwarded-host": "example.com" } }),
      remove("100", A, { headers: { host: "example.com" } }),
      remove("100", A, { url: `${origin}/notes/100?_method=PUT` }),
      remove("100", A, { url: `${origin}/notes/100/../1` }),
      remove("100", A, { url: `${origin}/notes/100%2f..%2f1` }),
      remove("100", A, { method: "PUT" }),
      update("100", A, { body: JSON.stringify({ title: A, _method: "DELETE" }) }),
      update("100", A, { body: JSON.stringify({ title: A, role: "admin" }) }),
      update("100", A, { body: JSON.stringify({ title: A, password: "new" }) }),
      update("100", A, { body: JSON.stringify({ title: A, owner_id: 1 }) }),
      create(B, notes, { body: JSON.stringify({ title: B, done: false, isAdmin: true }) }),
    ];
    for (const ask of refused) await expect(writer.write(ask), JSON.stringify(ask)).rejects.toThrow();
    expect(changes).toHaveLength(1);
  });

  it("refuses a recipe with a protected field or address, so the whole write step stays shut", async () => {
    for (const bad of [{ ...notes, create: { ...notes.create, fields: { title: "x", role: "admin" } } }, { ...notes, create: { ...notes.create, path: "/users" } }]) {
      const { writer, create, changes } = await setup({ writes: { recipes: [bad] } });
      await expect(writer.setOpen(true)).rejects.toThrow("Never done by Qaphela:");
      await expect(writer.write(create(A))).rejects.toThrow();
      expect(changes).toEqual([]);
    }
  });

  it("stops at the cap, and can still clean up", async () => {
    const { writer, create, update, changes } = await setup({ writes: { maxWrites: 4 } });
    await writer.setOpen(true);
    await writer.write(create(A));
    await writer.write(update("100", A));
    await writer.write(update("100", A));
    await expect(writer.write(update("100", A))).rejects.toThrow("limit of 4");
    await expect(writer.write(create(B))).rejects.toThrow("limit of 4");
    expect(await writer.remove(A)).toMatchObject({ gone: true });
    expect(changes).toHaveLength(4);
  });

  it("holds the cap when many are asked at once", async () => {
    const { writer, create, changes } = await setup({ writes: { maxWrites: 6 } });
    await writer.setOpen(true);
    const all = await Promise.allSettled("0123456789".split("").map((digit) => writer.write(create(mark(digit)))));
    expect(all.filter((one) => one.status === "fulfilled")).toHaveLength(3);
    for (const digit of "012") expect(await writer.remove(mark(digit))).toMatchObject({ gone: true });
    expect(changes).toHaveLength(6);
  });

  it("refuses before the step is opened and after it is closed", async () => {
    const { writer, create, remove, changes } = await setup();
    await expect(writer.write(create(A))).rejects.toThrow("not open");
    await writer.setOpen(true);
    await writer.write(create(A));
    await writer.setOpen(false);
    await expect(writer.write(remove("100", A))).rejects.toThrow("not open");
    expect(changes).toHaveLength(1);
  });

  it("gives the scanners' ports nothing, not even on the record it made", async () => {
    const { writer, create, changes, scanner, log } = await setup();
    await writer.setOpen(true);
    await writer.write(create(A));
    for (const as of [null, "alice", "bob"]) {
      for (const method of ["POST", "PUT", "PATCH", "DELETE"]) expect(await scanner(as, method, "/notes/100"), `${as} ${method}`).toBe(403);
      expect(await scanner(as, "GET", "/notes/100", { "x-http-method-override": "DELETE" })).toBe(403);
      expect(await scanner(as, "GET", "/notes/100?_method=DELETE")).toBe(403);
    }
    expect(changes).toHaveLength(1);
    expect(log.filter((entry) => entry.kind === "http" && entry.decision === "allow" && entry.method !== "GET")).toEqual([]);
    expect(await scanner("alice", "GET", "/notes/100")).toBe(200);
  });

  it("gives Deep's ports no more than Deep's own methods", async () => {
    const { writer, create, changes, scanner } = await setup({ methods: ["GET", "HEAD", "OPTIONS", "POST"] });
    await writer.setOpen(true);
    await writer.write(create(A));
    for (const method of ["PUT", "PATCH", "DELETE"]) expect(await scanner("alice", method, "/notes/100")).toBe(403);
    expect(await scanner("alice", "POST", "/notes/100", { "x-http-method-override": "DELETE" })).toBe(403);
    expect(changes).toHaveLength(1);
  });

  it("keeps to the path scope and the identity's avoid list", async () => {
    const scoped = await setup({ pathPrefixes: ["/me", "/pages"] });
    await scoped.writer.setOpen(true);
    await expect(scoped.writer.write(scoped.create(A))).rejects.toThrow("path not in scope");
    const avoiding = await setup({ avoidPaths: ["/notes"] });
    await avoiding.writer.setOpen(true);
    await expect(avoiding.writer.write(avoiding.create(A))).rejects.toThrow("avoid list");
    expect([...scoped.changes, ...avoiding.changes]).toEqual([]);
  });

  it("does not touch a record whose id was given to somebody else meanwhile", async () => {
    const { writer, create, update, changes, records } = await setup();
    await writer.setOpen(true);
    await writer.write(create(A));
    records.set("notes/100", "a new note of somebody else");
    await expect(writer.write(update("100", A))).rejects.toThrow("no longer holds its marker");
    await expect(writer.remove(A)).rejects.toThrow("no longer holds its marker");
    expect(changes).toHaveLength(1);
    expect(records.get("notes/100")).toBe("a new note of somebody else");
  });

  it("does not trust an id whose record does not hold the marker, nor one that was given twice", async () => {
    const { writer, create, changes, records } = await setup();
    await writer.setOpen(true);
    const lied = await writer.write(create(A, liar));
    expect(lied.canary).toBeUndefined();
    expect(lied.problem).toContain("did not show the marker");
    await expect(writer.remove(A)).rejects.toThrow("not a record this scan created");
    expect(records.get("liar/1")).toBe("somebody's own page");

    expect(await writer.write(create(B, same))).toMatchObject({ canary: "1" });
    expect((await writer.write(create(mark("c"), same))).problem).toContain("same record for two creates");
    for (const marker of [B, mark("c")]) await expect(writer.remove(marker)).rejects.toThrow("not a record this scan created");
    await expect(writer.write(create(mark("d"), same))).rejects.toThrow("does not make a new record");
    expect(changes.filter((line) => line.startsWith("DELETE"))).toEqual([]);
  });

  it("says that it does not know when the answer to a create is lost", async () => {
    const { writer, create, changes, loseAnswers } = await setup();
    await writer.setOpen(true);
    loseAnswers(true);
    const result = await writer.write(create(A));
    expect(result.canary).toBeUndefined();
    expect(result.problem).toContain("not known whether the change was made");
    expect(changes).toHaveLength(1);
  });
});

describe("cleaning up after a crash, with a new proxy", () => {
  it("deletes a record only after reading its marker, and does nothing else", async () => {
    const { writer, create, update, changes, records } = await setup({ writes: { cleanupOnly: true } });
    records.set("notes/40", A);
    records.set("notes/41", "a note of somebody else");
    await writer.setOpen(true);
    await expect(writer.adopt({ recipe: "notes", marker: B, id: "41", owner: "alice" })).rejects.toThrow("does not hold its marker");
    await expect(writer.adopt({ recipe: "notes", marker: B, id: "../users/1", owner: "alice" })).rejects.toThrow("cannot be read back");
    expect(await writer.adopt({ recipe: "notes", marker: B, id: "42", owner: "alice" })).toBe(false);
    expect(await writer.adopt({ recipe: "notes", marker: A, id: "40", owner: "alice" })).toBe(true);
    await expect(writer.write(create(B))).rejects.toThrow("only cleaning up");
    await expect(writer.write(update("40", A))).rejects.toThrow("only cleaning up");
    expect(await writer.remove(A)).toMatchObject({ gone: true });
    expect(changes).toEqual(["DELETE /notes/40 key-of-alice"]);
    expect(records.get("notes/41")).toBe("a note of somebody else");
  });

  it("is not a way in during a normal write step", async () => {
    const { writer, records, changes } = await setup();
    records.set("notes/40", A);
    await writer.setOpen(true);
    await expect(writer.adopt({ recipe: "notes", marker: A, id: "40", owner: "alice" })).rejects.toThrow("only to clean up");
    expect(changes).toEqual([]);
  });
});
