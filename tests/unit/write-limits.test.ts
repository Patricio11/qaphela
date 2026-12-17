import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { testWrites } from "@/lib/engine/write-tests";
import { fromTraffic, type SeenRequest } from "@/lib/writes/proposals";
import { GraphqlError, readGraphql } from "@/scanner-images/egress-proxy/graphql";
import { type LedgerAnswer, type WriteAsk, WriteLedger } from "@/scanner-images/egress-proxy/ledger";
import { createEgressProxy, type EgressServer, type ProxyConfig, type ProxyLogEntry, type RecordedExchange } from "@/scanner-images/egress-proxy/proxy";
import { type FormToken, kindOf, MOST_WRITES, MOST_WRITES_EACH, NEVER, recipeBody, recipeProblem, recordGone, type WriteRecipe, writesFor } from "@/scanner-images/egress-proxy/recipes";
import { files, KNOWN_RECIPES, memos, pagesWithToken, PLANTED_WRITES, sketches } from "../fixtures/write-recipes";
import { closeAll, setup, testLedger } from "./write-setup";

/** What the write tests could not do at first: many recipes in one scan, verbs in an address, form tokens and GraphQL. */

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
const graphql = (query: string) => {
  try {
    return readGraphql(query).root;
  } catch (error) {
    if (error instanceof GraphqlError) return error.message;
    throw error;
  }
};

describe("a GraphQL document", () => {
  it("is read when it can do one thing only", () => {
    expect(readGraphql("mutation Make($input: NoteInput!, $tags: [String!]!) { createNote(input: $input, tags: $tags) { id, note { title } } }")).toEqual({ kind: "mutation", root: "createNote", variables: ["input", "tags"], used: ["input", "tags"], args: ["input", "tags"], selected: ["id", "note", "title"] });
    expect(graphql("query($id:ID!){note(where:{id:{_eq:$id}}){id}}")).toBe("note");
    expect(graphql("mutation ($id: ID!) { deleteNote(ids: [$id]) }")).toBe("deleteNote");
  });
  it("is refused when it could do more, or hides what it does", () => {
    for (const bad of [
      "mutation ($id: ID!) { deleteNote(id: $id) deleteUser(id: $id) }",
      "mutation ($id: ID!) { deleteNote(id: $id) { id } } mutation { dropAll }",
      "mutation ($id: ID!) { note: deleteUser(id: $id) { id } }",
      'mutation { deleteNote(id: "1") }',
      "mutation { deleteNote(id: 1) }",
      "mutation { deleteNotes(where: {}) { id } }",
      "mutation ($id: ID!) { deleteNotes(all: true, id: $id) }",
      "mutation ($id: ID! = 1) { deleteNote(id: $id) }",
      "mutation ($id: ID!) { deleteNote(id: $id) @skip(if: $id) }",
      "mutation ($id: ID!) { deleteNote(id: $id) { ...All } }",
      "mutation ($id: ID!) { deleteNote(id: $id) { owner(id: $id) { id } } }",
      "mutation ($id: ID!) { deleteNote(id: $id) { x: id } }",
      "mutation ($id: ID!) { deleteNote } # $id",
      "mutation ($id: ID!) { deleteNote { id } }",
      "mutation { deleteNote(id: $id) { id } }",
      "mutation ($id: ID!, $id: ID!) { deleteNote(id: $id) { id } }",
      "subscription { noteAdded { id } }",
      "{ note { id } }",
      "mutation ($id: ID!) { deleteNote(id: $id) { } }",
      "mutation ($id: ID!) { deleteNote(id: $id)",
      "",
    ]) expect(graphql(bad), bad).toContain("The GraphQL document");
  });
});

describe("a GraphQL recipe", () => {
  const problem = (over: Partial<WriteRecipe>) => recipeProblem({ ...sketches, ...over });
  const remove = (query: string, fields: Record<string, string> = { id: "x" }) => ({ remove: { method: "POST", path: "/graphql", body: { type: "graphql" as const, query, fields, idField: "id" } } });
  it("is held to one kind of record, by what each document calls", () => {
    expect(problem({})).toBeNull();
    expect(problem(remove("mutation ($id: ID!) { deleteComment(id: $id) { id } }"))).toContain("same kind of record");
    expect(problem(remove("mutation ($id: ID!) { node(id: $id) { id } }"))).toContain("same kind of record");
    expect(problem(remove("mutation ($id: ID!) { delete(id: $id) { id } }"))).toContain("what kind of record");
    expect(problem(remove("query ($id: ID!) { sketch(id: $id) { id } }"))).toContain("has to be a mutation");
    expect(problem({ read: { ...sketches.read, post: { ...sketches.read.post!, query: "mutation ($id: ID!) { sketch(id: $id) { id } }" } } })).toContain("has to be a query");
    expect(problem({ remove: { method: "DELETE", path: "/api/sketches/{id}" } })).toContain("by GraphQL");
    expect(problem({ remove: { ...sketches.remove!, path: "/other/graphql" } })).toContain("the same address");
    expect(problem({ idFrom: { place: "location" } })).not.toBeNull();
  });
  it("is held to the never list by what it calls, its arguments and what it asks for", () => {
    for (const root of ["deleteUser", "updateMe", "createPayment", "refundSketch", "resetPassword", "sendSketch", "batchDelete"]) expect(problem(remove(`mutation ($id: ID!) { ${root}(id: $id) { id } }`)), root).toContain(NEVER);
    expect(problem(remove("mutation ($id: ID!) { deleteAllSketches(id: $id) { id } }"))).toContain("more than one record");
    expect(problem(remove("mutation ($id: ID!, $role: String) { deleteSketch(id: $id, role: $role) { id } }", { id: "x", role: "x" }))).toContain(NEVER);
    expect(problem(remove("mutation ($id: ID!) { deleteSketch(id: $id) { owner { apiKey passwordHash } } }"))).toContain("can be a secret");
  });
  it("needs a value for each variable, and no other", () => {
    expect(problem(remove("mutation ($id: ID!, $why: String) { deleteSketch(id: $id, why: $why) { id } }"))).toContain("$why has no value");
    expect(problem(remove("mutation ($id: ID!) { deleteSketch(id: $id) { id } }", { id: "x", force: "x" }))).toContain("does not declare $force");
    for (const name of ["__proto__.x", "input.constructor", "a b"]) expect(problem({ create: { ...sketches.create, fields: { ...sketches.create.fields, [name]: "x" } } }), name).not.toBeNull();
  });
  it("is written with its variables inside one another", () => {
    expect(JSON.parse(recipeBody(sketches.update!, "input.title", "MARK", "7"))).toEqual({ query: sketches.update!.query, variables: { id: "7", input: { title: "MARK" } } });
  });
  it("calls a record gone only when the answer says so, and not when it says who may not see it", () => {
    const gone = (body: unknown, status = 200) => recordGone(sketches, { status, body: JSON.stringify(body) });
    expect(gone({ data: { sketch: null } })).toBe(true);
    expect(gone({ data: { sketch: null }, errors: [{ message: "Sketch not found" }] })).toBe(true);
    for (const body of [{ data: { sketch: { id: 1 } } }, { data: {} }, { data: null }, {}, { data: { sketch: null }, errors: [{ message: "Not authenticated" }] }, { data: { sketch: null }, errors: [{ message: "Not found or no permission" }] }, { data: { sketch: null }, errors: [{ message: "Internal error" }] }]) expect(gone(body), JSON.stringify(body)).toBe(false);
    expect(gone({ data: { sketch: null } }, 500)).toBe(false);
    expect(recordGone(files, { status: 200, body: '{"data":{"sketch":null}}' })).toBe(false);
  });
});

describe("a session that ends while GraphQL says nothing", () => {
  it("does not make a record look deleted", async () => {
    const { writer, input, doors, app } = await setup([sketches]);
    const made = await input.create(sketches, { id: "alice", label: "alice" });
    const door = doors.get("alice") as EgressServer;
    const change = door.change.bind(door);
    // A server that answers a stranger with a bare null.
    const flags: unknown[] = [];
    door.change = async (...args) => (args[4].op === "read" && flags.push(args[4].mutation) ? { status: 200, headers: {}, body: '{"data":{"sketch":null}}', truncated: false } : change(...args));
    door.alive = async () => false;
    await expect(writer.remove(made.marker)).rejects.toThrow("no longer holds its marker");
    expect(flags).toEqual([undefined, undefined]);
    door.change = change;
    door.alive = async () => true;
    expect(await writer.remove(made.marker)).toMatchObject({ gone: true });
    expect([...app.records.values()].filter((one) => one.made)).toEqual([]);
  });
});

describe("a delete by GraphQL that only looks like one", () => {
  it("is not reported when the owner is no longer signed in", async () => {
    const { input } = await setup([sketches]);
    const result = await testWrites({ ...input, alive: async (id) => id !== "alice" });
    expect(result.rows.filter((row) => row.action === "delete" && row.outcome === "broken")).toEqual([]);
    expect(result.rows.find((row) => row.action === "delete" && row.as === "bob")).toMatchObject({ outcome: "unclear", detail: "alice is no longer signed in." });
  });
});

describe("a mutation", () => {
  it("still never leaves the proxy for a scanner, on any profile", async () => {
    const { app, origin } = await setup([sketches]);
    const config: ProxyConfig = { allow: [{ host: "localhost", port: Number(new URL(origin).port) }], hostMap: { localhost: "127.0.0.1" } };
    const port = await listen(createEgressProxy(config, () => {}));
    const status = await new Promise((resolve) => {
      const request = http.request({ host: "127.0.0.1", port, method: "POST", path: `${origin}/graphql`, headers: { "content-type": "application/json" } }, (res) => resolve(res.resume().statusCode));
      request.end(JSON.stringify({ query: sketches.remove?.body?.query, variables: { id: "1" } }));
    });
    expect(status).toBe(403);
    expect(app.planted.strangerChanges).toBe(0);
  });
});

describe("the kind of record an address is about", () => {
  it("is the same for a verb in front, behind or left out", () => {
    for (const path of ["/api/notes", "/api/notes/{id}", "/api/createNote", "/api/note/update", "/api/notes/{id}/edit", "/api/get_note", "/api/note-delete", "/api/notes/update.php"]) expect(kindOf(path), path).toBe("api note");
    expect(kindOf("/api/categories")).toBe(kindOf("/api/updateCategory"));
    for (const path of ["/api/notes/{id}/comments", "/api/deleteNoteComment", "/api/notebooks", "/v2/notes", "/notes"]) expect(kindOf(path), path).not.toBe("api note");
    for (const path of ["/api/create", "/api/v1", "/update", "/api/list"]) expect(kindOf(path), path).toBeNull();
  });
  it("lets a verb address through for its own kind, and refuses another kind, a vague one and many at once", () => {
    const at = (path: string) => recipeProblem({ ...memos, remove: { ...memos.remove!, path } });
    expect(at("/api/memos/delete")).toBeNull();
    expect(at("/api/memos/{id}")).not.toBeNull();
    expect(recipeProblem({ ...memos, remove: { method: "DELETE", path: "/api/memos/{id}" } })).toBeNull();
    for (const path of ["/api/deleteOrder", "/api/deleteMemoComment", "/api/delete", "/deleteMemo"]) expect(at(path), path).toContain("same kind of record");
    for (const path of ["/api/deleteAllMemos", "/api/memos/bulk", "/api/memos/clear"]) expect(at(path), path).toContain("more than one record");
    expect(at("/api/deleteUser")).toContain(NEVER);
    // Before, anything directly under the address of the create would pass.
    expect(recipeProblem({ ...files, remove: { ...files.remove!, path: "/api/files/deleteComment" } })).toContain("same kind of record");
    expect(recipeProblem({ ...memos, create: { ...memos.create, path: "/api/create" } })).not.toBeNull();
  });
});

describe("many recipes in one scan", () => {
  it("all get their turn, because none can use up what belongs to another", async () => {
    const { input, app, log } = await setup(KNOWN_RECIPES, { maxWrites: writesFor(KNOWN_RECIPES.length) });
    const result = await testWrites(input);
    expect(result.rows.filter((row) => row.outcome === "broken").map((row) => `${row.action} ${row.request} ${row.as ?? "visitor"}`).sort()).toEqual(PLANTED_WRITES);
    expect(result.rows.filter((row) => /limit/i.test(row.detail))).toEqual([]);
    expect(app.planted).toMatchObject({ strangerChanges: 0, strangerReads: 0 });
    const changes = log.filter((entry) => entry.kind === "write" && entry.decision === "allow" && entry.op !== "read").length;
    // More than a whole scan could do before.
    expect(changes).toBeGreaterThan(60);
    expect(changes).toBeLessThanOrEqual(writesFor(KNOWN_RECIPES.length));
  }, 60_000);
  it("have a share each and a ceiling together, with the owner's deletes kept back from both", () => {
    expect([writesFor(1), writesFor(5), writesFor(1000)]).toEqual([30, 150, 300]);
    const origin = "http://localhost:1";
    const recipes = [files, memos];
    const ledger = new WriteLedger({ recipes, maxWrites: MOST_WRITES }, [{ host: "localhost", port: 1 }], origin);
    ledger.setOpen(true);
    const marker = (n: number) => `qaphela-${String(n).padStart(24, "0")}`;
    const create = (recipe: WriteRecipe, n: number): WriteAsk => ({ recipe: recipe.id, op: "create", marker: marker(n), as: "a", method: "POST", url: origin + recipe.create.path, headers: { "content-type": "application/json" }, body: recipeBody(recipe.create, recipe.markerField, marker(n)) });
    let n = 0;
    for (;;) {
      const ask = create(files, n);
      try {
        ledger.judge(ask);
      } catch (error) {
        expect((error as Error).message).toContain(`the limit of ${MOST_WRITES_EACH} changes for one recipe`);
        break;
      }
      ledger.count(ask);
      ledger.register({ marker: marker(n), recipe: files, owner: "a", id: `r${n}` });
      n++;
    }
    // Half of its share made records, and the other half is there to delete each of them.
    expect(n).toBe(MOST_WRITES_EACH / 2);
    for (let i = 0; i < n; i++) {
      const ask: WriteAsk = { recipe: "files", op: "delete", marker: marker(i), as: "a", method: "POST", url: `${origin}/api/files/delete`, headers: { "content-type": "application/json" }, body: JSON.stringify({ fileId: `r${i}` }) };
      expect(ledger.judge(ask)).toMatchObject({ id: `r${i}` });
      ledger.count(ask);
      ledger.forget(marker(i));
    }
    expect(() => ledger.judge(create(memos, 900))).not.toThrow();
  });
});

describe("a form token", () => {
  const problem = (over: { page?: string; from?: FormToken["from"]; to?: FormToken["to"] }) => recipeProblem({ ...pagesWithToken, formToken: { ...pagesWithToken.formToken!, ...over } });
  it("can come from a plain page only, and go only where a token goes", () => {
    expect(problem({})).toBeNull();
    expect(problem({ page: "/" })).toBeNull();
    for (const page of ["/pages/{id}/edit", "//evil.test/x", "/a?b=1", "/../x", ""]) expect(problem({ page }), page).not.toBeNull();
    for (const name of ["role", "title", "_method", "owner"]) expect(problem({ to: { place: "field", name } }), name).not.toBeNull();
    for (const name of ["Authorization", "Cookie", "X-Original-URL", "X-HTTP-Method-Override", "X-Original-Token-URL", "X-Token\r\nHost"]) expect(problem({ to: { place: "header", name } }), name).not.toBeNull();
    expect(problem({ to: { place: "header", name: "X-CSRF-Token" } })).toBeNull();
    expect(recipeProblem({ ...sketches, formToken: pagesWithToken.formToken })).toContain("in a header");
    // A value typed by hand is out of date when it is sent, and it is a secret.
    expect(recipeProblem({ ...pagesWithToken, create: { ...pagesWithToken.create, fields: { title: "x", csrf: "abc" } } })).toContain(NEVER);
  });
  it("is fetched as whoever sends the request, sent with it, and never seen outside", async () => {
    const { input, app, log } = await setup([pagesWithToken]);
    const result = await testWrites(input);
    // A visitor's attempt carries the visitor's own token, so its refusal is about who is asking.
    expect(result.rows.filter((row) => row.as === null && row.action !== "read").map((row) => row.outcome)).toEqual(["held", "held"]);
    expect(result.rows.filter((row) => row.outcome === "unclear" || row.outcome === "untested")).toEqual([]);
    const tokens = [...app.planted.secrets].filter((one) => one.startsWith("token-of-"));
    expect(tokens.length).toBeGreaterThanOrEqual(4);
    for (const token of tokens) expect(JSON.stringify([result, log]).includes(token), token).toBe(false);
  });

  /** A page with each kind of token, and an address that says what it was sent. */
  async function shop(token: FormToken, options: { none?: boolean } = {}) {
    const got: { method: string; headers: http.IncomingHttpHeaders; body: string }[] = [];
    const port = await listen(
      http.createServer((req, res) => {
        let body = "";
        req.on("data", (chunk) => (body += chunk));
        req.on("end", () => {
          if (req.url === "/form") return void res.writeHead(302, { location: "/login", "set-cookie": "sid=anonymous-1; HttpOnly" }).end();
          if (req.url === "/login") return void res.writeHead(200, { "content-type": "text/html", "set-cookie": "XSRF-TOKEN=secret%2Bcookie; Path=/" }).end(options.none ? "<p>Nothing</p>" : '<meta name="csrf-token" content="secret&#43;meta"><form><input name="x" value="no"><input type="hidden" name="_csrf" value="secret+field"></form>');
          got.push({ method: req.method ?? "", headers: req.headers, body });
          res.writeHead(200, { "content-type": "text/plain" }).end(`you sent ${body} ${String(req.headers["x-csrf-token"])}`);
        });
      }),
    );
    const log: ProxyLogEntry[] = [];
    const seen: RecordedExchange[] = [];
    const ledger = testLedger();
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port }], hostMap: { localhost: "127.0.0.1" }, methods: ["GET"] }, (entry) => void log.push(entry), undefined, { gate: ledger.gate, recorder: () => (exchange) => void seen.push(exchange) });
    const send = (type: string, body: string | undefined): Promise<LedgerAnswer> => proxy.change("POST", `http://localhost:${port}/notes`, body === undefined ? {} : { "content-type": type }, body, { op: "create" }, token);
    return { got, log, seen, send, ledger };
  }
  it("is found in a field, a meta tag or a cookie, also behind a redirect, with the cookies that belong to it", async () => {
    const JSON_TYPE = "application/json";
    const field = await shop({ page: "/form", from: { place: "input", name: "_csrf" }, to: { place: "field", name: "_csrf" } });
    const said = await field.send(JSON_TYPE, '{"title":"x"}');
    expect(JSON.parse(field.got[0]?.body ?? "")).toEqual({ title: "x", _csrf: "secret+field" });
    expect(field.got[0]?.headers).toMatchObject({ cookie: "sid=anonymous-1; XSRF-TOKEN=secret%2Bcookie" });
    expect(said.body).not.toContain("secret+field");
    await field.send("application/x-www-form-urlencoded", "title=x");
    expect(field.got[1]?.body).toBe("title=x&_csrf=secret%2Bfield");
    await field.send("", undefined);
    expect(field.got[2]?.body).toBe("_csrf=secret%2Bfield");
    const meta = await shop({ page: "/form", from: { place: "meta", name: "csrf-token" }, to: { place: "header", name: "X-CSRF-Token" } });
    expect((await meta.send(JSON_TYPE, "{}")).body).toBe("you sent {} ****");
    expect(meta.got[0]?.headers["x-csrf-token"]).toBe("secret+meta");
    const cookie = await shop({ page: "/form", from: { place: "cookie", name: "XSRF-TOKEN" }, to: { place: "header", name: "X-CSRF-Token" } });
    await cookie.send(JSON_TYPE, "{}");
    expect(cookie.got[0]?.headers["x-csrf-token"]).toBe("secret+cookie");
    for (const { log, seen, got, ledger } of [field, meta, cookie]) {
      expect(ledger.saved.size).toBe(got.length);
      expect(JSON.stringify([log, seen, [...ledger.saved.values()]])).not.toMatch(/secret/);
    }
  });
  it("is never looked for on another site", async () => {
    let asked = 0;
    const other = await listen(http.createServer((_req, res) => void (asked++, res.writeHead(200, { "content-type": "text/html" }).end('<input name="_csrf" value="elsewhere">'))));
    const port = await listen(http.createServer((_req, res) => void res.writeHead(302, { location: `http://localhost:${other}/form` }).end()));
    // Both are in scope, so only the rule about the token stands in the way.
    const proxy = createEgressProxy({ allow: [{ host: "localhost", port }, { host: "localhost", port: other }], hostMap: { localhost: "127.0.0.1" } }, () => {});
    await expect(proxy.change("POST", `http://localhost:${port}/notes`, {}, undefined, { op: "create" }, { page: "/form", from: { place: "input", name: "_csrf" }, to: { place: "field", name: "_csrf" } })).rejects.toThrow("no form token was found");
    expect(asked).toBe(0);
  });
  it("keeps a request back when the page has none", async () => {
    const { got, send } = await shop({ page: "/form", from: { place: "input", name: "_csrf" }, to: { place: "field", name: "_csrf" } }, { none: true });
    await expect(send("application/json", "{}")).rejects.toThrow("no form token was found on /form");
    expect(got).toEqual([]);
  });
});

describe("recipes read from traffic", () => {
  const seen = (method: string, path: string, body: unknown, status = 200): SeenRequest => ({ method, url: `http://localhost:3000${path}`, requestHeaders: { "content-type": "application/json" }, requestBody: body === null ? null : JSON.stringify(body), status });
  it("takes verb addresses of one kind together", () => {
    const [found, ...rest] = fromTraffic([
      seen("POST", "/api/createMemo", { title: "Milk" }, 201),
      seen("POST", "/api/getMemo", { memoId: "a1" }),
      seen("POST", "/api/updateMemo", { memoId: "a1", title: "Bread" }),
      seen("POST", "/api/deleteMemo", { memoId: "a1" }),
      seen("POST", "/api/deleteOrder", { orderId: "a1" }),
    ]);
    expect(rest).toEqual([]);
    expect(found).toMatchObject({ create: { path: "/api/createMemo" }, read: { path: "/api/getMemo", post: { idField: "memoId" } }, update: { path: "/api/updateMemo", idField: "memoId" }, remove: { path: "/api/deleteMemo", body: { idField: "memoId" } } });
    expect(recipeProblem({ ...found!, id: "x" })).toBeNull();
  });
  it("takes GraphQL apart by what it calls", () => {
    const call = (send: { query?: string } | null | undefined, variables: unknown) => seen("POST", "/graphql", { query: send?.query, variables });
    const [found, ...rest] = fromTraffic([
      call(sketches.create, { input: { title: "Boat" } }),
      call(sketches.read.post, { id: "7" }),
      call(sketches.update, { id: "7", input: { title: "Ship" } }),
      call(sketches.remove?.body, { id: "7" }),
      call({ query: "mutation ($id: ID!) { deleteUser(id: $id) { id } }" }, { id: "1" }),
    ]);
    expect(rest).toEqual([]);
    expect(found).toMatchObject({ markerField: "input.title", idFrom: { field: "data.createSketch.id" }, read: { field: "data.sketch.title" } });
    expect(recipeProblem({ ...found!, id: "x" })).toBeNull();
    // A document with more in it than can be checked is listed, and says what to change.
    const [long] = fromTraffic([call({ query: "mutation ($input: I!) { createSketch(input: $input) { ...All } }" }, { input: { title: "Boat" } })]);
    expect(recipeProblem({ ...long!, id: "x", ownerOnly: true })).toContain("leave out comments, fragments");
  });
});
