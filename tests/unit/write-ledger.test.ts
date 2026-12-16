import { describe, expect, it } from "vitest";
import { type WriteAsk, type WriteConfig, WriteLedger } from "@/scanner-images/egress-proxy/ledger";
import { isLocalHost, MOST_WRITES, NEVER, neverField, neverPath, recipeBody, recipeProblem, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/** The rules of a write test, without a socket. tests/unit/write-proxy.test.ts sends the same over real ones. */

const MARK = `qaphela-${"a".repeat(24)}`;
const MARK_2 = `qaphela-${"b".repeat(24)}`;
const ORIGIN = "http://localhost:3000";
const recipe = (change: Partial<WriteRecipe> = {}): WriteRecipe => ({
  id: "r1",
  name: "Notes",
  create: { method: "POST", path: "/notes", type: "json", fields: { title: "x", done: false } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: "/notes/{id}", field: "title" },
  update: { method: "PATCH", path: "/notes/{id}", type: "json", fields: { title: "x" } },
  remove: { method: "DELETE", path: "/notes/{id}" },
  ...change,
});
const ledger = (config: Partial<WriteConfig> = {}, one = recipe()) => {
  const made = new WriteLedger({ recipes: [one], maxWrites: 10, ...config }, [{ host: "localhost", port: 3000 }], ORIGIN);
  made.setOpen(true);
  return made;
};
const JSON_TYPE = { "content-type": "application/json" };
const create = (marker = MARK, change: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: "r1", op: "create", marker, as: "alice", method: "POST", url: `${ORIGIN}/notes`, headers: JSON_TYPE, body: recipeBody(recipe().create, "title", marker), ...change });
const update = (id: string, marker = MARK, change: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: "r1", op: "update", marker, as: "alice", method: "PATCH", url: `${ORIGIN}/notes/${id}`, headers: JSON_TYPE, body: JSON.stringify({ title: marker }), ...change });
const remove = (id: string, marker = MARK, change: Partial<WriteAsk> = {}): WriteAsk => ({ recipe: "r1", op: "delete", marker, as: "alice", method: "DELETE", url: `${ORIGIN}/notes/${id}`, headers: {}, ...change });
const withNote = (config: Partial<WriteConfig> = {}) => {
  const made = ledger(config);
  made.register({ marker: MARK, recipe: recipe(), owner: "alice", id: "7" });
  return made;
};

describe("where a write test may run", () => {
  it("is this computer and private addresses, and no name that could resolve elsewhere", () => {
    for (const host of ["localhost", "127.0.0.1", "[::1]", "10.0.0.4", "172.16.0.1", "172.31.255.1", "192.168.1.20", "fd12:3456::1"]) expect(isLocalHost(host), host).toBe(true);
    for (const host of ["example.com", "localhost.example.com", "app.local", "172.32.0.1", "172.15.0.1", "192.169.0.1", "11.0.0.1", "169.254.169.254", "0.0.0.0", "8.8.8.8", "10.0.0.256", "10.example.com", "fe80::1", "2001:db8::1", ""]) expect(isLocalHost(host), host).toBe(false);
  });
  it("is checked again when the proxy starts, for every allowed address", () => {
    const make = (hosts: string[], origin: string) => () => new WriteLedger({ recipes: [recipe()], maxWrites: 5 }, hosts.map((host) => ({ host, port: 80 })), origin);
    expect(make(["localhost"], ORIGIN)).not.toThrow();
    expect(make(["example.com"], "http://example.com")).toThrow("private networks");
    expect(make(["localhost", "example.com"], ORIGIN)).toThrow("private networks");
    expect(make(["localhost"], "http://example.com")).toThrow("private networks");
    expect(make([], ORIGIN)).toThrow("private networks");
  });
});

describe("a recipe", () => {
  it("is accepted when it makes, reads and changes one record", () => {
    expect(recipeProblem(recipe())).toBeNull();
    expect(recipeProblem(recipe({ idFrom: { place: "location" }, remove: { method: "POST", path: "/notes/{id}/delete" } }))).toBeNull();
  });
  it("is refused when it does not prove which record it changes", () => {
    const bad: Partial<WriteRecipe>[] = [
      { create: { ...recipe().create, method: "PUT" } },
      { create: { ...recipe().create, path: "/notes/{id}" } },
      { read: { path: "/notes", field: "title" } },
      { update: null, remove: null },
      { remove: { method: "DELETE", path: "/other/{id}" } },
      { remove: { method: "DELETE", path: "/notes/{id}?force=1" } },
      { remove: { method: "DELETE", path: "/notes/{id}/../1" } },
      { remove: { method: "DELETE", path: "/notes/%2e%2e/{id}" } },
      { remove: { method: "GET", path: "/notes/{id}" } },
      { markerField: "missing" },
      { read: { path: "/notes/{id}", field: "" } },
    ];
    for (const change of bad) expect(recipeProblem(recipe(change)), JSON.stringify(change)).not.toBeNull();
  });
  it("is never for people, roles, passwords, payments or messages, however the address is spelled", () => {
    for (const path of ["/users/{id}", "/api/v1/user", "/userAccounts", "/members/{id}", "/roles", "/projects/{id}/permissions", "/password-reset", "/api/resetPassword", "/payments", "/orders/{id}/refund", "/messages", "/send-email", "/invitations", "/auth/register", "/settings", "/graphql", "/users/create"]) expect(neverPath(path), path).not.toBeNull();
    for (const path of ["/notes", "/api/v1/notes/{id}", "/products", "/users/{id}/notes", "/tasks/{id}/comments"]) expect(neverPath(path), path).toBeNull();
  });
  it("says never before it asks to complete it", () => {
    expect(recipeProblem(recipe({ create: { ...recipe().create, path: "/payments" }, update: null, remove: null }))).toContain(NEVER);
    expect(recipeProblem(recipe({ create: { ...recipe().create, fields: { password: "x" } }, markerField: "" }))).toContain(NEVER);
  });
  it("never writes a protected field, a method override or an address to call", () => {
    for (const name of ["role", "isAdmin", "is_admin", "userRole", "password", "new_password", "owner_id", "userId", "tenantId", "email", "cardNumber", "balance", "_method", "csrf_token", "permissions"]) expect(neverField(name, "x"), name).not.toBeNull();
    for (const name of ["title", "body", "done", "colour", "quantity"]) expect(neverField(name, "x"), name).toBeNull();
    expect(neverField("title", "someone@example.com")).not.toBeNull();
    expect(neverField("link", "https://example.com/hook")).not.toBeNull();
    for (const name of ["role", "password", "ownerId", "_method"]) {
      const problem = recipeProblem(recipe({ create: { ...recipe().create, fields: { title: "x", [name]: "y" } } }));
      expect(problem, name).toContain(NEVER);
      expect(() => ledger({}, recipe({ create: { ...recipe().create, fields: { title: "x", [name]: "y" } } })), name).toThrow("cannot be used");
    }
  });
});

describe("the canary ledger", () => {
  it("lets through a confirmed create, and a change or delete of the record it made", () => {
    const made = withNote();
    expect(made.judge(create(MARK_2))).toBeNull();
    expect(made.judge(update("7"))).toMatchObject({ id: "7", owner: "alice" });
    expect(made.judge(update("7", MARK, { as: "bob", body: JSON.stringify({ title: `${MARK} bob` }) }))).toMatchObject({ id: "7" });
    expect(made.judge(remove("7"))).toMatchObject({ id: "7" });
  });

  it("refuses everything while the step is closed", () => {
    const made = withNote();
    made.setOpen(false);
    for (const ask of [create(MARK_2), update("7"), remove("7")]) expect(() => made.judge(ask)).toThrow("not open");
  });

  it("refuses a record it did not create", () => {
    const made = withNote();
    expect(() => made.judge(remove("1"))).toThrow("not the one of a record");
    expect(() => made.judge(remove("1", MARK_2))).toThrow("not a record this scan created");
    expect(() => ledger().judge(update("7"))).toThrow("not a record this scan created");
    made.forget(MARK);
    expect(() => made.judge(remove("7"))).toThrow("not a record this scan created");
  });

  it("refuses another method, address, header or body than the confirmed one", () => {
    const made = withNote();
    const refused: WriteAsk[] = [
      remove("7", MARK, { method: "POST" }),
      remove("7", MARK, { method: "delete" }),
      remove("7", MARK, { url: `${ORIGIN}/notes/7?_method=PUT` }),
      remove("7", MARK, { url: `${ORIGIN}/notes/7/../1` }),
      remove("7", MARK, { url: `${ORIGIN}/notes/%37` }),
      remove("7", MARK, { url: "http://localhost:3001/notes/7" }),
      remove("7", MARK, { url: "http://user@localhost:3000/notes/7" }),
      remove("7", MARK, { headers: { "X-HTTP-Method-Override": "PUT" } }),
      remove("7", MARK, { headers: { "x-original-url": "/notes/1" } }),
      remove("7", MARK, { headers: { cookie: "sid=other" } }),
      remove("7", MARK, { body: "{\"ids\":[1]}" }),
      update("7", MARK, { body: JSON.stringify({ title: MARK, role: "admin" }) }),
      update("7", MARK, { body: JSON.stringify({ title: MARK, _method: "DELETE" }) }),
      update("7", MARK, { body: JSON.stringify({ title: "no marker any more" }) }),
      update("7", MARK, { body: `{"title":"${MARK}","title":"${MARK}"}` }),
      update("7", MARK, { headers: { "content-type": "application/x-www-form-urlencoded" } }),
      create(MARK_2, { body: JSON.stringify({ title: MARK_2, done: false, owner: 1 }) }),
      create(MARK_2, { url: `${ORIGIN}/users` }),
      create(MARK_2, { as: null }),
      create("qaphela-short"),
      { ...create(MARK_2), recipe: "r2" },
      { ...create(MARK_2), op: "purge" as "create" },
    ];
    for (const ask of refused) expect(() => made.judge(ask), JSON.stringify(ask)).toThrow();
  });

  it("stops at the cap, with the owner's delete kept back", () => {
    const made = ledger({ maxWrites: 3 });
    made.judge(create());
    made.count(create());
    made.register({ marker: MARK, recipe: recipe(), owner: "alice", id: "7" });
    expect(() => made.judge(create(MARK_2))).toThrow("limit of 3");
    made.judge(update("7"));
    made.count(update("7"));
    expect(() => made.judge(update("7"))).toThrow("limit of 3");
    expect(() => made.judge(remove("7", MARK, { as: "bob" }))).toThrow("limit of 3");
    made.judge(remove("7"));
    made.count(remove("7"));
    expect(() => made.judge(remove("7"))).toThrow("limit of 3");
  });

  it("never goes over the fixed cap, whatever the configuration says", () => {
    expect(ledger({ maxWrites: 100_000 }).left).toBe(MOST_WRITES);
    for (const maxWrites of [0, -4, Number.NaN]) expect(() => ledger({ maxWrites }).judge(create())).toThrow("limit of 0");
  });

  it("withdraws every record of a recipe that gives the same record twice", () => {
    const made = withNote();
    expect(made.register({ marker: MARK_2, recipe: recipe(), owner: "alice", id: "7" })).toContain("same record for two creates");
    expect(() => made.judge(remove("7"))).toThrow("not a record this scan created");
    expect(() => made.judge(create(`qaphela-${"c".repeat(24)}`))).toThrow("does not make a new record");
  });

  it("only deletes, and only as the owner, when it cleans up after a crash", () => {
    const made = withNote({ cleanupOnly: true });
    expect(() => made.judge(create(MARK_2))).toThrow("only cleaning up");
    expect(() => made.judge(update("7"))).toThrow("only cleaning up");
    expect(() => made.judge(remove("7", MARK, { as: "bob" }))).toThrow("only the identity");
    expect(made.judge(remove("7"))).toMatchObject({ id: "7" });
  });

  it("takes an id from the answer only when it can lead nowhere else", () => {
    const made = ledger();
    const id = (body: unknown, status = 201) => made.createdId("r1", { status, headers: {}, body: JSON.stringify(body) });
    expect(id({ id: 7 })).toBe("7");
    expect(id({ id: "5f2a-b_c" })).toBe("5f2a-b_c");
    for (const bad of ["../users/1", "1/../../x", "1?x=2", "%2e%2e", "", "-1", null, { a: 1 }, 1.5]) expect(id({ id: bad }), String(bad)).toBeNull();
    expect(id({ id: 7 }, 400)).toBeNull();
    const located = ledger({}, recipe({ idFrom: { place: "location" } }));
    const at = (location: string) => located.createdId("r1", { status: 302, headers: { location }, body: "" });
    expect(at("/notes/7")).toBe("7");
    expect(at(`${ORIGIN}/notes/7`)).toBe("7");
    for (const bad of ["/notes", "/users/7", "http://example.com/notes/7", "/notes/7?next=1", "/notes/7/edit"]) expect(at(bad), bad).toBeNull();
  });
});
