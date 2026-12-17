import { describe, expect, it } from "vitest";
import type { ScanConfig, TargetSnapshot } from "@/db/schema";
import { type TargetInput, validateTarget } from "@/lib/targets/validate";
import { type CanaryStore, createCanary } from "@/lib/writes/canaries";
import { inputOf, NONE, recipeOf } from "@/lib/writes/input";
import { recipeProblemOn, recoveryProblemOn, recoveryRefusal, writePermission, type WriteTarget } from "@/lib/writes/permission";
import { fromOpenApi, fromTraffic, type SeenRequest, SpecError } from "@/lib/writes/proposals";
import { EMPTY_RECOVERY, recoveryInputOf, recoveryOf } from "@/lib/writes/recovery-input";
import { WriteRefused, type WriteAsk, type WriteResult } from "@/scanner-images/egress-proxy/ledger";
import { NEVER, recipeProblem, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { attachments, clips, files, memos, pagesWithToken, photos, sheets, sketches } from "../fixtures/write-recipes";

const recipe: WriteRecipe = {
  id: "r1",
  name: "Notes",
  create: { method: "POST", path: "/notes", type: "json", fields: { title: "x", done: false } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: "/notes/{id}", field: "title" },
  update: { method: "PATCH", path: "/notes/{id}", type: "json", fields: { title: "x" } },
  remove: { method: "DELETE", path: "/notes/{id}" },
};

describe("the disposable setting", () => {
  const input = (over: Partial<TargetInput> = {}): TargetInput => ({ name: "App", baseUrl: "http://localhost:3000", pathPrefixes: "", profile: "standard", notes: "", ...over });
  const on = (baseUrl: string, over: Partial<TargetInput> = {}) => validateTarget(input({ baseUrl, disposable: true, disposableFor: baseUrl, ...over }));

  it("is off unless it was ticked, and Deep does not turn it on", () => {
    for (const over of [{}, { profile: "deep", deepConfirmed: true }, { disposable: "yes" as unknown as boolean }]) {
      const result = validateTarget(input(over));
      expect(result.ok && result.value.disposable).toBe(false);
    }
  });
  it("can be on for a local or private address, on any profile", () => {
    for (const url of ["http://localhost:3000", "http://127.0.0.1:8080/app", "http://192.168.1.20", "http://[::1]:3000"]) expect(on(url), url).toMatchObject({ ok: true, value: { disposable: true } });
    expect(on("http://localhost:3000", { profile: "recon" })).toMatchObject({ ok: true, value: { disposable: true, profile: "recon" } });
  });
  it("is refused for any other address", () => {
    for (const url of ["https://example.com", "http://staging.local", "http://8.8.8.8", "http://localhost.example.com"]) expect(on(url), url).toMatchObject({ ok: false, fieldErrors: { disposable: expect.stringContaining("private network") as string } });
  });
  it("has to be ticked again when the address changes", () => {
    for (const disposableFor of ["http://localhost:4000", "", undefined]) expect(on("http://localhost:3000", { disposableFor })).toMatchObject({ ok: false, fieldErrors: { disposable: expect.stringContaining("has changed") as string } });
    expect(on("http://localhost:3000/app", { disposableFor: "http://localhost:3000" })).toMatchObject({ ok: true });
  });
});

describe("the worker's check before it starts the proxy", () => {
  const confirmedAt = "2026-12-16T08:00:00.000Z";
  const scope = { origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] };
  const snapshot: TargetSnapshot = { baseUrl: "http://localhost:3000/", scope, disposable: { confirmedAt } };
  const config: ScanConfig = { writeRecipes: [recipe] };
  const target: WriteTarget = { baseUrl: "http://localhost:3000/", scope, disposableConfirmedAt: new Date(confirmedAt) };
  const reason = (queued: Partial<{ snapshot: TargetSnapshot; config: ScanConfig }>, now: Partial<{ target: WriteTarget | null; confirmed: WriteRecipe[] }> = {}) => {
    const result = writePermission({ snapshot, config, ...queued }, { target, confirmed: [recipe], ...now });
    return result.ok ? "allowed" : result.reason;
  };

  it("allows what was confirmed and has not changed, whatever the order of its keys", () => {
    const shuffled = Object.fromEntries(Object.entries(recipe).reverse()) as unknown as WriteRecipe;
    expect(writePermission({ snapshot, config }, { target, confirmed: [shuffled] })).toEqual({ ok: true, writes: { recipes: [recipe], maxWrites: 30, origin: "http://localhost:3000" } });
  });
  it("refuses a target that is not disposable, was not when it was queued, or is gone", () => {
    expect(reason({}, { target: { ...target, disposableConfirmedAt: null } })).toContain("not marked as disposable");
    expect(reason({ snapshot: { baseUrl: snapshot.baseUrl, scope } })).toContain("when the scan was queued");
    expect(reason({}, { target: null })).toContain("removed");
  });
  it("refuses anything that changed after the scan was queued", () => {
    expect(reason({}, { target: { ...target, disposableConfirmedAt: new Date("2026-12-16T09:00:00.000Z") } })).toContain("setting was changed");
    expect(reason({}, { target: { ...target, baseUrl: "http://localhost:3001/" } })).toContain("address or the scope");
    expect(reason({}, { target: { ...target, scope: { ...scope, pathPrefixes: ["/", "/x"] } } })).toContain("address or the scope");
    expect(reason({}, { confirmed: [] })).toContain("changed or removed");
    expect(reason({}, { confirmed: [{ ...recipe, remove: { method: "POST", path: "/notes/{id}/delete" } }] })).toContain("changed or removed");
    expect(reason({ config: {} })).toContain("No write recipe");
  });
  it("refuses an address that is not local, and a recipe that is never allowed, even when the database says otherwise", () => {
    const remote = { baseUrl: "http://example.com/", scope: { origins: [{ host: "example.com", port: 80 }], pathPrefixes: ["/"] } };
    expect(reason({ snapshot: { ...snapshot, ...remote } }, { target: { ...target, ...remote } })).toContain("private network");
    const users = { ...recipe, create: { ...recipe.create, path: "/users" } };
    expect(reason({ config: { writeRecipes: [users] } }, { confirmed: [users] })).toContain(NEVER);
  });
  it("holds recipes to the path scope", () => {
    expect(recipeProblemOn({ baseUrl: "http://localhost:3000/app", scope: { ...scope, pathPrefixes: ["/app"] } }, recipe)).toContain("outside this target's path scope");
  });
});

describe("recipes from recorded traffic", () => {
  const JSON_TYPE = { "Content-Type": "application/json" };
  const seen = (method: string, path: string, body: unknown = null, over: Partial<SeenRequest> = {}): SeenRequest => ({ method, url: `http://localhost:3000${path}`, requestHeaders: JSON_TYPE, requestBody: body === null ? null : JSON.stringify(body), status: 200, ...over });

  it("puts the create, the update and the delete of one kind of record together", () => {
    const [found, ...rest] = fromTraffic([seen("DELETE", "/api/notes/41"), seen("PATCH", "/api/notes/41", { done: true }), seen("GET", "/api/notes/41"), seen("POST", "/api/notes", { title: "Milk", done: false }, { status: 201 })]);
    expect(rest).toEqual([]);
    expect(found).toMatchObject({
      create: { path: "/api/notes", type: "json", fields: { title: "Milk", done: false } },
      idFrom: { place: "json", field: "id" },
      markerField: "title",
      read: { path: "/api/notes/{id}", field: "title" },
      update: { method: "PATCH", path: "/api/notes/{id}", fields: { done: true, title: "" } },
      remove: { method: "DELETE", path: "/api/notes/{id}" },
    });
    expect(found && recipeProblem({ ...found, id: "x" })).toBeNull();
  });
  it("reads a classic form application", () => {
    const form = { requestHeaders: { "content-type": "application/x-www-form-urlencoded" } };
    const [found] = fromTraffic([seen("POST", "/pages", null, { ...form, requestBody: "title=Hi&kind=a", status: 302 }), seen("POST", "/pages/7/delete", null, { ...form, requestBody: "" })]);
    expect(found).toMatchObject({ create: { type: "form", fields: { title: "Hi", kind: "a" } }, idFrom: { place: "location" }, remove: { method: "POST", path: "/pages/{id}/delete" } });
  });
  it("puts together what names its record in the body, and offers a search as a read", () => {
    const found = fromTraffic([
      seen("POST", "/api/files/create", { title: "Plan" }, { status: 201 }),
      seen("POST", "/api/files/get", { fileId: "a1" }),
      seen("POST", "/api/files/update", { fileId: "a1", title: "Plan 2" }),
      seen("POST", "/api/files/delete", { fileId: "a1" }),
      seen("POST", "/api/files/search", { text: "Plan" }),
      // Of another kind, so none of the file's.
      seen("POST", "/api/tasks/delete", { taskId: 4 }),
      seen("POST", "/api/users/search", { text: "x" }),
    ]);
    expect(found).toHaveLength(1);
    const file = found[0] as NonNullable<(typeof found)[0]>;
    expect(file).toMatchObject({
      create: { path: "/api/files/create" },
      read: { path: "/api/files/get", post: { fields: { fileId: "a1" }, idField: "fileId" } },
      update: { method: "POST", path: "/api/files/update", idField: "fileId" },
      remove: { method: "POST", path: "/api/files/delete", body: { idField: "fileId" } },
      lookups: [{ path: "/api/files/search", idField: null }],
    });
    // Who may read it is for a person to say.
    expect(file.ownerOnly).toBeUndefined();
    expect(recipeProblem({ ...file, id: "x" })).toContain("only tested when nobody but the owner");
    expect(recipeProblem({ ...file, id: "x", ownerOnly: true })).toBeNull();
  });
  it("finds fields inside others, an id in the query string, and an upload", () => {
    const found = fromTraffic([
      seen("POST", "/api/notes", { note: { title: "Milk", tags: ["a"] } }, { status: 201 }),
      seen("GET", "/api/notes?id=41&lang=en"),
      seen("PATCH", "/api/notes?id=41", { id: 41, note: { done: true } }),
      seen("POST", "/api/notes?action=delete&id=41", {}),
      seen("POST", "/photos", null, { requestHeaders: { "content-type": "multipart/form-data; boundary=xx" }, requestBody: '--xx\r\nContent-Disposition: form-data; name="caption"\r\n\r\nBoat\r\n--xx\r\nContent-Disposition: form-data; name="photo"; filename="b.jpg"\r\nContent-Type: image/jpeg\r\n\r\n...\r\n--xx--\r\n' }),
    ]);
    expect(found.map((one) => one.create.path)).toEqual(["/api/notes", "/photos"]);
    expect(found[0]).toMatchObject({
      markerField: "note.title",
      read: { path: "/api/notes?id={id}" },
      // The id of the recording is left out: it is somebody's record.
      update: { method: "PATCH", path: "/api/notes?id={id}", fields: { note: { done: true, title: "" } } },
      remove: { method: "POST", path: "/api/notes?id={id}&action=delete" },
    });
    expect(found[0]?.update?.fields).not.toHaveProperty("id");
    expect(found[1]).toMatchObject({ create: { type: "multipart", fields: { caption: "Boat" }, file: { field: "photo", kind: "png" } }, markerField: "caption" });
    for (const one of found) expect(recipeProblem({ ...one, id: "x", ownerOnly: true }), one.name).toBeNull();
  });
  it("sorts out what is never done, and does not take a change of one record for a create", () => {
    const found = fromTraffic([seen("POST", "/users", { name: "x" }), seen("POST", "/notes", { title: "x", role: "admin" }), seen("DELETE", "/notes/1"), seen("DELETE", "/users/1"), seen("POST", "/notes/1", { title: "y" })]);
    expect(found.map((one) => one.create.path)).toEqual(["/users", "/notes"]);
    for (const one of found) expect(recipeProblem({ ...one, id: "x" })).toContain(NEVER);
  });
});

describe("recipes from an OpenAPI file", () => {
  const spec = {
    openapi: "3.0.0",
    servers: [{ url: "http://elsewhere.example/api" }],
    paths: {
      "/notes": { post: { requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/NewNote" } } } }, responses: { 201: { content: { "application/json": {} } } } } },
      "/notes/{noteId}": { get: {}, put: { requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/NewNote" } } } } }, delete: {} },
      "/users": { post: { requestBody: { content: { "application/json": { schema: { type: "object", required: ["password"], properties: { password: { type: "string" } } } } } } } },
      "/search": { get: {} },
    },
    components: { schemas: { Base: { properties: { title: { type: "string" } } }, NewNote: { allOf: [{ $ref: "#/components/schemas/Base" }, { required: ["count", "tags"], properties: { count: { type: "integer", minimum: 3 }, tags: { type: "array" }, extra: { type: "string" } } }] } } },
  };
  it("takes the required fields and the marker field, under the server's path, and never its host", () => {
    const [notes, users, ...rest] = fromOpenApi(JSON.stringify(spec));
    expect(rest).toEqual([]);
    expect(notes).toMatchObject({ create: { path: "/api/notes", fields: { count: 3, title: "Qaphela test" } }, markerField: "title", update: { method: "PUT", path: "/api/notes/{id}" }, remove: { method: "DELETE" } });
    expect(notes && Object.keys(notes.create.fields).sort()).toEqual(["count", "tags", "title"]);
    // The specification does not say what is in the list. Empty in a change, it could mean every record.
    expect(notes && recipeProblem({ ...notes, id: "x" })).toContain("tags is empty");
    expect(JSON.stringify(notes)).not.toContain("elsewhere");
    expect(users && recipeProblem({ ...users, id: "x" })).not.toBeNull();
  });
  it("finds the id of a body, also where it is not marked as required", () => {
    const post = (properties: object, required: string[] = []) => ({ post: { requestBody: { content: { "application/json": { schema: { required, properties } } } } } });
    const text = { type: "string" };
    const [file, ...rest] = fromOpenApi(
      JSON.stringify({ openapi: "3.0.0", servers: [{ url: "/api" }], paths: { "/files/create": post({ title: text }), "/files/get": post({ file_id: { type: "integer" }, full: { type: "boolean" } }), "/files/delete": post({ file_id: { type: "integer" } }, ["file_id"]), "/files/list": post({}) } }),
    );
    expect(rest).toEqual([]);
    expect(file).toMatchObject({ read: { path: "/api/files/get", post: { fields: { file_id: 1 }, idField: "file_id" } }, update: null, remove: { path: "/api/files/delete", body: { idField: "file_id" } }, lookups: [{ path: "/api/files/list", fields: {}, idField: null }] });
    expect(file && recipeProblem({ ...file, id: "x", ownerOnly: true })).toBeNull();
  });
  it("reads fields inside others, an id in the query string, and an upload", () => {
    const body = (type: string, schema: object) => ({ requestBody: { content: { [type]: { schema } } } });
    const id = { in: "query", name: "id", schema: { type: "integer" } };
    const note = { required: ["note"], properties: { note: { type: "object", required: ["title", "tags"], properties: { title: { type: "string" }, tags: { type: "array", items: { type: "string" } } } } } };
    const photo = { required: ["photo", "caption"], properties: { caption: { type: "string" }, photo: { type: "string", format: "binary" } } };
    const [notes, photos, scans, ...rest] = fromOpenApi(
      JSON.stringify({ openapi: "3.0.0", paths: { "/notes": { post: body("application/json", note), get: { parameters: [id] }, put: { parameters: [id], ...body("application/json", note) }, delete: { parameters: [id] } }, "/photos": { post: body("multipart/form-data", photo) }, "/sheets": { post: { parameters: [{ in: "formData", name: "title", type: "string" }, { in: "formData", name: "upfile", type: "file" }] } } } }),
    );
    expect(rest).toEqual([]);
    expect(notes).toMatchObject({ create: { fields: { note: { title: "Qaphela test", tags: ["Qaphela test"] } } }, markerField: "note.title", read: { path: "/notes?id={id}" }, update: { method: "PUT", path: "/notes?id={id}" }, remove: { method: "DELETE", path: "/notes?id={id}" } });
    expect(notes && recipeProblem({ ...notes, id: "x" })).toBeNull();
    expect(photos).toMatchObject({ create: { type: "multipart", fields: { caption: "Qaphela test" }, file: { field: "photo", kind: "png" } } });
    expect(scans).toMatchObject({ create: { type: "multipart", fields: { title: "Qaphela test" }, file: { field: "upfile", kind: "txt" } } });
  });
  it("reads Swagger 2, survives a reference to itself, and says what it cannot read", () => {
    const swagger = { swagger: "2.0", basePath: "/v1", paths: { "/tasks": { post: { parameters: [{ in: "body", schema: { required: ["name"], properties: { name: { type: "string" } } } }] } } } };
    expect(fromOpenApi(JSON.stringify(swagger))[0]).toMatchObject({ create: { path: "/v1/tasks", fields: { name: "Qaphela test" } }, update: null, remove: null });
    const loop = { openapi: "3.1.0", paths: { "/a": { post: { requestBody: { content: { "application/json": { schema: { $ref: "#/components/schemas/A" } } } } } } }, components: { schemas: { A: { $ref: "#/components/schemas/A" } } } };
    expect(fromOpenApi(JSON.stringify(loop))).toHaveLength(1);
    expect(() => fromOpenApi("openapi: 3.0.0")).toThrow(SpecError);
    expect(() => fromOpenApi("{}")).toThrow("not an OpenAPI");
  });
});

describe("the recovery check of a target", () => {
  const signIn = { kind: "json" as const, loginPath: "/login", usernameField: "email", passwordField: "password", checkPath: "/me" };
  const read = recoveryOf({ ...EMPTY_RECOVERY, email: " throwaway@example.com ", mailbox: "http://localhost:8025/", requestPath: "/forgot", resetPath: "/reset" }, signIn);
  if (!read.ok) throw new Error("not read");
  const { config } = read;
  const scope = { origins: [{ host: "localhost", port: 3000 }], pathPrefixes: ["/"] };
  const at = new Date("2026-01-02T03:04:05Z");
  const target: WriteTarget = { baseUrl: "http://localhost:3000", scope, disposableConfirmedAt: at };
  const snapshot = { baseUrl: target.baseUrl, scope, disposable: { confirmedAt: at.toISOString() } } as unknown as TargetSnapshot;
  const now = { target, confirmed: config, signInNames: ["alice@example.com"] };

  it("reads its dialog and gives it back", () => {
    expect(config).toMatchObject({ email: "throwaway@example.com", mailbox: "http://localhost:8025", token: { place: "query", name: "token" } });
    expect(recoveryOf(recoveryInputOf(config, null), signIn)).toEqual({ ok: true, config });
    expect(recoveryOf({ ...EMPTY_RECOVERY, resetFields: "x" }, signIn)).toMatchObject({ ok: false, fieldErrors: { resetFields: expect.any(String) as string } });
  });
  it("never takes an account the scan signs in with, the target as its own mailbox, or an address out of scope", () => {
    expect(recoveryProblemOn(target, config, ["alice@example.com"])).toBeNull();
    expect(recoveryProblemOn(target, config, [" Throwaway@Example.com"])).toContain("needs an account of its own");
    expect(recoveryProblemOn(target, { ...config, second: "alice@example.com" }, ["Alice@example.com"])).toContain("needs an account of its own");
    expect(recoveryProblemOn(target, { ...config, mailbox: "http://localhost:3000" }, [])).toContain("the target itself");
    expect(recoveryProblemOn({ ...target, scope: { ...scope, pathPrefixes: ["/app"] } }, config, [])).toContain("outside this target's path scope");
  });
  it("is refused when anything changed after the scan was queued", () => {
    expect(recoveryRefusal({ snapshot, config: { recovery: config } }, now)).toBeNull();
    expect(recoveryRefusal({ snapshot, config: {} }, now)).toContain("No recovery check");
    expect(recoveryRefusal({ snapshot, config: { recovery: config } }, { ...now, confirmed: null })).toContain("changed or removed");
    expect(recoveryRefusal({ snapshot, config: { recovery: config } }, { ...now, confirmed: { ...config, email: "other@example.com" } })).toContain("changed or removed");
    expect(recoveryRefusal({ snapshot, config: { recovery: config } }, { ...now, target: { ...target, disposableConfirmedAt: null } })).toContain("not marked as disposable");
    expect(recoveryRefusal({ snapshot, config: { recovery: config } }, { ...now, target: null })).toContain("removed");
    expect(recoveryRefusal({ snapshot: { ...snapshot, disposable: undefined }, config: { recovery: config } }, now)).not.toBeNull();
    expect(recoveryRefusal({ snapshot, config: { recovery: config } }, { ...now, signInNames: ["throwaway@example.com"] })).toContain("account of its own");
  });
});

describe("the confirm dialog", () => {
  it("gives back the recipe it was given", () => {
    for (const one of [recipe, { ...recipe, update: null }, { ...recipe, idFrom: { place: "location" as const }, remove: null }]) expect(recipeOf("r1", inputOf(one))).toEqual({ ok: true, recipe: one });
  });
  it("gives back a recipe whose bodies name the record, and drops the extra reads when others may read it too", () => {
    for (const one of [files, memos, sketches, pagesWithToken, sheets, clips, photos, attachments]) expect(recipeOf(one.id, inputOf(one)), one.id).toEqual({ ok: true, recipe: one });
    const rest = { ...files, ownerOnly: undefined, lookups: undefined };
    expect(recipeOf("files", { ...inputOf(files), ownerOnly: "no" })).toEqual({ ok: true, recipe: rest });
    expect(recipeOf("files", { ...inputOf(files), lookups: [{ path: "/api/files/search", fields: "x", idField: "", query: "" }] })).toMatchObject({ ok: false, fieldErrors: { "lookups.0": expect.any(String) as string } });
    // Left out, it is refused and not guessed.
    const left = recipeOf("files", { ...inputOf(files), removeIdField: "" });
    expect(left.ok && recipeProblem(left.recipe)).toContain("has to be one of the fields");
  });
  it("names the field that is not JSON", () => {
    expect(recipeOf("r1", { ...inputOf(recipe), createFields: "title=x" })).toMatchObject({ ok: false, fieldErrors: { createFields: expect.any(String) as string } });
    expect(recipeOf("r1", { ...inputOf(recipe), updateFields: "[]" })).toMatchObject({ ok: false });
    expect(recipeOf("r1", { ...inputOf(recipe), updateMethod: NONE, updateFields: "[]" })).toMatchObject({ ok: true });
  });
});

describe("writing a record down before it is made", () => {
  const run = async (write: (ask: WriteAsk) => Promise<WriteResult>, plan?: () => Promise<void>) => {
    const events: string[] = [];
    const store: CanaryStore = {
      plan: plan ?? (async () => void events.push("planned")),
      settle: async (_marker, change) => void events.push(`${change.state} ${change.recordId ?? "-"}`),
    };
    const done = createCanary(store, { write: (ask) => (events.push(`sent ${ask.method}`), write(ask)) }, { recipe, origin: "http://localhost:3000", identity: { id: "alice", label: "user A" } });
    return { events, result: await done.catch((error: Error) => error) };
  };
  const answer = (over: Partial<WriteResult>): WriteResult => ({ status: 201, headers: {}, body: "", ...over });

  it("stores the plan, then sends, then stores the id", async () => {
    expect((await run(async () => answer({ canary: "7" }))).events).toEqual(["planned", "sent POST", "created 7"]);
  });
  it("sends nothing when it could not be written down", async () => {
    const { events, result } = await run(async () => answer({ canary: "7" }), () => Promise.reject(new Error("database gone")));
    expect(events).toEqual([]);
    expect(result).toBeInstanceOf(Error);
  });
  it("tells not made from not known", async () => {
    expect((await run(() => Promise.reject(new WriteRefused("no")))).events.at(-1)).toBe("not_made -");
    expect((await run(() => Promise.reject(new Error("timeout")))).events.at(-1)).toBe("unknown -");
    expect((await run(async () => answer({ status: 403 }))).events.at(-1)).toBe("not_made -");
    expect((await run(async () => answer({ status: 500, problem: "x" }))).events.at(-1)).toBe("unknown -");
    expect((await run(async () => answer({ problem: "no id" }))).events.at(-1)).toBe("unknown -");
  });
});
