import { afterEach, describe, expect, it } from "vitest";
import { changeDraft, readDraft } from "@/lib/engine/write-findings";
import { testWrites } from "@/lib/engine/write-tests";
import { WriteLedger } from "@/scanner-images/egress-proxy/ledger";
import { type Fields, FILE_KINDS, holdsMarker, idBody, kindOf, NEVER, neverPath, recipeBody, recipeProblem, recipeType, type WriteRecipe } from "@/scanner-images/egress-proxy/recipes";
import { attachments, clips, files, pagesWithToken, photos, sheets, sketches } from "../fixtures/write-recipes";
import { closeAll, setup } from "./write-setup";

/** Fields inside a JSON body, ids in the query string, and uploads (Phase 3F). */

afterEach(closeAll);
const MARK = `qaphela-${"a".repeat(24)}`;
const subject = (id: string) => ({ id, label: id, role: "user", markers: [] });

describe("fields inside a JSON body", () => {
  const withFields = (fields: Fields, over: Partial<WriteRecipe> = {}) => recipeProblem({ ...sheets, create: { ...sheets.create, fields: { sheet: { title: "x" }, ...fields } }, ...over });
  const changing = (fields: Fields) => recipeProblem({ ...sheets, update: { ...sheets.update!, fields: { sheet: { title: "x" }, ...fields } } });

  it("are written as they are, with the marker and the id in their place", () => {
    expect(recipeBody(sheets.create, "sheet.title", MARK)).toBe(JSON.stringify({ sheet: { title: MARK, tags: ["a", "b"], size: { wide: 2 } } }));
    expect(idBody({ type: "json", fields: { where: { ids: [1] }, also: "x" }, idField: "where.ids.0" }, "42")).toBe('{"where":{"ids":[42]},"also":"x"}');
  });
  it("are held to the never list at any depth, by each name and each value", () => {
    for (const inner of [{ note: { owner: { x: 1 } } }, { note: { apiKey: "x" } }, { note: { roles: ["a"] } }, { list: [{ password: "x" }] }, { tags: ["someone@example.com"] }, { deep: { link: "https://example.com/hook" } }, { deep: { _method: "DELETE" } }] as Fields[]) {
      expect(withFields(inner), JSON.stringify(inner)).toContain(NEVER);
      expect(() => new WriteLedger({ recipes: [{ ...sheets, create: { ...sheets.create, fields: { sheet: { title: "x" }, ...inner } } }], maxWrites: 10 }, [{ host: "localhost", port: 80 }], "http://localhost"), JSON.stringify(inner)).toThrow("cannot be used");
    }
    // Inside a GraphQL variable too.
    expect(recipeProblem({ ...sketches, create: { ...sketches.create, fields: { "input.title": "x", "input.apiKey": "x" } } })).toContain(NEVER);
  });
  it("of a change can never name another record, or every one", () => {
    expect(changing({ sheet: { title: "x", tags: ["a"] } })).toBeNull();
    for (const inner of [{ id: 7 }, { data: { id: 7 } }, { ids: [1, 2] }, { where: { noteIds: ["a"] } }, { all: true }, { where: {} }, { filter: [] }, { rows: [{ a: 1 }, { a: 2 }] }] as Fields[]) expect(changing(inner), JSON.stringify(inner)).not.toBeNull();
    const remove = (fields: Fields, idField: string) => recipeProblem({ ...files, remove: { method: "POST", path: "/api/files/delete", body: { type: "json", fields, idField } } });
    expect(remove({ ids: ["x"] }, "ids.0")).toBeNull();
    expect(remove({ ids: ["x", "y"] }, "ids.0")).toContain("more than the one record");
    expect(remove({ file: { id: "x" }, id: "y" }, "file.id")).toContain("did not make");
  });
  it("make one record at a time, and are not read in two ways", () => {
    expect(withFields({ lines: [{ a: 1 }] })).toBeNull();
    expect(withFields({ lines: [{ a: 1 }, { a: 2 }] })).toContain("more than one object");
    expect(withFields({ a: { b: { c: { d: { e: { f: 1 } } } } } })).toContain("too deep");
    expect(withFields({ "a.b": 1, a: { b: 2 } })).toContain("same name");
    expect(withFields(JSON.parse('{"a":{"__proto__":{"b":1}}}') as Fields)).toContain("needs a name");
    expect(withFields({ many: Object.fromEntries(Array.from({ length: 60 }, (_x, n) => [`f${n}`, n])) })).toContain("at most 50");
    expect(recipeProblem({ ...sheets, create: { ...sheets.create, type: "form" } })).toContain("a form has no such thing");
    expect(recipeProblem({ ...sheets, markerField: "sheet.size.wide" })).toContain("text field");
    expect(recipeProblem({ ...sheets, markerField: "sheet" })).toContain("text field");
  });
  it("are masked in a finding, but for the marker", () => {
    const draft = changeDraft({ origin: "http://localhost", action: "update", recipe: sheets, owner: subject("alice"), viewer: subject("bob"), id: "7", status: 200, sent: `${MARK} test-1`, seen: { state: "there", text: `${MARK} test-1`, status: 200 } });
    expect(JSON.stringify(draft.evidence)).toContain(JSON.stringify(JSON.stringify({ sheet: { title: `${MARK} test-1`, tags: ["****", "****"], size: { wide: "****" } } })).slice(1, -1));
  });
});

describe("an id in the query string", () => {
  const problem = (over: Partial<WriteRecipe>) => recipeProblem({ ...clips, ...over });
  const remove = (path: string, method = "DELETE") => problem({ remove: { method, path } });
  it("is accepted at an address about the same kind of record, and nowhere else", () => {
    expect(problem({})).toBeNull();
    expect(remove("/api/clips/delete?id={id}", "POST")).toBeNull();
    expect(remove("/api/clips?action=delete&id={id}", "POST")).toBeNull();
    expect(remove("/api/clips/{id}")).toBeNull();
    for (const path of ["/api/notes?id={id}", "/api?id={id}", "/api/clips/comments?id={id}"]) expect(remove(path), path).toContain("same kind of record");
    // Also when the record is read at its own address.
    expect(recipeProblem({ ...clips, read: { path: "/api/clips/{id}", field: "title" }, remove: { method: "DELETE", path: "/api/notes?id={id}" } })).toContain("same kind of record");
    expect(kindOf("/api/clips?id={id}")).toBe("api clip");
  });
  it("says nothing but the record and what is done with it", () => {
    for (const path of ["/api/clips?id=7&clip={id}", "/api/clips?id={id}&id=7", "/api/clips?id={id}&id={id}", "/api/clips/{id}?x=1", "/api/clips/{id}?id={id}", "/api/clips?x=1", "/api/clips?id={id}#x", "/api/clips?id={id}?id=7", "/api/clips?id=%7B{id}", "/api/clips?id[]={id}", "/api/clips?id={id}&do=delete-comment", "/api/clips?id={id}&table=notes", "/api/clips?id={id}&n=7"]) expect(remove(path), path).not.toBeNull();
    for (const path of ["/api/clips?id={id}&role=admin", "/api/clips?id={id}&_method=DELETE", "/api/clips?id={id}&do=delete_user", "/api/clips?id={id}&do=send", "/api/clips?user={id}"]) expect(remove(path), path).toContain(NEVER);
    expect(remove("/api/clips?id={id}&all=true")).toContain("more than one record");
    // A read is told apart by its marker, so it may say more.
    expect(problem({ read: { path: "/api/clips?id={id}&format=json", field: "title" } })).toBeNull();
    const read = (path: string) => problem({ read: { path, field: "title" } });
    expect(read("/api/clips?id=7&clip={id}")).toContain("did not make");
    expect(read("/api/clips?id={id}&sort=a&sort=b")).toContain("twice");
    expect(problem({ create: { ...clips.create, path: "/api/clips?x=1" } })).toContain("query string");
    expect(neverPath("/users?id={id}")).not.toBeNull();
  });
  it("is read from a redirect, and only as a whole", () => {
    const ledger = new WriteLedger({ recipes: [{ ...clips, idFrom: { place: "location" } }], maxWrites: 10 }, [{ host: "localhost", port: 80 }], "http://localhost");
    const id = (location: string) => ledger.createdId("clips", { status: 302, headers: { location }, body: "" });
    expect(id("/api/clips?id=12")).toBe("12");
    for (const other of ["/api/clips?id=12&x=1", "/api/clips?id=", "/api/clips/12", "/api/notes?id=12", "http://elsewhere.example/api/clips?id=12"]) expect(id(other), other).toBeNull();
  });
  it("is named in a finding", () => {
    const draft = readDraft({ origin: "http://localhost", recipe: clips, post: null, owner: subject("alice"), viewer: subject("bob"), marker: MARK, id: "7", answer: { status: 200, body: JSON.stringify({ title: MARK }), contentType: "application/json" } });
    expect(draft.location).toMatchObject({ value: "http://localhost/api/clips?id=7", param: "id" });
    expect(draft.description).toContain("id in the query string");
    expect((draft.evidence as { request: string }).request).toContain("GET /api/clips?id=7 HTTP/1.1");
  });
});

describe("an upload", () => {
  const problem = (over: Partial<WriteRecipe>, recipe = photos) => recipeProblem({ ...recipe, ...over });
  const upload = (create: Partial<WriteRecipe["create"]>) => problem({ create: { ...photos.create, ...create } });
  it("is a create only, with a file that Qaphela makes", () => {
    expect(problem({})).toBeNull();
    expect(problem({}, attachments)).toBeNull();
    expect(upload({ file: undefined })).toBeNull();
    expect(upload({ type: "json" })).toContain("can carry one");
    expect(upload({ file: { field: "photo", kind: "php" as "png" } })).toContain("what kind of file");
    expect(upload({ file: { field: 'a"; filename="x.php', kind: "png" } })).toContain("which field carries");
    expect(upload({ fields: { title: "x", 'a"\r\nb': "x" } })).toContain("letters, digits");
    expect(upload({ fields: { title: "x", photo: "x" } })).toContain("cannot be one of the fields");
    expect(upload({ file: { field: "password", kind: "txt" } })).toContain(NEVER);
    expect(problem({ update: { ...photos.update!, type: "multipart" } })).toContain("Only the create");
    expect(problem({ update: photos.update }, attachments)).toContain("marker is in the file's name");
    expect(upload({ path: "/api/avatar" })).toContain(NEVER);
  });
  it("is the same bytes each time, with the marker in the file's name", () => {
    for (const kind of FILE_KINDS) {
      const send = { ...photos.create, fields: { title: "é" }, file: { field: "photo", kind } };
      const body = recipeBody(send, "none", MARK);
      expect(body).toBe(recipeBody(send, "none", MARK));
      expect(body).toContain(`filename="${MARK}.${kind}"`);
      expect(/^[\0-\xff]*$/.test(body)).toBe(true);
      expect(Buffer.from(body, "latin1").toString("utf8")).toContain("é");
      expect(body.endsWith(`--${recipeType(send).split("boundary=")[1]}--\r\n`)).toBe(true);
    }
    expect(holdsMarker(attachments, `/store/1-${MARK}.pdf`, MARK)).toBe(true);
    expect(holdsMarker(attachments, "/store/1-other.pdf", MARK)).toBe(false);
    // In a field the marker stands alone.
    expect(holdsMarker(photos, `x ${MARK}`, MARK)).toBe(false);
  });
});

describe("all three through the proxy", () => {
  const recipes = [sheets, clips, photos, attachments];
  it("find what is open, leave nothing behind, and report nothing on the fixed copy", async () => {
    const { input, app } = await setup(recipes, { maxWrites: 300 });
    const result = await testWrites(input);
    expect([...new Set(result.rows.filter((row) => row.outcome === "broken").map((row) => `${row.action} ${row.request} ${row.as ?? "visitor"}`))].sort()).toEqual([
      "delete DELETE /api/clips?id={id} bob",
      "delete DELETE /api/photos/{id} bob",
      "read GET /api/attachments/{id} bob",
      "read GET /api/clips?id={id} bob",
      "update PATCH /api/sheets/{id} bob",
    ]);
    expect(result.rows.filter((row) => row.outcome === "unclear" || row.outcome === "untested")).toEqual([]);
    expect(app.planted.strangerChanges).toBe(0);
    const fixed = await testWrites((await setup(recipes, { fixed: true, maxWrites: 300 })).input);
    expect(fixed.findings).toEqual([]);
    expect(fixed.rows.length).toBeGreaterThan(0);
  });
  it("are refused by the ledger when one byte differs", async () => {
    const { writer, origin, ledger } = await setup([photos, clips]);
    const body = recipeBody(photos.create, "title", MARK);
    const ask = { recipe: "photos", op: "create" as const, marker: MARK, as: "alice", method: "POST", url: `${origin}/api/photos`, headers: { "content-type": recipeType(photos.create) } };
    for (const other of [body.replace(".png", ".php"), `${body}x`, body.replace("IHDR", "IHDr")]) await expect(writer.write({ ...ask, body: other })).rejects.toThrow("not the ones that were confirmed");
    const made = await writer.write({ ...ask, body });
    expect(made.canary).toBeDefined();
    // It is written down as text that the database can keep.
    const saved = [...ledger.saved.values()].find((one) => one.op === "create");
    expect(saved?.excerpt).toContain(`${MARK}.png`);
    expect(saved?.excerpt).not.toContain("\0");
    const clip = await writer.write({ recipe: "clips", op: "create", marker: `qaphela-${"b".repeat(24)}`, as: "alice", method: "POST", url: `${origin}/api/clips`, headers: { "content-type": "application/json" }, body: JSON.stringify({ title: `qaphela-${"b".repeat(24)}` }) });
    for (const query of ["id=1", `id=${clip.canary}&id=1`, `id=${clip.canary}&x=1`]) await expect(writer.write({ recipe: "clips", op: "delete", marker: `qaphela-${"b".repeat(24)}`, as: "bob", method: "DELETE", url: `${origin}/api/clips?${query}`, headers: {} })).rejects.toThrow("not the one of a record");
  });
  it("carry a form token as a part of its own", async () => {
    const { input } = await setup([{ ...pagesWithToken, create: { ...pagesWithToken.create, type: "multipart", file: { field: "file", kind: "png" } }, update: null }]);
    const result = await testWrites(input);
    expect(result.rows.filter((row) => row.action === "delete" && row.as === "bob").map((row) => row.outcome)).toEqual(["broken"]);
  });
});
