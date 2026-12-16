import type { WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/** The recipes of the known-answer app (write-app.mjs), as a person would confirm them. */

const byPath = (id: string, over: Partial<WriteRecipe> = {}, root = "/api"): WriteRecipe => ({
  id,
  name: id,
  create: { method: "POST", path: `${root}/${id}`, type: "json", fields: { title: "x" } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: `${root}/${id}/{id}`, field: "title" },
  update: { method: "PATCH", path: `${root}/${id}/{id}`, type: "json", fields: { title: "x" } },
  remove: { method: "DELETE", path: `${root}/${id}/{id}` },
  ownerOnly: true,
  ...over,
});

const id = { type: "json" as const, fields: { fileId: "x" }, idField: "fileId" };
export const files: WriteRecipe = {
  id: "files",
  name: "files",
  create: { method: "POST", path: "/api/files/create", type: "json", fields: { title: "x" } },
  idFrom: { place: "json", field: "file.id" },
  markerField: "title",
  read: { path: "/api/files/get", field: "title", post: id },
  update: { method: "POST", path: "/api/files/update", type: "json", fields: { fileId: "x", title: "x" }, idField: "fileId" },
  remove: { method: "POST", path: "/api/files/delete", body: id },
  ownerOnly: true,
  lookups: [{ path: "/api/files/search", type: "json", fields: { text: "" }, idField: null }],
};

/** Verbs in the address, and the id in the body. */
const memo = { type: "json" as const, fields: { memoId: "x" }, idField: "memoId" };
export const memos: WriteRecipe = {
  id: "memos",
  name: "memos",
  create: { method: "POST", path: "/api/createMemo", type: "json", fields: { title: "x" } },
  idFrom: { place: "json", field: "id" },
  markerField: "title",
  read: { path: "/api/getMemo", field: "title", post: memo },
  update: { method: "POST", path: "/api/updateMemo", type: "json", fields: { memoId: "x", title: "x" }, idField: "memoId" },
  remove: { method: "POST", path: "/api/deleteMemo", body: memo },
  ownerOnly: true,
};

export const sketches: WriteRecipe = {
  id: "sketches",
  name: "sketches",
  create: { method: "POST", path: "/graphql", type: "graphql", query: "mutation Make($input: SketchInput!) { createSketch(input: $input) { id } }", fields: { "input.title": "x" } },
  idFrom: { place: "json", field: "data.createSketch.id" },
  markerField: "input.title",
  read: { path: "/graphql", field: "data.sketch.title", post: { type: "graphql", query: "query ($id: ID!) { sketch(id: $id) { id title } }", fields: { id: "x" }, idField: "id" } },
  update: { method: "POST", path: "/graphql", type: "graphql", query: "mutation ($id: ID!, $input: SketchInput!) { updateSketch(id: $id, input: $input) { id } }", fields: { id: "x", "input.title": "x" }, idField: "id" },
  remove: { method: "POST", path: "/graphql", body: { type: "graphql", query: "mutation ($id: ID!) { deleteSketch(id: $id) { id } }", fields: { id: "x" }, idField: "id" } },
  ownerOnly: true,
};

/** The same pages, with the token that the form needs. */
export const pagesWithToken: WriteRecipe = { ...byPath("pages", {}, ""), id: "pages-token", name: "pages with token", formToken: { page: "/pages-form", from: { place: "input", name: "csrf" }, to: { place: "field", name: "csrf" } } };

export const KNOWN_RECIPES: WriteRecipe[] = [
  byPath("notes"),
  byPath("tasks"),
  byPath("drafts"),
  byPath("events"),
  byPath("labels"),
  // Everybody may read a board, and the recipe says so.
  byPath("boards", { ownerOnly: false }),
  // The form token is missing from the recipe, as it would be in life.
  byPath("pages", {}, ""),
  files,
  memos,
  sketches,
  pagesWithToken,
];

/** What the vulnerable copy lets through, as "action request as". Nothing else may be reported on it, and nothing at all on the fixed copy. */
export const PLANTED_WRITES = [
  "delete DELETE /api/tasks/{id} bob",
  "delete POST /api/files/delete bob",
  "delete DELETE /pages/{id} bob",
  "delete POST /graphql deleteSketch bob",
  "read POST /graphql sketch bob",
  "update POST /api/updateMemo bob",
  "read POST /api/files/get bob",
  "read POST /api/files/search bob",
  "update PATCH /api/drafts/{id} bob",
  "update PATCH /api/drafts/{id} visitor",
  "update PATCH /api/events/{id} bob",
  "update PATCH /api/notes/{id} bob",
].sort();
