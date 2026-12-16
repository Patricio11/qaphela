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
];

/** What the vulnerable copy lets through, as "action request as". Nothing else may be reported on it, and nothing at all on the fixed copy. */
export const PLANTED_WRITES = [
  "delete DELETE /api/tasks/{id} bob",
  "delete POST /api/files/delete bob",
  "read POST /api/files/get bob",
  "read POST /api/files/search bob",
  "update PATCH /api/drafts/{id} bob",
  "update PATCH /api/drafts/{id} visitor",
  "update PATCH /api/events/{id} bob",
  "update PATCH /api/notes/{id} bob",
].sort();
