import type { Fields, FileKind, FormToken, IdBody, RecipeSend, SendType, WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/** A recipe as the confirm dialog holds it, and back. Pure and free of Node: the browser uses it too. */

/** A further read by POST. `idField` is empty for a list or a search. */
export interface LookupInput {
  path: string;
  fields: string;
  idField: string;
  query: string;
}

export interface RecipeInput {
  name: string;
  /** "yes": nobody but its owner may read such a record. */
  ownerOnly: string;
  type: string;
  /** For a create with a file: how the other requests send their fields, the file's field, and its kind. */
  otherType: string;
  fileField: string;
  fileKind: string;
  createPath: string;
  createFields: string;
  /** The documents, when the fields are sent with GraphQL. Every request then goes to `createPath`. */
  createQuery: string;
  readQuery: string;
  updateQuery: string;
  removeQuery: string;
  /** "no", or where a page holds the form token. */
  tokenFrom: string;
  tokenPage: string;
  tokenName: string;
  tokenTo: string;
  tokenAs: string;
  idPlace: string;
  idField: string;
  markerField: string;
  readMethod: string;
  readPath: string;
  readFields: string;
  readIdField: string;
  readField: string;
  updateMethod: string;
  updatePath: string;
  updateFields: string;
  updateIdField: string;
  removeMethod: string;
  removePath: string;
  removeFields: string;
  removeIdField: string;
  /** "no", "read": the address where the record is read is a page, or "page": another address, in `viewPath`. */
  view: string;
  viewPath: string;
  lookups: LookupInput[];
}

/** The record is named in the body when the address does not hold its id. */
export const namedInBody = (path: string) => !path.includes("{id}");

export const RECIPE_CONFIRMATION =
  "I have checked these requests. They create, change and delete only the record they make. They do not write to a person, pay for anything, or change an account, a role or a password.";

export const NONE = "none";
export const NO_TOKEN = "no";
export const NO_VIEW = "no";

export function inputOf(recipe: WriteRecipe): RecipeInput {
  const fields = (send: Pick<RecipeSend, "fields"> | null | undefined) => (send ? JSON.stringify(send.fields, null, 2) : "");
  return {
    name: recipe.name,
    ownerOnly: recipe.ownerOnly ? "yes" : "no",
    type: recipe.create.type,
    otherType: [recipe.read.post, recipe.update, recipe.remove?.body, ...(recipe.lookups ?? [])].find((one) => one)?.type === "form" ? "form" : "json",
    fileField: recipe.create.file?.field ?? "",
    fileKind: recipe.create.file?.kind ?? "txt",
    createPath: recipe.create.path,
    createFields: fields(recipe.create),
    createQuery: recipe.create.query ?? "",
    readQuery: recipe.read.post?.query ?? "",
    updateQuery: recipe.update?.query ?? "",
    removeQuery: recipe.remove?.body?.query ?? "",
    tokenFrom: recipe.formToken?.from.place ?? NO_TOKEN,
    tokenPage: recipe.formToken?.page ?? "",
    tokenName: recipe.formToken?.from.name ?? "",
    tokenTo: recipe.formToken?.to.place ?? "field",
    tokenAs: recipe.formToken?.to.name ?? "",
    idPlace: recipe.idFrom.place,
    idField: recipe.idFrom.place === "json" ? recipe.idFrom.field : "",
    markerField: recipe.markerField,
    readMethod: recipe.read.post ? "POST" : "GET",
    readPath: recipe.read.path,
    readFields: fields(recipe.read.post),
    readIdField: recipe.read.post?.idField ?? "",
    readField: recipe.read.field,
    updateMethod: recipe.update?.method ?? NONE,
    updatePath: recipe.update?.path ?? recipe.read.path,
    updateFields: fields(recipe.update),
    updateIdField: recipe.update?.idField ?? "",
    removeMethod: recipe.remove?.method ?? NONE,
    removePath: recipe.remove?.path ?? recipe.read.path,
    removeFields: fields(recipe.remove?.body),
    removeIdField: recipe.remove?.body?.idField ?? "",
    view: recipe.view ? (recipe.view.path === undefined ? "read" : "page") : NO_VIEW,
    viewPath: recipe.view?.path ?? "",
    lookups: (recipe.lookups ?? []).map((one) => ({ path: one.path, fields: fields(one), idField: one.idField ?? "", query: one.query ?? "" })),
  };
}

export const fieldsOf = (text: string): Fields | null => {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Fields) : null;
  } catch {
    return null;
  }
};

/** The recipe a person wrote, with its method words taken literally. Whether it is allowed is for `recipeProblemOn`. */
export function recipeOf(id: string, input: RecipeInput): { ok: true; recipe: WriteRecipe } | { ok: false; fieldErrors: Record<string, string> } {
  const errors: Record<string, string> = {};
  const wrong = 'Enter one JSON object, for example {"title": "x"}.';
  const create = fieldsOf(input.createFields);
  if (!create) errors.createFields = wrong;
  const changes = input.updateMethod !== NONE;
  const update = changes ? fieldsOf(input.updateFields) : null;
  if (changes && !update) errors.updateFields = wrong;
  const createType: SendType = input.type === "form" || input.type === "graphql" || input.type === "multipart" ? input.type : "json";
  const type: SendType = createType === "multipart" ? (input.otherType === "form" ? "form" : "json") : createType;
  const file = createType === "multipart" && input.fileField.trim() !== "" ? { file: { field: input.fileField.trim(), kind: input.fileKind as FileKind } } : {};
  const graphql = type === "graphql";
  const document = (query: string) => (graphql ? { query: query.trim() } : {});
  const at = (path: string) => (graphql ? input.createPath : path).trim();
  const body = (name: string, text: string, idField: string, query: string): IdBody => {
    const fields = fieldsOf(text);
    if (!fields) errors[name] = 'Enter one JSON object that names the record, for example {"id": "x"}.';
    return { type, ...document(query), fields: fields ?? {}, idField: idField.trim() };
  };
  const post = graphql || input.readMethod === "POST" ? body("readFields", input.readFields, input.readIdField, input.readQuery) : null;
  const removeBody = input.removeMethod !== NONE && (graphql || namedInBody(input.removePath)) ? body("removeFields", input.removeFields, input.removeIdField, input.removeQuery) : null;
  const ownerOnly = input.ownerOnly === "yes";
  // Such a read says nothing when others may read the record as well.
  const lookups = (ownerOnly ? input.lookups : []).map((one, n) => ({ path: at(one.path), ...body(`lookups.${n}`, one.fields, one.idField, one.query), idField: one.idField.trim() || null }));
  if (Object.keys(errors).length > 0 || !create) return { ok: false, fieldErrors: errors };
  const formToken: FormToken | null =
    input.tokenFrom === NO_TOKEN
      ? null
      : { page: input.tokenPage.trim(), from: { place: input.tokenFrom as FormToken["from"]["place"], name: input.tokenName.trim() }, to: { place: input.tokenTo === "header" ? "header" : "field", name: input.tokenAs.trim() } };
  return {
    ok: true,
    recipe: {
      id,
      name: input.name.trim(),
      create: { method: "POST", path: input.createPath.trim(), type: createType, ...document(input.createQuery), fields: create, ...file },
      idFrom: input.idPlace === "location" ? { place: "location" } : { place: "json", field: input.idField.trim() },
      markerField: input.markerField.trim(),
      read: { path: at(input.readPath), field: input.readField.trim(), ...(post ? { post } : {}) },
      update: update ? { method: graphql ? "POST" : input.updateMethod, path: at(input.updatePath), type, ...document(input.updateQuery), fields: update, ...(graphql || namedInBody(input.updatePath) ? { idField: input.updateIdField.trim() } : {}) } : null,
      remove: input.removeMethod === NONE ? null : { method: graphql ? "POST" : input.removeMethod, path: at(input.removePath), ...(removeBody ? { body: removeBody } : {}) },
      ...(ownerOnly ? { ownerOnly } : {}),
      ...(lookups.length > 0 ? { lookups } : {}),
      ...(formToken ? { formToken } : {}),
      ...(input.view === "page" ? { view: { path: input.viewPath.trim() } } : input.view === "read" ? { view: {} } : {}),
    },
  };
}
