import type { FieldValue, IdBody, RecipeSend, WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/** A recipe as the confirm dialog holds it, and back. Pure and free of Node: the browser uses it too. */

/** A further read by POST. `idField` is empty for a list or a search. */
export interface LookupInput {
  path: string;
  fields: string;
  idField: string;
}

export interface RecipeInput {
  name: string;
  /** "yes": nobody but its owner may read such a record. */
  ownerOnly: string;
  type: string;
  createPath: string;
  createFields: string;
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
  lookups: LookupInput[];
}

/** The record is named in the body when the address does not hold its id. */
export const namedInBody = (path: string) => !path.includes("{id}");

export const RECIPE_CONFIRMATION =
  "I have checked these requests. They create, change and delete only the record they make. They do not write to a person, pay for anything, or change an account, a role or a password.";

export const NONE = "none";

export function inputOf(recipe: WriteRecipe): RecipeInput {
  const fields = (send: Pick<RecipeSend, "fields"> | null | undefined) => (send ? JSON.stringify(send.fields, null, 2) : "");
  return {
    name: recipe.name,
    ownerOnly: recipe.ownerOnly ? "yes" : "no",
    type: recipe.create.type,
    createPath: recipe.create.path,
    createFields: fields(recipe.create),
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
    lookups: (recipe.lookups ?? []).map((one) => ({ path: one.path, fields: fields(one), idField: one.idField ?? "" })),
  };
}

export const fieldsOf = (text: string): Record<string, FieldValue> | null => {
  try {
    const value: unknown = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? (value as Record<string, FieldValue>) : null;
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
  const type = input.type === "form" ? "form" : "json";
  const body = (name: string, text: string, idField: string): IdBody => {
    const fields = fieldsOf(text);
    if (!fields) errors[name] = 'Enter one JSON object that names the record, for example {"id": "x"}.';
    return { type, fields: fields ?? {}, idField: idField.trim() };
  };
  const post = input.readMethod === "POST" ? body("readFields", input.readFields, input.readIdField) : null;
  const removeBody = input.removeMethod !== NONE && namedInBody(input.removePath) ? body("removeFields", input.removeFields, input.removeIdField) : null;
  const ownerOnly = input.ownerOnly === "yes";
  // Such a read says nothing when others may read the record as well.
  const lookups = (ownerOnly ? input.lookups : []).map((one, n) => ({ path: one.path.trim(), ...body(`lookups.${n}`, one.fields, one.idField), idField: one.idField.trim() || null }));
  if (Object.keys(errors).length > 0 || !create) return { ok: false, fieldErrors: errors };
  return {
    ok: true,
    recipe: {
      id,
      name: input.name.trim(),
      create: { method: "POST", path: input.createPath.trim(), type, fields: create },
      idFrom: input.idPlace === "location" ? { place: "location" } : { place: "json", field: input.idField.trim() },
      markerField: input.markerField.trim(),
      read: { path: input.readPath.trim(), field: input.readField.trim(), ...(post ? { post } : {}) },
      update: update ? { method: input.updateMethod, path: input.updatePath.trim(), type, fields: update, ...(namedInBody(input.updatePath) ? { idField: input.updateIdField.trim() } : {}) } : null,
      remove: input.removeMethod === NONE ? null : { method: input.removeMethod, path: input.removePath.trim(), ...(removeBody ? { body: removeBody } : {}) },
      ...(ownerOnly ? { ownerOnly } : {}),
      ...(lookups.length > 0 ? { lookups } : {}),
    },
  };
}
