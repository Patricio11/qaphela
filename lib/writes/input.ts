import type { FieldValue, RecipeSend, WriteRecipe } from "@/scanner-images/egress-proxy/recipes";

/** A recipe as the confirm dialog holds it, and back. Pure and free of Node: the browser uses it too. */

export interface RecipeInput {
  name: string;
  type: string;
  createPath: string;
  createFields: string;
  idPlace: string;
  idField: string;
  markerField: string;
  readPath: string;
  readField: string;
  updateMethod: string;
  updatePath: string;
  updateFields: string;
  removeMethod: string;
  removePath: string;
}

export const RECIPE_CONFIRMATION =
  "I have checked these requests. They create, change and delete only the record they make. They do not write to a person, pay for anything, or change an account, a role or a password.";

export const NONE = "none";

export function inputOf(recipe: WriteRecipe): RecipeInput {
  const fields = (send: RecipeSend | null) => (send ? JSON.stringify(send.fields, null, 2) : "");
  return {
    name: recipe.name,
    type: recipe.create.type,
    createPath: recipe.create.path,
    createFields: fields(recipe.create),
    idPlace: recipe.idFrom.place,
    idField: recipe.idFrom.place === "json" ? recipe.idFrom.field : "",
    markerField: recipe.markerField,
    readPath: recipe.read.path,
    readField: recipe.read.field,
    updateMethod: recipe.update?.method ?? NONE,
    updatePath: recipe.update?.path ?? recipe.read.path,
    updateFields: fields(recipe.update),
    removeMethod: recipe.remove?.method ?? NONE,
    removePath: recipe.remove?.path ?? recipe.read.path,
  };
}

const fieldsOf = (text: string): Record<string, FieldValue> | null => {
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
  if (Object.keys(errors).length > 0 || !create) return { ok: false, fieldErrors: errors };
  const type = input.type === "form" ? "form" : "json";
  return {
    ok: true,
    recipe: {
      id,
      name: input.name.trim(),
      create: { method: "POST", path: input.createPath.trim(), type, fields: create },
      idFrom: input.idPlace === "location" ? { place: "location" } : { place: "json", field: input.idField.trim() },
      markerField: input.markerField.trim(),
      read: { path: input.readPath.trim(), field: input.readField.trim() },
      update: update ? { method: input.updateMethod, path: input.updatePath.trim(), type, fields: update } : null,
      remove: input.removeMethod === NONE ? null : { method: input.removeMethod, path: input.removePath.trim() },
    },
  };
}
