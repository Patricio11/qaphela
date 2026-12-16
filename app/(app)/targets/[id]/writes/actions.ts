"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import { MAX_SPEC_BYTES } from "@/lib/writes/limits";
import { fromOpenApi, SpecError } from "@/lib/writes/proposals";
import { confirmRecipe, propose, proposeFromTraffic, removeRecipe } from "@/lib/writes/store";

const Id = z.uuid();
const Text = z.string().max(20_000);
const Input = z.object({
  name: Text,
  type: Text,
  createPath: Text,
  createFields: Text,
  idPlace: Text,
  idField: Text,
  markerField: Text,
  readPath: Text,
  readField: Text,
  updateMethod: Text,
  updatePath: Text,
  updateFields: Text,
  removeMethod: Text,
  removePath: Text,
});

type Proposed = ActionResult<{ added: number; known: number }>;

/** Look through the imported requests for ones that make a record. Nothing is sent. */
export async function findRecipesAction(targetId: string): Promise<Proposed> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const result = await proposeFromTraffic(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID });
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return failure(error);
  }
}

/** Read an OpenAPI file. The file itself is not kept. */
export async function uploadSpecAction(targetId: string, data: FormData): Promise<Proposed> {
  try {
    const file = data.get("file");
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    if (!(file instanceof File) || file.size === 0) return { ok: false, error: "Choose a file first." };
    if (file.size > MAX_SPEC_BYTES) return { ok: false, error: `The file is larger than ${MAX_SPEC_BYTES / 1024 / 1024} MB.` };
    const result = await propose(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID }, "openapi", fromOpenApi(await file.text()));
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return { ok: false, error: error instanceof SpecError ? error.message : "The file was not read." };
  }
}

export async function confirmRecipeAction(targetId: string, recipeId: string, input: z.input<typeof Input>, confirmed: boolean): Promise<ActionResult> {
  try {
    const parsed = Input.safeParse(input);
    if (!Id.safeParse(targetId).success || !Id.safeParse(recipeId).success || !parsed.success) return { ok: false, error: "The recipe could not be read." };
    const result = await confirmRecipe(getDb(), systemClock, { targetId, recipeId, userId: LOCAL_USER_ID }, parsed.data, confirmed === true);
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return failure(error);
  }
}

export async function removeRecipeAction(targetId: string, recipeId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success || !Id.safeParse(recipeId).success) return { ok: false, error: "No such recipe." };
    const result = await removeRecipe(getDb(), systemClock, { targetId, recipeId, userId: LOCAL_USER_ID });
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return failure(error);
  }
}
