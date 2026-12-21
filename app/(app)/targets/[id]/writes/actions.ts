"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import { MAX_SPEC_BYTES } from "@/lib/writes/limits";
import { confirmPayment, removePayment } from "@/lib/writes/payment";
import { fromOpenApi, SpecError } from "@/lib/writes/proposals";
import { confirmRecovery, removeRecovery } from "@/lib/writes/recovery";
import { confirmRecipe, propose, proposeFromTraffic, removeRecipe } from "@/lib/writes/store";
import { MOST_LOOKUPS } from "@/scanner-images/egress-proxy/recipes";

const Id = z.uuid();
const Text = z.string().max(20_000);
const Input = z.object({
  name: Text,
  ownerOnly: Text,
  type: Text,
  otherType: Text,
  fileField: Text,
  fileKind: Text,
  createPath: Text,
  createFields: Text,
  createQuery: Text,
  readQuery: Text,
  updateQuery: Text,
  removeQuery: Text,
  tokenFrom: Text,
  tokenPage: Text,
  tokenName: Text,
  tokenTo: Text,
  tokenAs: Text,
  idPlace: Text,
  idField: Text,
  markerField: Text,
  readMethod: Text,
  readPath: Text,
  readFields: Text,
  readIdField: Text,
  readField: Text,
  updateMethod: Text,
  updatePath: Text,
  updateFields: Text,
  updateIdField: Text,
  removeMethod: Text,
  removePath: Text,
  removeFields: Text,
  removeIdField: Text,
  view: Text,
  viewPath: Text,
  lookups: z.array(z.object({ path: Text, fields: Text, idField: Text, query: Text })).max(MOST_LOOKUPS),
});
const Recovery = z.object({
  email: Text,
  second: Text,
  lifetimeMinutes: Text,
  wrongCodes: Text,
  mailbox: Text,
  identityId: Text,
  requestPath: Text,
  requestType: Text,
  requestFields: Text,
  resetPath: Text,
  resetType: Text,
  resetFields: Text,
  tokenPlace: Text,
  tokenName: Text,
});

const Payment = z.object({
  provider: Text,
  card: Text,
  ownerId: Text,
  otherId: Text,
  currency: Text,
  orderPath: Text,
  orderType: Text,
  orderFields: Text,
  orderIdField: Text,
  amountField: Text,
  currencyField: Text,
  payPath: Text,
  payUrlField: Text,
  readPath: Text,
  statusField: Text,
  paidValue: Text,
  webhookPath: Text,
  returnPath: Text,
  walletPath: Text,
  walletField: Text,
  topupPath: Text,
  topupType: Text,
  topupFields: Text,
  topupIdField: Text,
  voucherIssuePath: Text,
  voucherCodeField: Text,
  voucherRedeemPath: Text,
  voucherRedeemType: Text,
  voucherRedeemFields: Text,
  refundPath: Text,
  cancelPath: Text,
});
/** Entered apart from the settings, sent once, and never sent back. Both empty: keep the saved ones. */
const Secrets = z.object({ webhookSecret: z.string().max(1000), controlToken: z.string().max(1000) });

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

export async function confirmRecoveryAction(targetId: string, input: z.input<typeof Recovery>, confirmed: boolean): Promise<ActionResult> {
  try {
    const parsed = Recovery.safeParse(input);
    if (!Id.safeParse(targetId).success || !parsed.success) return { ok: false, error: "The settings could not be read." };
    const result = await confirmRecovery(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID }, parsed.data, confirmed === true);
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return failure(error);
  }
}

/** Nothing of the secrets is in the answer, also when something is wrong with them: only which field, and why. */
export async function confirmPaymentAction(targetId: string, input: z.input<typeof Payment>, secrets: z.input<typeof Secrets>, confirmed: boolean): Promise<ActionResult> {
  try {
    const [parsed, given] = [Payment.safeParse(input), Secrets.safeParse(secrets)];
    if (!Id.safeParse(targetId).success || !parsed.success || !given.success) return { ok: false, error: "The settings could not be read." };
    const result = await confirmPayment(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID }, parsed.data, given.data, confirmed === true);
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return failure(error);
  }
}

export async function removePaymentAction(targetId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const result = await removePayment(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID });
    revalidatePath(`/targets/${targetId}/writes`);
    return result;
  } catch (error) {
    return failure(error);
  }
}

export async function removeRecoveryAction(targetId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const result = await removeRecovery(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID });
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
