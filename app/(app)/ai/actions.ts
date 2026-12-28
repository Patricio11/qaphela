"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { explainFinding, markAiRead, removeAiNote } from "@/lib/ai/explain";
import { reviewTarget, setGroup } from "@/lib/ai/review";
import { aiModel, removeAiKey, saveAi, setAiEnabled } from "@/lib/ai/settings";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";

/**
 * What a person does with the AI layer (ROADMAP.md, Phase 7). Every action is audited by the function
 * it calls. The key goes in and never comes back: no action returns it, and no page is handed it.
 */

const Save = z.object({ provider: z.string().max(40), model: z.string().max(80), key: z.string().max(400).optional() });

export async function saveAiAction(input: { provider: string; model: string; key?: string }): Promise<ActionResult> {
  try {
    const parsed = Save.safeParse(input);
    if (!parsed.success) return { ok: false, error: "Pick a provider and a model, and enter the key." };
    const result = await saveAi(getDb(), systemClock, { ...parsed.data, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath("/integrations");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

export async function setAiEnabledAction(on: boolean): Promise<ActionResult> {
  try {
    if (typeof on !== "boolean") return { ok: false, error: "Choose on or off." };
    const result = await setAiEnabled(getDb(), systemClock, { on, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath("/integrations");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

export async function removeAiKeyAction(): Promise<ActionResult> {
  try {
    await removeAiKey(getDb(), systemClock, { userId: LOCAL_USER_ID });
    revalidatePath("/integrations");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** One small real request with the saved key, whether the layer is on or off. It sends nothing of a target. */
export async function testAiAction(): Promise<ActionResult<{ ok: boolean; note: string }>> {
  try {
    const db = getDb();
    const model = await aiModel(db, { needOn: false });
    if (!model) return { ok: false, error: "Save a key first." };
    const found = await model.test();
    await logAction(db, systemClock, { action: "ai.tested", subjectType: "platform", userId: LOCAL_USER_ID, detail: { provider: model.provider, model: model.model, ok: found.ok } });
    return { ok: true, value: found };
  } catch (error) {
    return failure(error);
  }
}

const Id = z.uuid();

async function onFinding(id: string, run: (findingId: string) => Promise<{ ok: true } | { ok: false; error: string }>): Promise<ActionResult> {
  try {
    if (!Id.safeParse(id).success) return { ok: false, error: "No such finding." };
    const result = await run(id);
    if (!result.ok) return result;
    revalidatePath(`/findings/${id}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** A person asks the model about one finding. Nothing is sent to the provider before this. */
export async function explainFindingAction(id: string): Promise<ActionResult> {
  return onFinding(id, (findingId) => explainFinding(getDb(), systemClock, { findingId, userId: LOCAL_USER_ID }));
}

export async function markAiReadAction(id: string): Promise<ActionResult> {
  return onFinding(id, (findingId) => markAiRead(getDb(), systemClock, { findingId, userId: LOCAL_USER_ID }));
}

export async function removeAiNoteAction(id: string): Promise<ActionResult> {
  return onFinding(id, (findingId) => removeAiNote(getDb(), systemClock, { findingId, userId: LOCAL_USER_ID }));
}

/** A person asks the model what to look at first on one target. */
export async function reviewTargetAction(targetId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const result = await reviewTarget(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath(`/targets/${targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

/** A person shows a proposed group as one, or takes it apart. */
export async function setGroupAction(targetId: string, index: number, on: boolean): Promise<ActionResult> {
  try {
    if (!Id.safeParse(targetId).success || !Number.isInteger(index) || index < 0 || index > 200 || typeof on !== "boolean") return { ok: false, error: "No such proposal." };
    const result = await setGroup(getDb(), systemClock, { targetId, index, on, userId: LOCAL_USER_ID });
    if (!result.ok) return result;
    revalidatePath(`/targets/${targetId}`);
    revalidatePath("/findings");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
