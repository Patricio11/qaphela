"use server";

import { revalidatePath } from "next/cache";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import { setOwnershipRequired } from "@/lib/ownership/check";

/** The platform admin turns the proof of ownership on or off for every target. Audited with the old and the new value. */
export async function setOwnershipRequiredAction(on: boolean): Promise<ActionResult> {
  try {
    if (typeof on !== "boolean") return { ok: false, error: "Choose on or off." };
    await setOwnershipRequired(getDb(), systemClock, { on, userId: LOCAL_USER_ID });
    revalidatePath("/settings");
    revalidatePath("/targets", "layout");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
