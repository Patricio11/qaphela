"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import { allowPlace, removeAllowance } from "@/lib/scan/allowances";

const Allow = z.object({ scanId: z.uuid(), place: z.string().min(1).max(2000), reason: z.string().max(5000) });

/** Let scans open what the source reader refuses. What it changes is taken from the scan, not from the browser. */
export async function allowPlaceAction(input: z.input<typeof Allow>): Promise<ActionResult> {
  try {
    const parsed = Allow.safeParse(input);
    if (!parsed.success) return { ok: false, error: "The request could not be read." };
    const done = await allowPlace(getDb(), systemClock, { ...parsed.data, userId: LOCAL_USER_ID });
    if (!done.ok) return done;
    revalidatePath(`/scans/${parsed.data.scanId}`);
    revalidatePath(`/targets/${done.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}

export async function removeAllowanceAction(id: string): Promise<ActionResult> {
  try {
    if (!z.uuid().safeParse(id).success) return { ok: false, error: "The request could not be read." };
    const done = await removeAllowance(getDb(), systemClock, { id, userId: LOCAL_USER_ID });
    if (!done.ok) return done;
    revalidatePath(`/targets/${done.targetId}`);
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
