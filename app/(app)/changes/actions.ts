"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import { dockerHealth } from "@/lib/docker/client";
import { type ChangeCheckJob, getSendQueue, QUEUES } from "@/lib/scan/queue";
import { noteCheck, reportSettled, requestChangeCheck } from "@/lib/writes/changes";

const Report = z.object({ id: z.uuid(), note: z.string().max(5000) });

/** A person says that a change is settled. It is kept as their word, and not as a check. */
export async function reportSettledAction(input: z.input<typeof Report>): Promise<ActionResult> {
  try {
    const parsed = Report.safeParse(input);
    if (!parsed.success) return { ok: false, error: "The request could not be read." };
    const done = await reportSettled(getDb(), systemClock, { ...parsed.data, userId: LOCAL_USER_ID });
    if (done.ok) revalidatePath("/", "layout");
    return done;
  } catch (error) {
    return failure(error);
  }
}

/** Ask the worker to read the record once more. Nothing is changed or deleted. */
export async function checkChangeAction(id: string): Promise<ActionResult> {
  try {
    if (!z.uuid().safeParse(id).success) return { ok: false, error: "No such change." };
    const health = await dockerHealth();
    if (health.state === "down") return { ok: false, error: "Blocked: Docker engine not reachable. Start Docker Desktop, then try again." };
    const db = getDb();
    if (!(await requestChangeCheck(db, systemClock, id))) return { ok: false, error: "This cannot be looked at now. It may be settled, or a look is already under way." };
    try {
      const queue = await getSendQueue();
      await queue.send(QUEUES.changeCheck, { changeId: id } satisfies ChangeCheckJob);
    } catch (error) {
      await noteCheck(db, systemClock, id, "The look could not be started.");
      throw error;
    }
    revalidatePath("/", "layout");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
