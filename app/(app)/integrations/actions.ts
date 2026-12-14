"use server";

import { revalidatePath } from "next/cache";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { dockerHealth, pullImage } from "@/lib/docker/client";
import { IMAGES, type ImageKey } from "@/lib/docker/images";
import { getSendQueue, QUEUES, type SelfTestJob } from "@/lib/scan/queue";
import { createSelfTest } from "@/lib/scan/selftest";

export type ActionResult<T = undefined> = { ok: true; value: T } | { ok: false; error: string };

const message = (error: unknown) => (error instanceof Error ? error.message : String(error));

/** Queue a self-test. The worker process runs it; this only records it and puts it on the queue. */
export async function startSelfTestAction(): Promise<ActionResult<{ scanId: string }>> {
  try {
    const health = await dockerHealth();
    if (health.state === "down") {
      return { ok: false, error: "Docker engine not reachable. Start Docker Desktop, then try again." };
    }
    const scanId = await createSelfTest(getDb(), systemClock, LOCAL_USER_ID);
    const queue = await getSendQueue();
    await queue.send(QUEUES.selftest, { scanId } satisfies SelfTestJob);
    revalidatePath("/integrations");
    return { ok: true, value: { scanId } };
  } catch (error) {
    return { ok: false, error: message(error) };
  }
}

/** Pull one pinned image by digest. The key is checked against the pinned set: nothing else can be pulled. */
export async function pullImageAction(key: string): Promise<ActionResult> {
  if (!Object.hasOwn(IMAGES, key)) return { ok: false, error: "Unknown image." };
  const image = IMAGES[key as ImageKey];
  try {
    await pullImage(key as ImageKey);
    await logAction(getDb(), systemClock, {
      action: "image.pulled",
      subjectType: "image",
      subjectId: image.ref,
      userId: LOCAL_USER_ID,
    });
    revalidatePath("/integrations");
    return { ok: true, value: undefined };
  } catch (error) {
    return { ok: false, error: message(error) };
  }
}
