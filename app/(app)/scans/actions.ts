"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import { dockerHealth } from "@/lib/docker/client";
import { getSendQueue, QUEUES, type ScanJob } from "@/lib/scan/queue";
import { createScan, requestCancel, ScanRequestError } from "@/lib/scan/run-scan";

const Id = z.uuid();

/** Start a scan of a registered target. Only a target id is accepted: a typed URL can never be scanned (Rule 1). */
export async function startScanAction(targetId: string): Promise<ActionResult<{ scanId: string }>> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const health = await dockerHealth();
    if (health.state === "down") return { ok: false, error: "Blocked: Docker engine not reachable. Start Docker Desktop, then try again." };
    const scanId = await createScan(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID });
    const queue = await getSendQueue();
    await queue.send(QUEUES.scan, { scanId } satisfies ScanJob);
    revalidatePath("/", "layout");
    return { ok: true, value: { scanId } };
  } catch (error) {
    if (error instanceof ScanRequestError) return { ok: false, error: error.message };
    return failure(error);
  }
}

export async function cancelScanAction(scanId: string): Promise<ActionResult> {
  try {
    if (!Id.safeParse(scanId).success) return { ok: false, error: "No such scan." };
    await requestCancel(getDb(), systemClock, { scanId, userId: LOCAL_USER_ID });
    revalidatePath("/scans");
    return { ok: true, value: undefined };
  } catch (error) {
    if (error instanceof ScanRequestError) return { ok: false, error: error.message };
    return failure(error);
  }
}
