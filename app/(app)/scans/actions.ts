"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { systemClock } from "@/lib/clock";
import type { ApprovalInput } from "@/lib/containment/approval-words";
import { dockerHealth } from "@/lib/docker/client";
import { getSendQueue, QUEUES, type ScanJob } from "@/lib/scan/queue";
import { createRetest } from "@/lib/scan/retest";
import { createScan, requestCancel, ScanRequestError } from "@/lib/scan/run-scan";

const Id = z.uuid();
const Digest = z.string().regex(/^[0-9a-f]{64}$/);
const Approval = z.object({ plan: Digest, fingerprint: Digest, noRealData: z.boolean(), approved: z.boolean(), uncontained: z.boolean().optional() });

/** Start a scan of a registered target. `approval`: the person's yes to the changes of this one scan. Only a target id is accepted: a typed URL can never be scanned (Rule 1). */
export async function startScanAction(targetId: string, approval?: ApprovalInput): Promise<ActionResult<{ scanId: string }>> {
  try {
    if (!Id.safeParse(targetId).success) return { ok: false, error: "No such target." };
    const given = Approval.optional().safeParse(approval);
    if (!given.success) return { ok: false, error: "The approval could not be read, so nothing was started." };
    const health = await dockerHealth();
    if (health.state === "down") return { ok: false, error: "Blocked: Docker engine not reachable. Start Docker Desktop, then try again." };
    const scanId = await createScan(getDb(), systemClock, { targetId, userId: LOCAL_USER_ID, ...(given.data ? { approval: given.data } : {}) });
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

/**
 * Run the checks of one finding again, without a whole scan. Only a finding id is accepted. The
 * retest goes to the same queue as a scan and is held to the same rules by the same worker.
 * `approval`: the person's yes to the changes of this one retest, for a step that changes the target.
 */
export async function retestFindingAction(findingId: string, approval?: ApprovalInput): Promise<ActionResult<{ scanId: string }>> {
  try {
    if (!Id.safeParse(findingId).success) return { ok: false, error: "No such finding." };
    const given = Approval.optional().safeParse(approval);
    if (!given.success) return { ok: false, error: "The approval could not be read, so nothing was started." };
    const health = await dockerHealth();
    if (health.state === "down") return { ok: false, error: "Blocked: Docker engine not reachable. Start Docker Desktop, then try again." };
    const scanId = await createRetest(getDb(), systemClock, { findingId, userId: LOCAL_USER_ID, ...(given.data ? { approval: given.data } : {}) });
    const queue = await getSendQueue();
    await queue.send(QUEUES.scan, { scanId } satisfies ScanJob);
    revalidatePath("/", "layout");
    return { ok: true, value: { scanId } };
  } catch (error) {
    if (error instanceof ScanRequestError) return { ok: false, error: error.message };
    return failure(error);
  }
}
