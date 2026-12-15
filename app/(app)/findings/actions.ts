"use server";

import { eq } from "drizzle-orm";
import { revalidatePath } from "next/cache";
import { z } from "zod";
import { getDb } from "@/db/client";
import { findings, findingStatusHistory } from "@/db/schema";
import { LOCAL_USER_ID } from "@/db/seed";
import { type ActionResult, failure } from "@/lib/action-result";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { FINDING_STATUSES } from "@/lib/engine/types";
import { NOTE_REQUIRED, STATUS_WORD } from "@/lib/findings/view";

const Input = z.object({ id: z.uuid(), status: z.enum(FINDING_STATUSES), note: z.string().max(2000) });

/**
 * A person changes a finding's status. The change is a history row, never an overwrite, and it is
 * audited (Rules 6 and 10). Marking a finding false positive or accepted hides it from the open
 * counts, so those two need the reason written down.
 */
export async function setFindingStatusAction(input: { id: string; status: string; note: string }): Promise<ActionResult> {
  try {
    const parsed = Input.safeParse(input);
    if (!parsed.success) return { ok: false, error: "Choose a status. Keep the note under 2000 characters." };
    const { id, status } = parsed.data;
    const note = parsed.data.note.trim();
    if (NOTE_REQUIRED.includes(status) && note.length === 0) {
      return { ok: false, error: "Check the marked fields.", fieldErrors: { note: `Say why this is ${STATUS_WORD[status].toLowerCase()}. The note is kept with the finding.` } };
    }
    const db = getDb();
    const now = systemClock.now();
    const [finding] = await db.select({ id: findings.id, status: findings.status, projectId: findings.projectId }).from(findings).where(eq(findings.id, id)).limit(1);
    if (!finding) return { ok: false, error: "No such finding." };
    if (finding.status === status) return { ok: false, error: `This finding is already ${STATUS_WORD[status].toLowerCase()}.` };

    await db.transaction(async (tx) => {
      await tx.update(findings).set({ status, updatedAt: now }).where(eq(findings.id, id));
      await tx.insert(findingStatusHistory).values({ projectId: finding.projectId, findingId: id, fromStatus: finding.status, toStatus: status, note: note || null, userId: LOCAL_USER_ID, at: now });
    });
    await logAction(db, systemClock, {
      action: "finding.status_changed",
      subjectType: "finding",
      subjectId: id,
      projectId: finding.projectId,
      userId: LOCAL_USER_ID,
      detail: { from: finding.status, to: status, note: note || null },
    });
    revalidatePath("/", "layout");
    return { ok: true, value: undefined };
  } catch (error) {
    return failure(error);
  }
}
