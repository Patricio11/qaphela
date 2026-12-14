import type { Db } from "@/db/client";
import { auditLog } from "@/db/schema";
import type { Clock } from "@/lib/clock";

export interface AuditEntry {
  /** A dotted verb, e.g. "selftest.started", "image.pulled", "scan.cancelled". */
  action: string;
  subjectType: string;
  subjectId?: string;
  userId?: string;
  projectId?: string;
  /** Context for a reader of the log. Never put a secret here (Rule 9). */
  detail?: Record<string, unknown>;
}

/** Rule 10: audit what matters. One row per action, written from the injected clock. */
export async function logAction(db: Db, clock: Clock, entry: AuditEntry): Promise<void> {
  await db.insert(auditLog).values({
    action: entry.action,
    subjectType: entry.subjectType,
    subjectId: entry.subjectId ?? null,
    userId: entry.userId ?? null,
    projectId: entry.projectId ?? null,
    detail: entry.detail ?? {},
    at: clock.now(),
  });
}
