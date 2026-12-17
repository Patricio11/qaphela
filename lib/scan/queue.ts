import { PgBoss } from "pg-boss";
import { databaseUrl } from "@/db/client";

export const QUEUES = {
  selftest: "selftest",
  scan: "scan",
  identityCheck: "identity-check",
  handSignIn: "hand-sign-in",
  changeCheck: "change-check",
  containmentCheck: "containment-check",
} as const;

export interface SelfTestJob {
  scanId: string;
}

export interface ScanJob {
  scanId: string;
}

/** An id only. A credential never travels through the queue. */
export interface IdentityCheckJob {
  identityId: string;
}

/** One more look at a record that was left behind. */
export interface ChangeCheckJob {
  changeId: string;
}

/** Look whether the container of a target is cut off from everything else. */
export interface ContainmentCheckJob {
  targetId: string;
}

/**
 * Queue settings. A scan is never retried on its own: a failed scan is a result a person should
 * see, and a silent second run against a target is not something the user asked for (Rule 4).
 *
 * The expiry must be longer than the longest scan. When a job expires the queue hands out the next
 * one while the first is still running, and two scans would share the machine and the target.
 */
export const QUEUE_OPTIONS = { retryLimit: 0, expireInSeconds: 6 * 60 * 60 } as const;

const globalForQueue = globalThis as unknown as { qaphelaQueue?: Promise<PgBoss> };

/**
 * The dashboard's handle on the queue. It only sends: maintenance and scheduling stay with the
 * worker process, so the dashboard can restart or hot reload without touching a running scan.
 */
export function getSendQueue(): Promise<PgBoss> {
  globalForQueue.qaphelaQueue ??= (async () => {
    const boss = new PgBoss({ connectionString: databaseUrl(), supervise: false, schedule: false, max: 2 });
    boss.on("error", (error) => console.error("[queue]", error));
    await boss.start();
    for (const queue of Object.values(QUEUES)) await boss.createQueue(queue, QUEUE_OPTIONS);
    return boss;
  })();
  globalForQueue.qaphelaQueue.catch(() => {
    globalForQueue.qaphelaQueue = undefined;
  });
  return globalForQueue.qaphelaQueue;
}
