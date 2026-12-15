import { PgBoss } from "pg-boss";
import { databaseUrl } from "@/db/client";

export const QUEUES = {
  selftest: "selftest",
  scan: "scan",
} as const;

export interface SelfTestJob {
  scanId: string;
}

export interface ScanJob {
  scanId: string;
}

/**
 * Queue settings. A scan is never retried on its own: a failed scan is a result a person should
 * see, and a silent second run against a target is not something the user asked for (Rule 4).
 */
export const QUEUE_OPTIONS = { retryLimit: 0, expireInSeconds: 15 * 60 } as const;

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
    await boss.createQueue(QUEUES.selftest, QUEUE_OPTIONS);
    await boss.createQueue(QUEUES.scan, QUEUE_OPTIONS);
    return boss;
  })();
  globalForQueue.qaphelaQueue.catch(() => {
    globalForQueue.qaphelaQueue = undefined;
  });
  return globalForQueue.qaphelaQueue;
}
