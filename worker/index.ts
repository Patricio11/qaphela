/**
 * The scan worker. Its own process (`npm run worker`), so a scan is not tied to the dashboard's
 * lifetime. It takes jobs from pg-boss, drives Docker, and writes progress to Postgres, which is
 * where the dashboard reads it from.
 */
import { and, eq, inArray } from "drizzle-orm";
import { PgBoss } from "pg-boss";
import { closeDb, databaseUrl, getDb } from "@/db/client";
import { scans, scanSteps } from "@/db/schema";
import { systemClock } from "@/lib/clock";
import { engineStatus, getDocker } from "@/lib/docker/client";
import { cleanupScan } from "@/lib/docker/run";
import { QUEUE_OPTIONS, QUEUES, type ScanJob, type SelfTestJob } from "@/lib/scan/queue";
import { runScan } from "@/lib/scan/run-scan";
import { runSelfTest } from "@/lib/scan/selftest";

const log = (message: string) => console.log(`[worker] ${message}`);

/**
 * Part A runs one worker. So on start, any scan still marked running belonged to a worker that
 * died, and any labelled container or network is its debris. Say so and clear it.
 */
async function recoverFromCrash(): Promise<void> {
  const db = getDb();
  const clock = systemClock;
  const orphaned = await db
    .update(scans)
    .set({ status: "failed", error: "The worker stopped while this scan was running.", finishedAt: clock.now() })
    .where(eq(scans.status, "running"))
    .returning({ id: scans.id });
  for (const scan of orphaned) {
    await db
      .update(scanSteps)
      .set({ status: "skipped", summary: "Not finished: the worker stopped." })
      .where(and(eq(scanSteps.scanId, scan.id), inArray(scanSteps.status, ["queued", "running"])));
  }
  if (orphaned.length > 0) log(`Marked ${orphaned.length} interrupted scan(s) as failed.`);

  const engine = await engineStatus();
  if (!engine.reachable) {
    log(`Docker engine not reachable (${engine.error}). Jobs will fail until it is.`);
    return;
  }
  const removed = await cleanupScan(null);
  if (removed.containers + removed.networks > 0) {
    log(`Removed ${removed.containers} leftover container(s) and ${removed.networks} network(s).`);
  }
}

async function main() {
  const webUrl = process.env.QAPHELA_WEB_URL ?? "http://localhost:4310";
  await recoverFromCrash();

  const boss = new PgBoss({ connectionString: databaseUrl() });
  boss.on("error", (error) => console.error("[worker] queue error", error));
  await boss.start();
  await boss.createQueue(QUEUES.selftest, QUEUE_OPTIONS);

  await boss.work<SelfTestJob>(QUEUES.selftest, async (jobs) => {
    for (const job of jobs) {
      log(`self-test ${job.data.scanId} started`);
      await runSelfTest({ db: getDb(), clock: systemClock, docker: getDocker(), webUrl }, job.data.scanId);
      log(`self-test ${job.data.scanId} finished`);
    }
  });
  await boss.createQueue(QUEUES.scan, QUEUE_OPTIONS);
  await boss.work<ScanJob>(QUEUES.scan, async (jobs) => {
    for (const job of jobs) {
      log(`scan ${job.data.scanId} started`);
      await runScan({ db: getDb(), clock: systemClock, docker: getDocker() }, job.data.scanId);
      log(`scan ${job.data.scanId} finished`);
    }
  });
  log(`Ready. Dashboard expected at ${webUrl}.`);

  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    log("Stopping: waiting for the current job.");
    await boss.stop({ graceful: true, timeout: 120_000 });
    await closeDb();
    process.exit(0);
  };
  process.on("SIGINT", () => void stop());
  process.on("SIGTERM", () => void stop());
}

main().catch((error) => {
  console.error("[worker] fatal", error);
  process.exit(1);
});
