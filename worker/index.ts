/**
 * The scan worker. Its own process (`npm run worker`), so a scan is not tied to the dashboard's
 * lifetime. It takes jobs from pg-boss, drives Docker, and writes progress to Postgres, which is
 * where the dashboard reads it from.
 */
import { and, eq, inArray, lt } from "drizzle-orm";
import { PgBoss } from "pg-boss";
import { closeDb, databaseUrl, getDb } from "@/db/client";
import { scanIdentities, scans, scanSteps, targets } from "@/db/schema";
import { systemClock } from "@/lib/clock";
import { runContainmentCheck } from "@/lib/containment/check";
import { engineStatus, getDocker } from "@/lib/docker/client";
import { cleanupScan } from "@/lib/docker/run";
import { removeLeftoverImages } from "@/lib/docker/save-image";
import { removeLeftoverProfiles } from "@/lib/identities/browser";
import { runHandSignIn } from "@/lib/scan/hand-sign-in";
import { runIdentityCheck } from "@/lib/scan/identity-check";
import { type ChangeCheckJob, type ContainmentCheckJob, type IdentityCheckJob, QUEUE_OPTIONS, QUEUES, type ScanJob, type SelfTestJob } from "@/lib/scan/queue";
import { runScan } from "@/lib/scan/run-scan";
import { runSelfTest } from "@/lib/scan/selftest";
import { WorkerLease } from "@/lib/scan/worker-lease";
import { checkChange, recoverCanaries } from "@/lib/writes/canaries";
import { settleInterrupted } from "@/lib/writes/changes";

const log = (message: string) => console.log(`[worker] ${message}`);

/**
 * Called only while this worker holds the lease, so no other one is alive. Any scan still marked
 * running then belonged to a worker that died, and any labelled container or network is its debris.
 * Say so and clear it.
 */
async function recoverFromCrash(): Promise<void> {
  const db = getDb();
  const clock = systemClock;
  // First, and from the database alone: whatever else fails here, no change may look as if it were still under way.
  const interrupted = await settleInterrupted(db, clock);
  if (interrupted > 0) log(`${interrupted} change(s) without a known answer are now unresolved. They are not sent again.`);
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

  // A check still waiting in the queue will run. One older than a few minutes was cut off.
  await db
    .update(scanIdentities)
    .set({ checkRequestedAt: null, lastLoginOk: false, lastLoginNote: "The worker stopped during the check. Run it again." })
    .where(lt(scanIdentities.checkRequestedAt, new Date(clock.now().getTime() - 5 * 60_000)));

  await db.update(targets).set({ containmentRequestedAt: null }).where(lt(targets.containmentRequestedAt, new Date(clock.now().getTime() - 5 * 60_000)));

  // The window went with the worker. One that is only asked for is still in the queue, and will open.
  await db.update(scanIdentities).set({ handSignIn: null }).where(inArray(scanIdentities.handSignIn, ["open", "save", "cancel"]));
  await removeLeftoverProfiles();
  const images = await removeLeftoverImages();
  if (images > 0) log(`Removed ${images} saved image(s) of an interrupted scan.`);

  const engine = await engineStatus();
  if (!engine.reachable) {
    log(`Docker engine not reachable (${engine.error}). Jobs will fail until it is.`);
    return;
  }
  const removed = await cleanupScan(null);
  if (removed.containers + removed.networks > 0) {
    log(`Removed ${removed.containers} leftover container(s) and ${removed.networks} network(s).`);
  }

  // After the debris is gone, so what is started for this is not cleared with it.
  const canaries = await recoverCanaries({ db, clock, docker: getDocker() });
  if (canaries.scans > 0) log(`Test records of ${canaries.scans} interrupted scan(s): ${canaries.removed} removed, ${canaries.left} left. The scan pages list them.`);
}

/** How long a worker that steps down may take to finish its job: as long as the queue lets a job run. */
const FINISH_MS = QUEUE_OPTIONS.expireInSeconds * 1000;
const SIGNAL_MS = 120_000;
let stopping = false;

async function main() {
  const webUrl = process.env.QAPHELA_WEB_URL ?? "http://localhost:4310";
  const workerStartedAt = systemClock.now();

  let boss: PgBoss | null = null;
  const lease = new WorkerLease({ connectionString: databaseUrl(), log, onSuperseded: () => void stop("A worker that was started later is taking over.", FINISH_MS, 0) });
  /** Take no new job, finish the current one, let go of the lease, and end. */
  async function stop(why: string, timeout: number, code: number): Promise<void> {
    if (stopping) return;
    stopping = true;
    log(`${why} Stopping, after the current job if there is one.`);
    try {
      await boss?.stop({ graceful: true, timeout });
      await lease.release();
      await closeDb();
    } catch (error) {
      console.error("[worker] while stopping", error);
    }
    process.exit(code);
  }
  for (const signal of ["SIGINT", "SIGTERM"] as const) {
    process.on(signal, () => {
      // Already finishing a long job for another worker: a person who asks now waits no longer than usual.
      if (stopping) setTimeout(() => process.exit(1), SIGNAL_MS).unref();
      void stop("Asked to stop.", SIGNAL_MS, 0);
    });
  }

  if (!(await lease.acquire())) return;
  await recoverFromCrash();
  if (stopping) return;

  const queue = new PgBoss({ connectionString: databaseUrl() });
  boss = queue;
  queue.on("error", (error) => console.error("[worker] queue error", error));
  await queue.start();
  for (const name of Object.values(QUEUES)) {
    await queue.createQueue(name, QUEUE_OPTIONS);
    // Creating a queue that exists changes nothing, so new settings are written over the old ones.
    await queue.updateQueue(name, QUEUE_OPTIONS);
  }

  /** Runs a job, or puts it back in the queue when it is for another worker. A job is never dropped. */
  const work = <T extends object>(name: string, run: (data: T) => Promise<"outdated" | void>) =>
    queue.work<T>(name, async (jobs) => {
      for (const job of jobs) {
        if (!stopping && (await lease.confirm())) {
          if ((await run(job.data)) !== "outdated") continue;
          // Ends with an error, so whatever keeps the worker running starts it again, on the new code.
          void stop("This worker is older than the dashboard that queued the scan. Start it again to run the scan.", FINISH_MS, 1);
        }
        await queue.send(name, job.data);
        log(`Put a job back in the queue "${name}" for another worker.`);
      }
    });

  await work<SelfTestJob>(QUEUES.selftest, async ({ scanId }) => {
    log(`self-test ${scanId} started`);
    await runSelfTest({ db: getDb(), clock: systemClock, docker: getDocker(), webUrl }, scanId);
    log(`self-test ${scanId} finished`);
  });
  await work<ScanJob>(QUEUES.scan, async ({ scanId }) => {
    log(`scan ${scanId} started`);
    const outcome = await runScan({ db: getDb(), clock: systemClock, docker: getDocker(), workerStartedAt }, scanId);
    if (outcome === "outdated") return outcome;
    log(`scan ${scanId} finished`);
  });
  await work<IdentityCheckJob>(QUEUES.identityCheck, async ({ identityId }) => {
    log(`identity check ${identityId} started`);
    await runIdentityCheck({ db: getDb(), clock: systemClock, docker: getDocker() }, identityId);
  });
  await work<IdentityCheckJob>(QUEUES.handSignIn, async ({ identityId }) => {
    log(`sign-in by hand ${identityId} started`);
    await runHandSignIn({ db: getDb(), clock: systemClock, docker: getDocker() }, identityId);
  });
  await work<ChangeCheckJob>(QUEUES.changeCheck, async ({ changeId }) => {
    log(`look at change ${changeId} started`);
    await checkChange({ db: getDb(), clock: systemClock, docker: getDocker() }, changeId);
  });
  await work<ContainmentCheckJob>(QUEUES.containmentCheck, async ({ targetId }) => {
    log(`containment check ${targetId} started`);
    await runContainmentCheck({ db: getDb(), clock: systemClock, docker: getDocker() }, targetId);
  });
  log(`Ready. Dashboard expected at ${webUrl}.`);
}

main().catch((error) => {
  // Asked to stop while it was still starting: `stop` ends the process.
  if (stopping) return;
  console.error("[worker] fatal", error);
  process.exit(1);
});
