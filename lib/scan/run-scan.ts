import { and, eq, inArray } from "drizzle-orm";
import type Docker from "dockerode";
import type { Db } from "@/db/client";
import { type ScanSummary, scans, scanSteps, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { IMAGES } from "@/lib/docker/images";
import { cleanupScan, createScanNetwork, runContainer } from "@/lib/docker/run";
import { normaliseHttpx } from "@/lib/engine/normalisers/httpx";
import { httpxCommand, parseHttpxOutput } from "@/lib/runners/httpx";
import { inScope } from "@/lib/scope";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { startEgressProxy } from "./egress";
import { recordImages } from "./images";
import { persistObservations, type PersistResult } from "./persist";
import { createStepLogger, planSteps, runStep, type ScanContext, skipRemainingSteps, StepError } from "./steps";

/**
 * A scan of a registered target. Phase 1 runs one tool, httpx, through the whole pipe:
 * scan network, egress proxy, sandboxed run, parse, scope filter, normalise, fingerprint, store.
 * Later phases add steps to SCAN_STEPS; the shape of this function stays.
 */

const SCAN_STEPS = [
  { tool: "egress-proxy", title: "Start the egress proxy", imageRef: IMAGES.egressProxy.ref },
  { tool: "httpx", title: "Probe the target and fingerprint its stack", imageRef: IMAGES.httpx.ref },
] as const;

export class ScanRequestError extends Error {}

/** Called by the dashboard. Snapshots the target as it is now, plans the steps, and audits who asked. */
export async function createScan(db: Db, clock: Clock, input: { targetId: string; userId: string }): Promise<string> {
  const [target] = await db.select().from(targets).where(eq(targets.id, input.targetId)).limit(1);
  if (!target) throw new ScanRequestError("No such target.");
  // Rule 1, checked again at the moment of scanning: the base URL must sit inside the target's own scope.
  const decision = inScope(target.scope, target.baseUrl);
  if (!decision.allowed) throw new ScanRequestError(`Blocked: the base URL is out of scope (${decision.reason}). Edit the target.`);

  const [active] = await db
    .select({ id: scans.id })
    .from(scans)
    .where(and(eq(scans.targetId, target.id), inArray(scans.status, ["queued", "running"])))
    .limit(1);
  if (active) throw new ScanRequestError("A scan of this target is already queued or running.");

  const [scan] = await db
    .insert(scans)
    .values({
      kind: "scan",
      projectId: target.projectId,
      targetId: target.id,
      status: "queued",
      profile: target.profile,
      targetSnapshot: { baseUrl: target.baseUrl, scope: target.scope },
      startedBy: input.userId,
      queuedAt: clock.now(),
    })
    .returning({ id: scans.id });
  if (!scan) throw new Error("Could not create the scan.");
  await planSteps({ db, clock, scanId: scan.id, projectId: target.projectId }, [...SCAN_STEPS]);
  await logAction(db, clock, {
    action: "scan.started",
    subjectType: "scan",
    subjectId: scan.id,
    userId: input.userId,
    projectId: target.projectId,
    detail: { targetId: target.id, baseUrl: target.baseUrl, profile: target.profile },
  });
  return scan.id;
}

/**
 * Called by the dashboard. A queued scan is cancelled on the spot. A running scan is flagged, and
 * the worker, which polls the flag, kills the scan's containers and ends it as cancelled.
 */
export async function requestCancel(db: Db, clock: Clock, input: { scanId: string; userId: string }): Promise<void> {
  const [scan] = await db.select().from(scans).where(eq(scans.id, input.scanId)).limit(1);
  if (!scan) throw new ScanRequestError("No such scan.");
  if (scan.status !== "queued" && scan.status !== "running") throw new ScanRequestError("This scan has already ended.");
  const now = clock.now();
  const cancelledWhileQueued = await db
    .update(scans)
    .set({ status: "cancelled", cancelRequestedAt: now, finishedAt: now })
    .where(and(eq(scans.id, scan.id), eq(scans.status, "queued")))
    .returning({ id: scans.id });
  if (cancelledWhileQueued.length > 0) {
    await db.update(scanSteps).set({ status: "skipped", summary: "Not run: the scan was cancelled." }).where(eq(scanSteps.scanId, scan.id));
  } else {
    await db.update(scans).set({ cancelRequestedAt: now }).where(eq(scans.id, scan.id));
  }
  await logAction(db, clock, {
    action: "scan.cancelled",
    subjectType: "scan",
    subjectId: scan.id,
    userId: input.userId,
    projectId: scan.projectId ?? undefined,
  });
}

/** True when at least one request reached the target and got a response from it, not from the proxy. */
export function upstreamAnswered(entries: ProxyLogEntry[]): boolean {
  return entries.some((e) => e.decision === "allow" && e.reason === undefined);
}

export function summariseEgress(entries: ProxyLogEntry[]): ScanSummary["egress"] {
  const refused = entries.filter((e) => e.decision === "deny");
  return {
    allowed: entries.length - refused.length,
    refused: refused.length,
    refusedHosts: [...new Set(refused.map((e) => `${e.host}:${e.port}`))].sort().slice(0, 50),
  };
}

export interface ScanDeps {
  db: Db;
  clock: Clock;
  docker: Docker;
  /** How often the worker looks for a cancel request. */
  cancelPollMs?: number;
}

/** Called by the worker. Never throws: the outcome is written to the scan row. */
export async function runScan(deps: ScanDeps, scanId: string): Promise<void> {
  const { db, clock, docker } = deps;
  const [scan] = await db.select().from(scans).where(eq(scans.id, scanId)).limit(1);
  // Cancelled while it waited in the queue, or not a real scan: nothing to do.
  if (!scan || scan.status !== "queued" || !scan.projectId || !scan.targetId || !scan.targetSnapshot) return;
  const { projectId, targetId } = scan;
  const { baseUrl, scope } = scan.targetSnapshot;

  const ctx: ScanContext = { db, clock, scanId, projectId };
  const steps = await db.select().from(scanSteps).where(eq(scanSteps.scanId, scanId)).orderBy(scanSteps.position);
  const [proxyStep, httpxStep] = steps;
  if (!proxyStep || !httpxStep) return;
  const proxyLog = createStepLogger(ctx, proxyStep.id);
  const httpxLog = createStepLogger(ctx, httpxStep.id);

  await db.update(scans).set({ status: "running", startedAt: clock.now() }).where(eq(scans.id, scanId));

  // Cancellation: the dashboard sets a flag, we see it here and abort whatever container is running.
  const abort = new AbortController();
  const watcher = setInterval(() => {
    void db
      .select({ at: scans.cancelRequestedAt })
      .from(scans)
      .where(eq(scans.id, scanId))
      .then(([row]) => {
        if (row?.at) abort.abort();
      })
      .catch(() => {});
  }, deps.cancelPollMs ?? 1000);
  const stopIfCancelled = () => {
    if (abort.signal.aborted) throw new StepError("Cancelled.");
  };

  let error: string | null = null;
  let egress: ProxyLogEntry[] = [];
  let stored: PersistResult = { observations: 0, findingsNew: 0, findingsSeenBefore: 0 };

  try {
    await recordImages(db, docker, scanId, [IMAGES.egressProxy, IMAGES.httpx]);

    const proxy = await runStep(ctx, proxyStep.id, proxyLog, async () => {
      const network = await createScanNetwork(scanId, docker);
      proxyLog.system(`Created internal network ${network}.`);
      const started = await startEgressProxy({ scanId, network, scope, onLog: proxyLog.sink }, docker);
      egress = started.entries;
      const allowed = scope.origins.map((o) => `${o.host}:${o.port}`).join(", ");
      return { summary: `Proxy listening. Allowed: ${allowed}, paths ${scope.pathPrefixes.join(", ")}.`, value: { ...started, network } };
    });
    stopIfCancelled();

    stored = await runStep(ctx, httpxStep.id, httpxLog, async () => {
      const decision = inScope(scope, baseUrl);
      if (!decision.allowed) throw new StepError(`Blocked: ${baseUrl} is out of scope (${decision.reason}).`);

      const requestsBefore = egress.length;
      const result = await runContainer(
        {
          scanId,
          image: IMAGES.httpx.ref,
          network: proxy.network,
          cmd: httpxCommand({ urls: [baseUrl], proxyUrl: proxy.proxyUrl }),
          onLog: httpxLog.sink,
          timeoutMs: 120_000,
          signal: abort.signal,
        },
        docker,
      );
      stopIfCancelled();
      if (result.timedOut) throw new StepError("httpx did not finish within two minutes and was stopped.", result.exitCode);
      if (result.exitCode !== 0) throw new StepError(`httpx exited with code ${result.exitCode}.`, result.exitCode);

      // Did the target itself answer? When it is down the proxy replies 502 on its behalf, and the tool
      // records that as a response. The proxy log is the authority: the target cannot forge it.
      await new Promise((resolve) => setTimeout(resolve, 400));
      if (!upstreamAnswered(egress.slice(requestsBefore))) {
        throw new StepError(`The target did not answer at ${baseUrl}. Check that it is running and reachable from this machine.`);
      }

      // Only what is in scope becomes an observation. A refusal by the proxy looks like a 403 from
      // the off-scope host to the tool, so anything off scope in the output is dropped here.
      const parsed = parseHttpxOutput(result.stdout);
      const kept = parsed.filter((r) => !r.failed && r.statusCode !== null && inScope(scope, r.finalUrl ?? r.url).allowed);
      const dropped = parsed.length - kept.length;
      if (dropped > 0) httpxLog.system(`Dropped ${dropped} result(s) that were off scope or had no response.`);
      if (kept.length === 0) {
        throw new StepError(`The target did not answer at ${baseUrl}. Check that it is running and reachable from this machine.`);
      }

      const drafts = normaliseHttpx(kept);
      const persisted = await persistObservations(db, clock, { scanId, stepId: httpxStep.id, projectId, targetId }, drafts);
      const first = kept[0];
      return {
        summary: `${first?.finalUrl ?? first?.url} answered ${first?.statusCode}. ${persisted.observations} observation(s): ${persisted.findingsNew} new finding(s), ${persisted.findingsSeenBefore} seen before.`,
        exitCode: 0,
        value: persisted,
      };
    });
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
    await skipRemainingSteps(ctx);
  } finally {
    clearInterval(watcher);
    await cleanupScan(scanId, docker).catch((e) => console.error("[scan] cleanup", e));
    await Promise.all([proxyLog.flush(), httpxLog.flush()]);
    const cancelled = abort.signal.aborted;
    const summary: ScanSummary = { egress: summariseEgress(egress), ...stored };
    await db
      .update(scans)
      .set({
        status: cancelled ? "cancelled" : error === null ? "done" : "failed",
        error: cancelled ? null : error,
        summary,
        finishedAt: clock.now(),
      })
      .where(eq(scans.id, scanId));
    await logAction(db, clock, {
      action: cancelled ? "scan.stopped" : error === null ? "scan.finished" : "scan.failed",
      subjectType: "scan",
      subjectId: scanId,
      projectId,
      detail: cancelled || error === null ? { ...stored } : { error },
    });
  }
}
