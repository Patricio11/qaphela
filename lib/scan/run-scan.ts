import { and, count, countDistinct, eq, inArray } from "drizzle-orm";
import type Docker from "dockerode";
import type { Db } from "@/db/client";
import { findings, observations, type ScanSummary, scans, scanSteps, scanUrls, targets } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { cleanupScan, createScanNetwork } from "@/lib/docker/run";
import type { ObservationDraft, SiteMapEntry } from "@/lib/engine/types";
import { inScope } from "@/lib/scope";
import { PROFILE_INFO } from "@/lib/targets/validate";
import type { ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";
import { INTRUSIVE_METHODS, READ_METHODS, startEgressProxy } from "./egress";
import { recordImages } from "./images";
import { persistObservations } from "./persist";
import { imagesFor, stepsFor, toolsFor } from "./plan";
import { createStepLogger, planSteps, runStep, type ScanContext, skipRemainingSteps, StepError, type StepLogger, StepSkip } from "./steps";
import { isMethodRefusal, type ScanState, targetWentQuiet, type ToolEnv, upstreamAnswered } from "./tool-env";

export { upstreamAnswered };

/**
 * A scan of a registered target: a scan network, the egress proxy, then the tools the profile
 * names (lib/scan/plan.ts), one step each. Every tool reaches the target only through the proxy,
 * and everything a tool reports is scope-filtered, normalised and fingerprinted before it is stored.
 */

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
  await planSteps({ db, clock, scanId: scan.id, projectId: target.projectId }, stepsFor(target.profile));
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

export function summariseEgress(entries: ProxyLogEntry[]): ScanSummary["egress"] {
  const denied = entries.filter((e) => e.decision === "deny");
  // Two different refusals: an address outside the scope, and a method the profile does not send.
  const refused = denied.filter((e) => !isMethodRefusal(e));
  const refusedMethods: Record<string, number> = {};
  for (const e of denied.filter(isMethodRefusal)) refusedMethods[e.method] = (refusedMethods[e.method] ?? 0) + 1;
  return {
    allowed: entries.length - denied.length,
    refused: refused.length,
    refusedHosts: [...new Set(refused.map((e) => `${e.host}:${e.port}`))].sort().slice(0, 50),
    ...(Object.keys(refusedMethods).length > 0 ? { refusedMethods } : {}),
  };
}

/** Store the site map. Called once, when the scan ends, with whatever the scan had mapped by then. */
async function storeSiteMap(db: Db, scanId: string, projectId: string, entries: SiteMapEntry[]): Promise<void> {
  for (let i = 0; i < entries.length; i += 500) {
    const batch = entries.slice(i, i + 500).map((entry) => ({ ...entry, scanId, projectId }));
    await db.insert(scanUrls).values(batch).onConflictDoNothing();
  }
}

/** The scan's numbers, counted from what was stored and not added up along the way: two tools reporting one finding is one finding. */
async function countStored(db: Db, scanId: string): Promise<Pick<ScanSummary, "observations" | "findingsNew" | "findingsSeenBefore">> {
  const [[seen], [fresh]] = await Promise.all([
    db.select({ observations: count(), findings: countDistinct(observations.findingId) }).from(observations).where(eq(observations.scanId, scanId)),
    db.select({ n: count() }).from(findings).where(eq(findings.firstSeenScanId, scanId)),
  ]);
  const findingsNew = fresh?.n ?? 0;
  return { observations: seen?.observations ?? 0, findingsNew, findingsSeenBefore: Math.max(0, (seen?.findings ?? 0) - findingsNew) };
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
  if (!scan || scan.status !== "queued" || !scan.projectId || !scan.targetId || !scan.targetSnapshot || !scan.profile) return;
  const { projectId, targetId, profile } = scan;
  const { baseUrl, scope } = scan.targetSnapshot;

  const ctx: ScanContext = { db, clock, scanId, projectId };
  const steps = await db.select().from(scanSteps).where(eq(scanSteps.scanId, scanId)).orderBy(scanSteps.position);
  const loggers = new Map<string, StepLogger>(steps.map((step) => [step.id, createStepLogger(ctx, step.id)]));
  const stepFor = (tool: string) => {
    const step = steps.find((s) => s.tool === tool);
    const logger = step ? loggers.get(step.id) : undefined;
    return step && logger ? { id: step.id, logger } : null;
  };
  const proxyStep = stepFor("egress-proxy");
  if (!proxyStep) return;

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
  let stepsFailed = 0;
  let egress: ProxyLogEntry[] = [];
  const state: ScanState = { siteMap: [] };

  try {
    await recordImages(db, docker, scanId, imagesFor(profile));

    const proxy = await runStep(ctx, proxyStep.id, proxyStep.logger, async () => {
      const network = await createScanNetwork(scanId, docker);
      proxyStep.logger.system(`Created internal network ${network}.`);
      const intrusive = PROFILE_INFO[profile].intrusive;
      const started = await startEgressProxy({ scanId, network, scope, intrusive, onLog: proxyStep.logger.sink }, docker);
      egress = started.entries;
      const allowed = scope.origins.map((o) => `${o.host}:${o.port}`).join(", ");
      return { summary: `Proxy listening. Allowed: ${allowed}, paths ${scope.pathPrefixes.join(", ")}, methods ${(intrusive ? INTRUSIVE_METHODS : READ_METHODS).join(", ")}.`, value: { ...started, network } };
    });

    for (const tool of toolsFor(profile)) {
      stopIfCancelled();
      const step = stepFor(tool.tool);
      if (!step) continue;
      const env: ToolEnv = {
        ctx,
        docker,
        scanId,
        projectId,
        targetId,
        stepId: step.id,
        baseUrl,
        scope,
        profile,
        network: proxy.network,
        proxy,
        log: step.logger,
        signal: abort.signal,
        state,
        store: (drafts: ObservationDraft[]) => persistObservations(db, clock, { scanId, stepId: step.id, projectId, targetId }, drafts),
      };
      const mark = egress.length;
      try {
        await runStep(ctx, step.id, step.logger, () => tool.run(env));
      } catch (caught) {
        if (abort.signal.aborted) throw caught;
        if (caught instanceof StepSkip) continue;
        // Without the first probe there is no target to scan. Any other tool failing costs only its own results.
        if (tool.critical) throw caught;
        stepsFailed++;
      }
      stopIfCancelled();
      // If the target was answering and has now stopped, stop too. Carrying on would only add load.
      await new Promise((resolve) => setTimeout(resolve, 400));
      if (targetWentQuiet(egress.slice(mark))) {
        throw new StepError(`The target stopped answering during the ${tool.tool} step, so the scan was stopped. Check that the target is still running before scanning it again.`);
      }
    }
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
    await skipRemainingSteps(ctx, abort.signal.aborted ? "Not run: the scan was cancelled." : "Not run: the scan stopped at an earlier step.");
  } finally {
    clearInterval(watcher);
    await cleanupScan(scanId, docker).catch((e) => console.error("[scan] cleanup", e));
    await Promise.all([...loggers.values()].map((logger) => logger.flush()));
    const cancelled = abort.signal.aborted;
    let summary: ScanSummary = { egress: summariseEgress(egress), observations: 0, findingsNew: 0, findingsSeenBefore: 0, urls: 0, stepsFailed };
    try {
      await storeSiteMap(db, scanId, projectId, state.siteMap);
      summary = { ...summary, ...(await countStored(db, scanId)), urls: state.siteMap.length };
    } catch (caught) {
      console.error("[scan] summary", caught);
      error ??= "The scan ran, but its summary could not be stored.";
    }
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
      detail: cancelled || error === null ? { ...summary, egress: undefined } : { error },
    });
  }
}
