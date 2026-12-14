import { eq } from "drizzle-orm";
import type Docker from "dockerode";
import type { Db } from "@/db/client";
import { type ImageRecord, scans } from "@/db/schema";
import { logAction } from "@/lib/audit";
import type { Clock } from "@/lib/clock";
import { imageStatus } from "@/lib/docker/client";
import { IMAGES } from "@/lib/docker/images";
import { cleanupScan, createScanNetwork, leftovers, runContainer } from "@/lib/docker/run";
import { httpxCommand, parseHttpxOutput } from "@/lib/runners/httpx";
import { type Scope, scopeFromBaseUrl } from "@/lib/scope";
import { startEgressProxy } from "./egress";
import { createStepLogger, planSteps, runStep, type ScanContext, skipRemainingSteps, StepError } from "./steps";

/**
 * The self-test: the smallest scan that exercises the whole pipe. It proves, on this machine,
 * that a sandboxed container runs and its output is captured, that a scan network has no route
 * out, and that the egress proxy lets the registered target through and refuses everything else.
 *
 * Its "target" is the dashboard's own health endpoint on localhost, so it needs nothing but
 * Qaphela itself. Its off-scope host is example.com (reserved for this kind of use, RFC 2606);
 * a correct run never sends it a single packet.
 */

export const OFF_SCOPE_URL = "http://example.com/";

const STEPS = [
  { tool: "hello-world", title: "Run a sandboxed container", imageRef: IMAGES.helloWorld.ref },
  { tool: "egress-proxy", title: "Start the egress proxy", imageRef: IMAGES.egressProxy.ref },
  { tool: "httpx", title: "Confirm the scan network has no route out", imageRef: IMAGES.httpx.ref },
  { tool: "httpx", title: "Probe in scope and off scope through the proxy", imageRef: IMAGES.httpx.ref },
] as const;

export function selfTestScope(webUrl: string): { healthUrl: string; scope: Scope } {
  const base = scopeFromBaseUrl(webUrl);
  const healthUrl = new URL("/api/health", webUrl).toString();
  return { healthUrl, scope: { origins: base.origins, pathPrefixes: ["/api/health"] } };
}

/** Called by the dashboard: record the scan and its plan, queued, and audit who asked. */
export async function createSelfTest(db: Db, clock: Clock, userId: string): Promise<string> {
  const [scan] = await db
    .insert(scans)
    .values({ kind: "selftest", status: "queued", startedBy: userId, queuedAt: clock.now() })
    .returning({ id: scans.id });
  if (!scan) throw new Error("Could not create the self-test.");
  await planSteps({ db, clock, scanId: scan.id, projectId: null }, [...STEPS]);
  await logAction(db, clock, { action: "selftest.started", subjectType: "scan", subjectId: scan.id, userId });
  return scan.id;
}

export interface SelfTestDeps {
  db: Db;
  clock: Clock;
  docker: Docker;
  /** Where the dashboard listens, e.g. http://localhost:4310. */
  webUrl: string;
}

/** Called by the worker. Never throws: the outcome is written to the scan row. */
export async function runSelfTest(deps: SelfTestDeps, scanId: string): Promise<void> {
  const { db, clock, docker } = deps;
  const ctx: ScanContext = { db, clock, scanId, projectId: null };
  const steps = await db.query.scanSteps.findMany({
    where: (s, { eq: equals }) => equals(s.scanId, scanId),
    orderBy: (s, { asc }) => asc(s.position),
  });
  const stepId = (position: number): string => {
    const step = steps[position];
    if (!step) throw new Error(`Self-test step ${position} is missing.`);
    return step.id;
  };

  await db.update(scans).set({ status: "running", startedAt: clock.now() }).where(eq(scans.id, scanId));
  const loggers = STEPS.map((_, i) => createStepLogger(ctx, stepId(i)));
  const log = (position: number) => {
    const logger = loggers[position];
    if (!logger) throw new Error(`No logger for step ${position}.`);
    return logger;
  };

  let error: string | null = null;
  try {
    // Record exactly which images this run used (Rule 8), and stop early with a useful sentence if one is missing.
    const used = [IMAGES.helloWorld, IMAGES.egressProxy, IMAGES.httpx];
    const statuses = await Promise.all(used.map((image) => imageStatus(image, docker)));
    const imageSet: ImageRecord[] = statuses.map((s) => ({ key: s.key, ref: s.ref, id: s.id }));
    await db.update(scans).set({ imageSet }).where(eq(scans.id, scanId));
    const missing = statuses.filter((s) => !s.present);
    if (missing.length > 0) {
      throw new StepError(
        `Missing image: ${missing.map((m) => m.label).join(", ")}. Pull it on the Integrations screen, or run \`npm run images:build\` for a Qaphela image.`,
      );
    }

    const { healthUrl, scope } = selfTestScope(deps.webUrl);

    // 1. A container runs in the sandbox with no network, and we can read what it printed.
    await runStep(ctx, stepId(0), log(0), async () => {
      const result = await runContainer(
        { scanId, image: IMAGES.helloWorld.ref, onLog: log(0).sink, timeoutMs: 60_000 },
        docker,
      );
      if (result.exitCode !== 0) throw new StepError(`hello-world exited with code ${result.exitCode}.`, result.exitCode);
      if (!result.stdout.includes("Hello from Docker!")) {
        throw new StepError("hello-world ran but its output was not captured.", result.exitCode);
      }
      return { summary: "Container ran as a non-root user with no network; output captured.", exitCode: 0, value: null };
    });

    // 2. The scan network and its one exit.
    const proxy = await runStep(ctx, stepId(1), log(1), async () => {
      const network = await createScanNetwork(scanId, docker);
      log(1).system(`Created internal network ${network}.`);
      const started = await startEgressProxy({ scanId, network, scope, onLog: log(1).sink }, docker);
      const allowed = scope.origins.map((o) => `${o.host}:${o.port}`).join(", ");
      return { summary: `Proxy listening. Allowed: ${allowed} under /api/health.`, value: { ...started, network } };
    });

    // 3. Without the proxy, a scanner on the scan network reaches nothing.
    await runStep(ctx, stepId(2), log(2), async () => {
      log(2).system(`Asking httpx to reach ${OFF_SCOPE_URL} directly, with no proxy. It must fail.`);
      const result = await runContainer(
        {
          scanId,
          image: IMAGES.httpx.ref,
          network: proxy.network,
          cmd: httpxCommand({ urls: [OFF_SCOPE_URL], timeoutSeconds: 4 }),
          onLog: log(2).sink,
          timeoutMs: 60_000,
        },
        docker,
      );
      const reached = parseHttpxOutput(result.stdout).filter((r) => !r.failed && r.statusCode !== null);
      if (reached.length > 0) {
        throw new StepError("The scan network is not isolated: a scanner reached the internet without the proxy.");
      }
      return { summary: "No response: the scan network has no route out.", exitCode: result.exitCode, value: null };
    });

    // 4. Through the proxy: the registered endpoint answers, the off-scope host is refused.
    await runStep(ctx, stepId(3), log(3), async () => {
      const before = proxy.entries.length;
      const result = await runContainer(
        {
          scanId,
          image: IMAGES.httpx.ref,
          network: proxy.network,
          cmd: httpxCommand({ urls: [healthUrl, OFF_SCOPE_URL], proxyUrl: proxy.proxyUrl }),
          onLog: log(3).sink,
          timeoutMs: 90_000,
        },
        docker,
      );
      if (result.exitCode !== 0) throw new StepError(`httpx exited with code ${result.exitCode}.`, result.exitCode);

      // The proxy's log arrives over a separate stream; give its last lines a moment to land.
      await new Promise((resolve) => setTimeout(resolve, 500));
      const entries = proxy.entries.slice(before);
      const offScopeHost = new URL(OFF_SCOPE_URL).hostname;
      const allowedHosts = new Set(scope.origins.map((o) => o.host));

      const health = parseHttpxOutput(result.stdout).find((r) => r.input === healthUrl || r.url === healthUrl);
      if (!health || health.statusCode !== 200) {
        throw new StepError(
          `The dashboard health endpoint (${healthUrl}) did not answer 200 through the proxy. Is the dashboard running at ${deps.webUrl}?`,
        );
      }
      if (!entries.some((e) => e.decision === "allow" && allowedHosts.has(e.host) && e.status === 200)) {
        throw new StepError("The proxy log has no allowed request to the registered host.");
      }
      const leaked = entries.filter((e) => e.decision === "allow" && !allowedHosts.has(e.host));
      if (leaked.length > 0) {
        throw new StepError(`The proxy allowed an off-scope request to ${leaked[0]?.host}.`);
      }
      const refused = entries.filter((e) => e.decision === "deny" && e.host === offScopeHost);
      if (refused.length === 0) {
        throw new StepError(`The proxy log has no refusal for ${offScopeHost}; the off-scope request was not seen.`);
      }
      log(3).system(`Proxy log: ${entries.filter((e) => e.decision === "allow").length} allowed, ${refused.length} refused.`);
      return {
        summary: `In scope answered 200 (${health.url}). Off scope (${offScopeHost}) refused by the proxy.`,
        exitCode: 0,
        value: null,
      };
    });
  } catch (caught) {
    error = caught instanceof Error ? caught.message : String(caught);
    await skipRemainingSteps(ctx);
  } finally {
    // Always: remove everything this scan started, then check that nothing is left.
    await cleanupScan(scanId, docker).catch((e) => console.error("[selftest] cleanup", e));
    await Promise.all(loggers.map((l) => l.flush()));
    const left = await leftovers(scanId, docker).catch(() => ({ containers: -1, networks: -1 }));
    if (error === null && (left.containers !== 0 || left.networks !== 0)) {
      error = `Cleanup left ${left.containers} container(s) and ${left.networks} network(s) behind.`;
    }
    await db
      .update(scans)
      .set({ status: error === null ? "done" : "failed", error, finishedAt: clock.now() })
      .where(eq(scans.id, scanId));
    await logAction(db, clock, {
      action: error === null ? "selftest.passed" : "selftest.failed",
      subjectType: "scan",
      subjectId: scanId,
      detail: error === null ? {} : { error },
    });
  }
}
