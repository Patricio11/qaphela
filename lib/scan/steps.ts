import { and, eq, inArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { scanStepLogs, scanSteps } from "@/db/schema";
import type { Clock } from "@/lib/clock";
import type { LogSink } from "@/lib/docker/run";
import { redactSecrets } from "@/lib/engine/redact";
import { maskSensitive } from "@/lib/engine/sensitive";

export interface ScanContext {
  db: Db;
  clock: Clock;
  scanId: string;
  projectId: string | null;
}

export interface StepPlan {
  tool: string;
  title: string;
  imageRef?: string;
  /** The label of the identity the step runs as. Not there: as a visitor, or for everybody at once. */
  runsAs?: string;
}

/** Create a scan's steps up front, all queued, so the scan page can show the whole plan at once. */
export async function planSteps(ctx: Pick<ScanContext, "scanId" | "projectId"> & { db: Pick<Db, "insert"> }, plan: StepPlan[]): Promise<string[]> {
  const rows = await ctx.db
    .insert(scanSteps)
    .values(
      plan.map((step, position) => ({
        scanId: ctx.scanId,
        projectId: ctx.projectId,
        position,
        tool: step.tool,
        identity: step.runsAs ?? null,
        title: step.title,
        imageRef: step.imageRef ?? null,
      })),
    )
    .returning({ id: scanSteps.id, position: scanSteps.position });
  return rows.sort((a, b) => a.position - b.position).map((r) => r.id);
}

const MAX_LINE = 4000;
const FLUSH_MS = 250;
const FLUSH_LINES = 200;

export interface StepLogger {
  /** Feed this to a container run: every output line becomes a log row. */
  sink: LogSink;
  /** A line from Qaphela itself, not from the tool. */
  system(line: string): void;
  /** Write everything buffered so far. */
  flush(): Promise<void>;
}

/**
 * Buffers a step's log lines and writes them in order, in batches. A container can produce
 * thousands of lines a second; one insert per line would make the database the bottleneck.
 * `alsoClean`: what a scan takes out of a tool's line beyond what has a form, such as the values it saw.
 */
export function createStepLogger(ctx: ScanContext, stepId: string, alsoClean: (line: string) => string = (line) => line): StepLogger {
  type Row = typeof scanStepLogs.$inferInsert;
  let buffer: Row[] = [];
  let timer: NodeJS.Timeout | undefined;
  let chain: Promise<void> = Promise.resolve();

  const flush = (): Promise<void> => {
    clearTimeout(timer);
    timer = undefined;
    if (buffer.length > 0) {
      const batch = buffer;
      buffer = [];
      chain = chain
        .then(async () => {
          await ctx.db.insert(scanStepLogs).values(batch);
        })
        .catch((error) => console.error("[step-log]", error));
    }
    return chain;
  };

  const push = (stream: Row["stream"], raw: string) => {
    // Rule 9: whatever a tool prints is redacted before it is stored.
    // What a tool prints can quote an answer of the target, and that can be a list of customers. A line of
    // Qaphela itself names an identity by its label, which can be an email address, and is left as it is.
    const line = stream === "system" ? redactSecrets(raw) : alsoClean(maskSensitive(redactSecrets(raw)));
    buffer.push({
      scanId: ctx.scanId,
      projectId: ctx.projectId,
      stepId,
      stream,
      line: line.length > MAX_LINE ? line.slice(0, MAX_LINE) + " [truncated]" : line,
      at: ctx.clock.now(),
    });
    if (buffer.length >= FLUSH_LINES) void flush();
    else timer ??= setTimeout(() => void flush(), FLUSH_MS);
  };

  return {
    sink: (stream, line) => push(stream, line),
    system: (line) => push("system", line),
    flush,
  };
}

export interface StepOutcome<T> {
  /** One plain sentence on how the step ended. */
  summary: string;
  exitCode?: number;
  value: T;
}

/** A step failure with a sentence fit to show a person. */
export class StepError extends Error {
  exitCode: number | undefined;
  constructor(message: string, exitCode?: number) {
    super(message);
    this.name = "StepError";
    this.exitCode = exitCode;
  }
}

/** Thrown by a step that has nothing to do on this target. The step ends as skipped, with the reason, and the scan goes on. */
export class StepSkip extends Error {
  constructor(reason: string) {
    super(reason);
    this.name = "StepSkip";
  }
}

/** Run one step: mark it running, run it, record how it ended. A throw marks it failed and is rethrown. */
export async function runStep<T>(
  ctx: ScanContext,
  stepId: string,
  logger: StepLogger,
  body: () => Promise<StepOutcome<T>>,
): Promise<T> {
  await ctx.db.update(scanSteps).set({ status: "running", startedAt: ctx.clock.now() }).where(eq(scanSteps.id, stepId));
  try {
    const outcome = await body();
    await logger.flush();
    await ctx.db
      .update(scanSteps)
      .set({ status: "done", summary: outcome.summary, exitCode: outcome.exitCode ?? null, finishedAt: ctx.clock.now() })
      .where(eq(scanSteps.id, stepId));
    return outcome.value;
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    if (error instanceof StepSkip) {
      logger.system(message);
      await logger.flush();
      await ctx.db.update(scanSteps).set({ status: "skipped", summary: message, finishedAt: ctx.clock.now() }).where(eq(scanSteps.id, stepId));
      throw error;
    }
    logger.system(`Step failed: ${message}`);
    await logger.flush();
    await ctx.db
      .update(scanSteps)
      .set({
        status: "failed",
        summary: message,
        exitCode: error instanceof StepError ? (error.exitCode ?? null) : null,
        finishedAt: ctx.clock.now(),
      })
      .where(eq(scanSteps.id, stepId));
    throw error;
  }
}

/** After a failure, the steps that never started are marked skipped, not left looking queued. */
export async function skipRemainingSteps(ctx: ScanContext, reason = "Not run: an earlier step failed."): Promise<void> {
  await ctx.db
    .update(scanSteps)
    .set({ status: "skipped", summary: reason })
    .where(and(eq(scanSteps.scanId, ctx.scanId), inArray(scanSteps.status, ["queued", "running"])));
}
