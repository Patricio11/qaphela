import type { ScanStatus, StepStatus } from "@/lib/engine/types";

/** What the scan page receives when it polls. Plain JSON: dates are ISO strings. */
export interface ScanProgress {
  scan: {
    id: string;
    status: ScanStatus;
    error: string | null;
    /** True once someone has asked to cancel and the worker has not stopped it yet. */
    cancelRequested: boolean;
    queuedAt: string;
    startedAt: string | null;
    finishedAt: string | null;
  };
  steps: {
    id: string;
    position: number;
    tool: string;
    title: string;
    status: StepStatus;
    summary: string | null;
    exitCode: number | null;
    startedAt: string | null;
    finishedAt: string | null;
  }[];
  logs: { id: number; stepId: string; stream: "stdout" | "stderr" | "system"; line: string }[];
}

export const isLive = (status: ScanStatus) => status === "queued" || status === "running";

const iso = (d: Date | null) => (d ? d.toISOString() : null);

/** The rows `scanProgress()` (db/queries.ts) returns, as the JSON shape above. */
export function toScanProgress(rows: {
  scan: { id: string; status: ScanStatus; error: string | null; cancelRequestedAt: Date | null; queuedAt: Date; startedAt: Date | null; finishedAt: Date | null };
  steps: {
    id: string;
    position: number;
    tool: string;
    title: string;
    status: StepStatus;
    summary: string | null;
    exitCode: number | null;
    startedAt: Date | null;
    finishedAt: Date | null;
  }[];
  logs: ScanProgress["logs"];
}): ScanProgress {
  return {
    scan: {
      id: rows.scan.id,
      status: rows.scan.status,
      error: rows.scan.error,
      cancelRequested: rows.scan.cancelRequestedAt !== null,
      queuedAt: rows.scan.queuedAt.toISOString(),
      startedAt: iso(rows.scan.startedAt),
      finishedAt: iso(rows.scan.finishedAt),
    },
    steps: rows.steps.map((s) => ({
      id: s.id,
      position: s.position,
      tool: s.tool,
      title: s.title,
      status: s.status,
      summary: s.summary,
      exitCode: s.exitCode,
      startedAt: iso(s.startedAt),
      finishedAt: iso(s.finishedAt),
    })),
    logs: rows.logs,
  };
}
