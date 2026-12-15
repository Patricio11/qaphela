"use client";

import { useRouter } from "next/navigation";
import { useEffect, useRef, useTransition } from "react";
import { cancelScanAction } from "@/app/(app)/scans/actions";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { useToast } from "@/components/ui/toast";
import { cn } from "@/lib/cn";
import type { ScanStatus } from "@/lib/engine/types";
import { formatDuration } from "@/lib/format";
import { isLive, type ScanProgress } from "@/lib/scan/progress";
import { StepList } from "./step-list";
import { useScanProgress } from "./use-scan-progress";

export const SCAN_STATUS_WORD: Record<ScanStatus, string> = {
  queued: "Queued",
  running: "Running",
  done: "Done",
  failed: "Failed",
  cancelled: "Cancelled",
};

/** The live half of the scan page: status, cancel, and the step list with its logs. */
export function ScanLive({ initial }: { initial: ScanProgress }) {
  const router = useRouter();
  const toast = useToast();
  const progress = useScanProgress(initial.scan.id, initial) ?? initial;
  const { scan } = progress;
  const live = isLive(scan.status);
  const [pending, startTransition] = useTransition();

  // When the scan ends, ask the server for the page again: the findings and the summary are rendered there.
  const wasLive = useRef(isLive(initial.scan.status));
  useEffect(() => {
    if (wasLive.current && !live) router.refresh();
    wasLive.current = live;
  }, [live, router]);

  // Once the first step is done the images are on record. They are listed below, on the part the server renders.
  const begun = progress.steps[0]?.status === "done";
  const hadBegun = useRef(initial.steps[0]?.status === "done");
  useEffect(() => {
    if (begun && !hadBegun.current) router.refresh();
    hadBegun.current = begun;
  }, [begun, router]);

  const cancel = () =>
    startTransition(async () => {
      const result = await cancelScanAction(scan.id);
      if (!result.ok) toast({ title: "The scan was not cancelled.", detail: result.error, tone: "error" });
    });

  const failedSteps = progress.steps.filter((step) => step.status === "failed").length;
  const duration = scan.startedAt && scan.finishedAt ? formatDuration(new Date(scan.finishedAt).getTime() - new Date(scan.startedAt).getTime()) : null;

  return (
    <Panel>
      <PanelHeader
        title="Steps"
        action={
          live ? (
            <Button onClick={cancel} disabled={pending || scan.cancelRequested}>
              {scan.cancelRequested ? "Cancelling" : "Cancel scan"}
            </Button>
          ) : undefined
        }
      />
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-rule px-5 py-3" role="status">
        <p className={cn("font-medium", scan.status === "failed" ? "text-sev-high" : scan.status === "running" ? "animate-pulse-slow text-blue" : "text-ink")}>
          {SCAN_STATUS_WORD[scan.status]}
        </p>
        <p className="text-ink-2">
          Queued <LocalTime iso={scan.queuedAt} />
        </p>
        {duration ? <p className="font-mono text-[13px] text-ink-2">Took {duration}</p> : null}
        {scan.status === "queued" ? (
          <p className="text-ink-2">
            If this does not move, start the worker: <code className="font-mono text-[13px]">npm run worker</code>
          </p>
        ) : null}
      </div>
      {scan.error ? <p className="border-b border-rule px-5 py-3 break-words text-sev-high">{scan.error}</p> : null}
      {failedSteps > 0 && scan.status === "done" ? (
        <p className="border-b border-rule px-5 py-3 break-words text-ink">
          {failedSteps === 1 ? "One step failed" : `${failedSteps} steps failed`}. The scan carried on, so the results below are from the other steps only. Open the failed step to see why.
        </p>
      ) : null}
      <StepList steps={progress.steps} logs={progress.logs} />
    </Panel>
  );
}
