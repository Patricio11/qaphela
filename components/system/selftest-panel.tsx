"use client";

import { useState, useTransition } from "react";
import { startSelfTestAction } from "@/app/(app)/integrations/actions";
import { StepList } from "@/components/scans/step-list";
import { useScanProgress } from "@/components/scans/use-scan-progress";
import { useDocker } from "@/components/shell/docker-status";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { useToast } from "@/components/ui/toast";
import { isLive, type ScanProgress } from "@/lib/scan/progress";

const VERDICT: Record<ScanProgress["scan"]["status"], string> = {
  queued: "Queued. Waiting for the worker.",
  running: "Running.",
  done: "Passed.",
  failed: "Failed.",
  cancelled: "Cancelled.",
};

export function SelfTestPanel({ initial }: { initial: ScanProgress | null }) {
  const docker = useDocker();
  const toast = useToast();
  const [scanId, setScanId] = useState(initial?.scan.id ?? null);
  const [pending, startTransition] = useTransition();
  const progress = useScanProgress(scanId, initial);
  const live = progress ? isLive(progress.scan.status) : false;

  const run = () =>
    startTransition(async () => {
      const result = await startSelfTestAction();
      if (result.ok) setScanId(result.value.scanId);
      else toast({ title: "The self-test did not start.", detail: result.error, tone: "error" });
    });

  const blocked =
    docker.state === "down" ? "Blocked: Docker engine not reachable. Start Docker Desktop." : null;

  return (
    <Panel>
      <PanelHeader
        title="Self-test"
        note="Runs a sandboxed container, then proves the egress proxy lets the registered endpoint through and refuses an off-scope host."
        action={
          <Button variant="primary" onClick={run} disabled={pending || live || blocked !== null}>
            {live ? "Running" : "Run self-test"}
          </Button>
        }
      />
      {blocked ? <p className="border-b border-rule px-5 py-3 text-ink-2">{blocked}</p> : null}
      {progress ? (
        <>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-b border-rule px-5 py-3">
            <p className={progress.scan.status === "failed" ? "font-medium text-sev-high" : "font-medium text-ink"}>
              {VERDICT[progress.scan.status]}
            </p>
            <p className="text-ink-2">
              Queued <LocalTime iso={progress.scan.queuedAt} />
            </p>
            {progress.scan.status === "queued" ? (
              <p className="text-ink-2">
                If this does not move, start the worker: <code className="font-mono text-[13px]">npm run worker</code>
              </p>
            ) : null}
          </div>
          {progress.scan.error ? <p className="border-b border-rule px-5 py-3 text-sev-high">{progress.scan.error}</p> : null}
          <StepList steps={progress.steps} logs={progress.logs} />
        </>
      ) : (
        <p className="px-5 py-4 text-ink-2">No self-test has run yet. Run one to check this machine can scan.</p>
      )}
    </Panel>
  );
}
