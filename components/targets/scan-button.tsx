"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { startScanAction } from "@/app/(app)/scans/actions";
import { useDocker } from "@/components/shell/docker-status";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";

/** Starts a scan of a registered target and opens its page, where the steps run live. */
export function ScanButton({ targetId, name, busy }: { targetId: string; name: string; busy: boolean }) {
  const router = useRouter();
  const toast = useToast();
  const docker = useDocker();
  const [pending, startTransition] = useTransition();
  const blocked = docker.state === "down";
  return (
    <Button
      variant="primary"
      size="sm"
      aria-label={`Scan ${name}`}
      title={blocked ? "Blocked: Docker engine not reachable." : undefined}
      disabled={pending || busy || blocked}
      onClick={() =>
        startTransition(async () => {
          const result = await startScanAction(targetId);
          if (result.ok) router.push(`/scans/${result.value.scanId}`);
          else toast({ title: "The scan did not start.", detail: result.error, tone: "error" });
        })
      }
    >
      {busy ? "Scanning" : "Scan"}
    </Button>
  );
}
