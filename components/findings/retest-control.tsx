"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { retestFindingAction } from "@/app/(app)/scans/actions";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";

/** Starts a retest of one finding and opens the page where its steps run. */
export function RetestControl({ findingId }: { findingId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const start = () =>
    startTransition(async () => {
      const result = await retestFindingAction(findingId);
      if (result.ok) router.push(`/scans/${result.value.scanId}`);
      else toast({ title: "The retest was not started.", detail: result.error, tone: "error" });
    });
  return (
    <Button variant="secondary" onClick={start} disabled={pending}>
      Test this finding again
    </Button>
  );
}
