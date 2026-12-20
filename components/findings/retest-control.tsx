"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { retestFindingAction } from "@/app/(app)/scans/actions";
import { Approve } from "@/components/targets/scan-button";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/components/ui/toast";
import type { ApprovalInput } from "@/lib/containment/approval-words";
import type { ChangeOffer } from "@/lib/containment/check";

/**
 * Starts a retest of one finding and opens the page where its steps run. `offer`: the retest changes the target, so
 * it is asked first, every time. There is no retest of such a step without the changes: the other way on starts nothing.
 */
export function RetestControl({ findingId, offer }: { findingId: string; offer?: ChangeOffer }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const start = (approval?: ApprovalInput) =>
    startTransition(async () => {
      const result = await retestFindingAction(findingId, approval);
      if (result.ok) router.push(`/scans/${result.value.scanId}`);
      else {
        toast({ title: "The retest was not started.", detail: result.error, tone: "error" });
        // What was shown may not be what is there any more: the page is read again before it is asked again.
        if (offer) {
          setOpen(false);
          router.refresh();
        }
      }
    });
  const button = (
    <Button variant="secondary" onClick={offer ? undefined : () => start()} disabled={pending}>
      Test this finding again
    </Button>
  );
  if (!offer) return button;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{button}</DialogTrigger>
      <DialogContent title="This retest changes the target" description="You approve it for this one retest, or nothing is started.">
        {/* Made again each time it opens, so no box is ever ticked already. */}
        <Approve offer={offer} pending={pending} start={(approval) => (approval ? start(approval) : setOpen(false))} without="Do not test again" unticked="Tick this, or do not start the retest." />
      </DialogContent>
    </Dialog>
  );
}
