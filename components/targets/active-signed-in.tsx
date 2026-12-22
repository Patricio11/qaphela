"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { setActiveSignedInAction } from "@/app/(app)/targets/[id]/actions";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/components/ui/toast";

/** The yes to attack requests as the identities of a target, and taking it back. The yes is given after the whole sentence was shown. */
export function ActiveSignedInSwitch({ targetId, on, told }: { targetId: string; on: boolean; told: string }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const set = (next: boolean) =>
    startTransition(async () => {
      const result = await setActiveSignedInAction(targetId, next);
      if (!result.ok) toast({ title: "Nothing was changed.", detail: result.error, tone: "error" });
      setOpen(false);
      router.refresh();
    });
  if (on)
    return (
      <Button disabled={pending} onClick={() => set(false)}>
        Stop: signed in, only read
      </Button>
    );
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>Allow attack requests, signed in</Button>
      </DialogTrigger>
      <DialogContent title="Attack requests as the signed-in identities" description="For this target, on the Deep profile, until you stop it.">
        <p className="text-ink-2">{told}</p>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setOpen(false)}>
            Not now
          </Button>
          <Button variant="primary" disabled={pending} onClick={() => set(true)}>
            Yes, allow it for this target
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
