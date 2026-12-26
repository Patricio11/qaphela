"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { setUncontainedAction } from "@/app/(app)/targets/[id]/actions";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { useToast } from "@/components/ui/toast";

/**
 * Level 3: the declaration that a target is a test system outside Docker, and taking it back. The yes is
 * given after the whole sentence was shown, and only with the box ticked.
 */
export function UncontainedSwitch({ targetId, on, told, box }: { targetId: string; on: boolean; told: string; box: string }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [ticked, setTicked] = useState(false);
  const [pending, startTransition] = useTransition();
  const set = (next: boolean) =>
    startTransition(async () => {
      const result = await setUncontainedAction(targetId, next);
      if (!result.ok) toast({ title: "Nothing was changed.", detail: result.error, tone: "error" });
      setOpen(false);
      setTicked(false);
      router.refresh();
    });
  if (on)
    return (
      <Button disabled={pending} onClick={() => set(false)}>
        Take it back: changes only in a checked container
      </Button>
    );
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>Declare a test system outside Docker</Button>
      </DialogTrigger>
      <DialogContent title="A test system outside Docker" description="For this target, until you take it back. Each scan still asks before it changes anything.">
        <p className="text-ink-2">{told}</p>
        <div className="mt-4">
          <Checkbox label={box} checked={ticked} onCheckedChange={setTicked} />
        </div>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setOpen(false)}>
            Not now
          </Button>
          <Button variant="primary" disabled={pending || !ticked} onClick={() => set(true)}>
            Yes, this is a test system
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
