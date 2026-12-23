"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { saveActiveRulesAction, setActiveDeepAction, setActiveSignedInAction } from "@/app/(app)/targets/[id]/actions";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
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

/** The yes to firing destructive attack requests at the owner's own system (delete, role, permission, password). Shown only once attack requests are allowed. The real-world floor holds regardless. */
export function ActiveDeepSwitch({ targetId, on, told }: { targetId: string; on: boolean; told: string }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const set = (next: boolean) =>
    startTransition(async () => {
      const result = await setActiveDeepAction(targetId, next);
      if (!result.ok) toast({ title: "Nothing was changed.", detail: result.error, tone: "error" });
      setOpen(false);
      router.refresh();
    });
  if (on)
    return (
      <Button disabled={pending} onClick={() => set(false)}>
        Stop firing destructive requests
      </Button>
    );
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button>Also test destructive routes</Button>
      </DialogTrigger>
      <DialogContent title="Fire destructive requests at your own system" description="For this target, on the Deep profile, until you stop it.">
        <p className="text-ink-2">{told}</p>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setOpen(false)}>
            Not now
          </Button>
          <Button variant="primary" disabled={pending} onClick={() => set(true)}>
            Yes, test destructive routes on this target
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** The two lists of one target: where no attack request goes, and what may be sent to although its name is on the list of names. */
export function ActiveRulesForm({ targetId, never, may }: { targetId: string; never: string[]; may: string[] }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    startTransition(async () => {
      const result = await saveActiveRulesAction({ targetId, never: String(form.get("never") ?? ""), may: String(form.get("may") ?? "") });
      if (result.ok) toast({ title: "The lists are saved.", detail: "The next scan goes by them." });
      else toast({ title: "Nothing was changed.", detail: result.error, tone: "error" });
      router.refresh();
    });
  };
  return (
    <form onSubmit={submit} className="grid grid-cols-2 items-start gap-3 max-lg:grid-cols-1" noValidate>
      <Textarea label="Never send to" name="never" mono rows={4} defaultValue={never.join("\n")} placeholder="/reports/export" hint="The start of a path, one on a line. Nothing but a read goes there or under it, whatever it is called." />
      <Textarea label="May send to, despite the name" name="may" mono rows={4} defaultValue={may.join("\n")} placeholder="/payment/search" hint="One on a line. Opens a path that is held back for its name, such as a search with the word payment, or because its source sends a message or asks another system. What signs out or deletes stays shut." />
      <div>
        <Button type="submit" variant="secondary" disabled={pending}>
          Save the lists
        </Button>
      </div>
    </form>
  );
}
