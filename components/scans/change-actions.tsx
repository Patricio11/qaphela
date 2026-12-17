"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useEffect, useState, useTransition } from "react";
import { checkChangeAction, reportSettledAction } from "@/app/(app)/changes/actions";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";

/** For a person who settled a change by hand. `removes`: there was something to remove. */
export function ReportSettledDialog({ id, what, removes }: { id: string; what: string; removes: boolean }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string>();
  const [pending, startTransition] = useTransition();
  const label = removes ? "I removed it" : "I settled it";
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const note = String(new FormData(event.currentTarget).get("note") ?? "");
    startTransition(async () => {
      const result = await reportSettledAction({ id, note });
      if (!result.ok) return setError(result.error);
      setOpen(false);
      toast({ title: "Kept in the history, under your name." });
      router.refresh();
    });
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        setError(undefined);
        setOpen(next);
      }}
    >
      <DialogTrigger asChild>
        <Button size="sm" aria-label={`${label}: ${what}`}>
          {label}
        </Button>
      </DialogTrigger>
      <DialogContent title={removes ? "Did you remove it?" : "Did you settle it?"} description="Qaphela does not check this. It is shown as what you reported, and the next scan may change this target again.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <p className="font-mono text-[13px] break-all text-ink">{what}</p>
          <Textarea label="What you did or saw" name="note" maxLength={500} required error={error} hint="Kept in the history of this change and in the audit log." />
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              {label}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

/** One read as the identity that made the record. The worker does it. */
export function CheckAgainButton({ id, what, checking }: { id: string; what: string; checking: boolean }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  useEffect(() => {
    if (!checking) return;
    const timer = setInterval(() => router.refresh(), 1500);
    return () => clearInterval(timer);
  }, [checking, router]);
  return (
    <Button
      size="sm"
      disabled={pending || checking}
      aria-label={`Check again: ${what}`}
      onClick={() =>
        startTransition(async () => {
          const result = await checkChangeAction(id);
          if (result.ok) router.refresh();
          else toast({ title: "The check did not start.", detail: result.error, tone: "error" });
        })
      }
    >
      {checking ? "Checking" : "Check again"}
    </Button>
  );
}
