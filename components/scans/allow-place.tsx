"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { allowPlaceAction, removeAllowanceAction } from "@/app/(app)/scans/[id]/actions";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";

/** Allow a route, or a file that routes share, although its source changes something. */
export function AllowPlaceDialog({ scanId, place, covers, writes, ways = [] }: { scanId: string; place: string; covers: number; writes: string[]; /** How the code of the route comes to its writes, in sentences. */ ways?: string[] }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [error, setError] = useState<string>();
  const [pending, startTransition] = useTransition();
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const reason = String(new FormData(event.currentTarget).get("reason") ?? "");
    startTransition(async () => {
      const result = await allowPlaceAction({ scanId, place, reason });
      if (!result.ok) return setError(result.error);
      setOpen(false);
      toast({ title: "Allowed from the next scan on.", detail: "You can take it back on the page of the target." });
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
        <Button size="sm" className="font-sans" aria-label={`Allow ${place}`}>
          Allow
        </Button>
      </DialogTrigger>
      <DialogContent title="Let scans open this?" description="A scan will open it, perhaps many times and as every identity. Each time it makes the changes below on the target. Allow it only if they are harmless there.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <p className="font-mono text-[13px] break-all text-ink">
            {place}
            {covers > 1 ? <span className="font-sans text-ink-2">, on {covers} routes</span> : null}
          </p>
          <ul aria-label="What it changes" className="max-h-48 overflow-y-auto font-mono text-[13px] break-all text-ink-2">
            {writes.map((write) => (
              <li key={write}>{write}</li>
            ))}
          </ul>
          {ways.length > 0 ? (
            <ul aria-label="How the route comes to it" className="max-h-32 overflow-y-auto text-[13px] break-words text-ink-2">
              {ways.map((way) => (
                <li key={way}>{way}</li>
              ))}
            </ul>
          ) : null}
          <Textarea label="Reason" name="reason" maxLength={500} required error={error} hint="Kept in the audit log. If the source does anything else there later, it is refused again." />
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              Allow it
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RemoveAllowanceButton({ id, place }: { id: string; place: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={pending}
      aria-label={`Stop allowing ${place}`}
      onClick={() =>
        startTransition(async () => {
          const result = await removeAllowanceAction(id);
          if (result.ok) {
            toast({ title: "The next scan refuses it again." });
            router.refresh();
          } else toast({ title: "It was not removed.", detail: result.error, tone: "error" });
        })
      }
    >
      Remove
    </Button>
  );
}
