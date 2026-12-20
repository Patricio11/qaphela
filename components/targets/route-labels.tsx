"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useRef, useState, useTransition } from "react";
import { addRouteLabelAction, removeRouteLabelAction } from "@/app/(app)/targets/[id]/actions";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import { LABEL_KINDS, LABEL_WORD } from "@/lib/engine/impact";

const OPTIONS = LABEL_KINDS.map((kind) => ({ value: kind, label: LABEL_WORD[kind] }));

/** Label a route of the target for what matters there. Only a person does this. */
export function RouteLabelForm({ targetId }: { targetId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  const [kind, setKind] = useState<string>(LABEL_KINDS[0]);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const formRef = useRef<HTMLFormElement>(null);
  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    startTransition(async () => {
      const result = await addRouteLabelAction({ targetId, kind, route: String(form.get("route") ?? ""), note: String(form.get("note") ?? "") });
      if (result.ok) {
        setErrors({});
        // Only the words are cleared. What matters there stays as it was chosen: the next route is often of the same kind.
        for (const name of ["route", "note"]) {
          const field = formRef.current?.elements.namedItem(name);
          if (field instanceof HTMLInputElement) field.value = "";
        }
        toast({ title: "The route is labelled." });
        router.refresh();
      } else if (result.fieldErrors) setErrors(result.fieldErrors);
      else toast({ title: "The route was not labelled.", detail: result.error, tone: "error" });
    });
  };
  return (
    <form ref={formRef} onSubmit={submit} className="grid grid-cols-[180px_minmax(0,1fr)_minmax(0,1fr)_auto] items-start gap-3 max-lg:grid-cols-1" noValidate>
      <Select label="What matters there" options={OPTIONS} value={kind} onValueChange={setKind} error={errors.kind} />
      <Input label="Route" name="route" mono placeholder="/checkout" error={errors.route} hint="Everything at this path and under it. A part that stands for any value is * or a name in braces: /orders/{id}/pay." autoComplete="off" />
      <Input label="Note (optional)" name="note" error={errors.note} autoComplete="off" />
      <div className="pt-[26px] max-lg:pt-0">
        <Button type="submit" variant="secondary" disabled={pending}>
          Label route
        </Button>
      </div>
    </form>
  );
}

export function RemoveRouteLabelButton({ id, route, word }: { id: string; route: string; word: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={pending}
      aria-label={`Remove the label ${word} from ${route}`}
      onClick={() =>
        startTransition(async () => {
          const result = await removeRouteLabelAction(id);
          if (result.ok) {
            toast({ title: "The label was removed." });
            router.refresh();
          } else toast({ title: "It was not removed.", detail: result.error, tone: "error" });
        })
      }
    >
      Remove
    </Button>
  );
}
