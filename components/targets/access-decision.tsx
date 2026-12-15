"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { decideAccessAction } from "@/app/(app)/targets/[id]/access/actions";
import { Button } from "@/components/ui/button";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Select } from "@/components/ui/select";
import { useToast } from "@/components/ui/toast";
import { EXPECTATIONS, type Expectation } from "@/lib/engine/access";
import { EXPECTED_WORD } from "@/lib/findings/access-view";

export interface DecisionReader {
  subject: string | null;
  label: string;
  /** What happened in the last scan, in words. */
  happened: string;
  decided: Expectation | null;
  proposed: Expectation | null;
}

const UNDECIDED = "undecided";

export function AccessDecisionDialog({ targetId, route, readers }: { targetId: string; route: string; readers: DecisionReader[] }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const start = () => readers.map((reader) => reader.decided ?? UNDECIDED);
  const [values, setValues] = useState<string[]>(start);

  const submit = (event: FormEvent) => {
    event.preventDefault();
    startTransition(async () => {
      const result = await decideAccessAction({
        targetId,
        route,
        decisions: readers.map((reader, i) => ({ subject: reader.subject, expected: EXPECTATIONS.find((e) => e === values[i]) ?? null })),
      });
      if (result.ok) {
        setOpen(false);
        toast({ title: "Decision saved.", detail: "The next scan goes by it. Findings already made keep their status until you change it." });
        router.refresh();
      } else toast({ title: "The decision was not saved.", detail: result.error, tone: "error" });
    });
  };

  return (
    <Dialog
      open={open}
      onOpenChange={(next) => {
        if (next) setValues(start());
        setOpen(next);
      }}
    >
      <DialogTrigger asChild>
        <Button size="sm" aria-label={`Decide who may open ${route}`}>
          Decide
        </Button>
      </DialogTrigger>
      <DialogContent title="Who may open this?" description="Say what should happen. For an address that holds one person's record, the question is whether this reader may open somebody else's.">
        <form onSubmit={submit} className="flex flex-col gap-4">
          <p className="font-mono text-[13px] break-all text-ink">{route}</p>
          {readers.map((reader, i) => (
            <Select
              key={reader.subject ?? ""}
              label={reader.label}
              value={values[i] ?? UNDECIDED}
              onValueChange={(value) => setValues((before) => before.map((old, at) => (at === i ? value : old)))}
              options={[{ value: UNDECIDED, label: "Not decided" }, ...EXPECTATIONS.map((value) => ({ value, label: EXPECTED_WORD[value] }))]}
              hint={`Last scan: ${reader.happened}.${reader.proposed ? ` Qaphela suggests: ${EXPECTED_WORD[reader.proposed].toLowerCase()}.` : ""}`}
            />
          ))}
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              Save decision
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}
