"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, useState, useTransition } from "react";
import { setFindingStatusAction } from "@/app/(app)/findings/actions";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import { FINDING_STATUSES, type FindingStatus } from "@/lib/engine/types";
import { NOTE_REQUIRED, STATUS_WORD } from "@/lib/findings/view";

const OPTIONS = FINDING_STATUSES.map((status) => ({ value: status, label: STATUS_WORD[status] }));

const MEANING: Record<FindingStatus, string> = {
  new: "Nobody has looked at it yet.",
  triaged: "Someone has read it and it is worth working on.",
  confirmed: "It has been checked by hand and it is real.",
  false_positive: "The tool was wrong. It stays out of the open counts, and stays that way on later scans.",
  accepted: "It is real and the risk is accepted. It stays out of the open counts.",
  fixed: "It has been fixed. If a later scan finds it again, it reopens on its own.",
};

/** DESIGN.md section 6: a finding's state, changed by a person, with a note for the suppressing ones. */
export function StatusControl({ findingId, current }: { findingId: string; current: FindingStatus }) {
  const router = useRouter();
  const toast = useToast();
  const [status, setStatus] = useState<FindingStatus>(current);
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | undefined>();
  const [pending, startTransition] = useTransition();
  const needsNote = NOTE_REQUIRED.includes(status);

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    startTransition(async () => {
      const result = await setFindingStatusAction({ id: findingId, status, note });
      if (result.ok) {
        setNote("");
        setError(undefined);
        toast({ title: `Marked ${STATUS_WORD[status].toLowerCase()}.` });
        router.refresh();
      } else {
        setError(result.fieldErrors?.note);
        if (!result.fieldErrors) toast({ title: "The status was not changed.", detail: result.error, tone: "error" });
      }
    });
  };

  return (
    <form onSubmit={submit} className="flex flex-col gap-4 px-5 py-4" noValidate>
      <Select label="Status" options={OPTIONS} value={status} onValueChange={(value) => setStatus(value as FindingStatus)} hint={MEANING[status]} />
      <Textarea
        label={needsNote ? "Note (required)" : "Note (optional)"}
        value={note}
        onChange={(event) => setNote(event.target.value)}
        error={error}
        hint={needsNote ? "Why. The next person to read this finding will need it." : undefined}
        rows={3}
      />
      <div className="flex justify-end">
        <Button type="submit" variant="primary" disabled={pending || status === current}>
          Save status
        </Button>
      </div>
    </form>
  );
}
