"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useState, useTransition } from "react";
import { confirmRecoveryAction, removeRecoveryAction } from "@/app/(app)/targets/[id]/writes/actions";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select, type SelectOption } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import { RECOVERY_CONFIRMATION, type RecoveryInput } from "@/lib/writes/recovery-input";

const TYPES = [
  { value: "json", label: "JSON" },
  { value: "form", label: "Form" },
];
const TOKEN_PLACES = [
  { value: "query", label: "A parameter of the link" },
  { value: "path", label: "The last part of the link" },
  { value: "code", label: "A number in the text" },
];

export function RecoveryDialog({ targetId, initial, identities, trigger }: { targetId: string; initial: RecoveryInput; identities: SelectOption[]; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [input, setInput] = useState(initial);
  // Never pre-ticked: whatever was changed has to be confirmed again.
  const [confirmed, setConfirmed] = useState(false);
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [problem, setProblem] = useState<string>();
  const set = (name: keyof RecoveryInput) => (value: string) => {
    setInput((before) => ({ ...before, [name]: value }));
    setConfirmed(false);
    setProblem(undefined);
  };
  const field = (name: keyof RecoveryInput) => ({ name, value: input[name], onChange: (event: { target: { value: string } }) => set(name)(event.target.value), error: errors[name], autoComplete: "off" });
  const submit = (event: FormEvent) => {
    event.preventDefault();
    startTransition(async () => {
      const result = await confirmRecoveryAction(targetId, input, confirmed);
      if (result.ok) {
        setErrors({});
        setProblem(undefined);
        setOpen(false);
        toast({ title: "Account recovery confirmed." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        setProblem(result.fieldErrors ? undefined : result.error);
      }
    });
  };
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title="Account recovery" description="{email}, {token} and {password} stand for what Qaphela fills in. The passwords are made up and never kept.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <Input label="Throwaway account" mono {...field("email")} placeholder="throwaway@example.com" hint="Its address has to be at example.com, or end in .test or .example, so it can never be a person's." />
          <Input label="Second throwaway account (optional)" mono {...field("second")} placeholder="second@example.com" hint="To see whether a token of the first account works for another." />
          <Input label="Mailbox" mono {...field("mailbox")} hint="A Mailpit on the same network as the target, by the name of its container. Qaphela only reads the messages to these accounts." />
          <Select label="The account signs in like" options={identities} value={input.identityId} onValueChange={set("identityId")} error={errors.identityId} />
          <Input label="Ask for a reset: POST to" mono {...field("requestPath")} />
          <Select label="Ask for a reset: sent as" options={TYPES} value={input.requestType} onValueChange={set("requestType")} />
          <Textarea label="Ask for a reset: fields" mono rows={3} {...field("requestFields")} />
          <Select label="Where the message has the token" options={TOKEN_PLACES} value={input.tokenPlace} onValueChange={set("tokenPlace")} />
          {input.tokenPlace === "query" ? <Input label="Name of the parameter" mono {...field("tokenName")} /> : null}
          <Input label="Set the password: POST to" mono {...field("resetPath")} hint="The address the form or the page sends to. It may hold {token}." />
          <Select label="Set the password: sent as" options={TYPES} value={input.resetType} onValueChange={set("resetType")} />
          <Textarea label="Set the password: fields" mono rows={5} {...field("resetFields")} />
          <Input label="A token ends after (minutes, optional)" inputMode="numeric" {...field("lifetimeMinutes")} hint="Up to 60 the scan waits that long and then tries an unused token. From 61 to 10080 (a week) it leaves a token in the test mailbox, and the first scan after that time tries it." />
          {input.tokenPlace === "code" ? <Input label="Wrong codes to try (optional)" inputMode="numeric" {...field("wrongCodes")} hint="From 10 to 100, to see whether the application sets a limit. Without a number it is 10." /> : null}
          <div className="flex flex-col gap-3 rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3">
            <p className="text-ink">Set the application to send its mail to the mailbox above, and to nothing else. Qaphela also asks for resets of made-up addresses at the same domain.</p>
            <Checkbox label={RECOVERY_CONFIRMATION} checked={confirmed} onCheckedChange={setConfirmed} error={errors.confirmed} />
          </div>
          {problem ? (
            <p role="alert" className="break-words text-sev-high">
              {problem}
            </p>
          ) : null}
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              Confirm recovery
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RemoveRecoveryButton({ targetId }: { targetId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      size="sm"
      variant="ghost"
      disabled={pending}
      aria-label="Remove account recovery"
      onClick={() =>
        startTransition(async () => {
          const result = await removeRecoveryAction(targetId);
          if (result.ok) {
            toast({ title: "Account recovery removed." });
            router.refresh();
          } else toast({ title: "Account recovery was not removed.", detail: result.error, tone: "error" });
        })
      }
    >
      Remove
    </Button>
  );
}
