"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useRef, useState, useTransition } from "react";
import { removeTargetAction, saveTargetAction } from "@/app/(app)/targets/actions";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import type { Profile } from "@/lib/engine/types";
import { DEFAULT_BUDGET } from "@/lib/scan/budget";
import { AVAILABLE_PROFILES, DEEP_CONFIRMATION, DISPOSABLE_CONFIRMATION, PROFILE_INFO } from "@/lib/targets/validate";

export interface TargetFormValues {
  id: string;
  name: string;
  baseUrl: string;
  pathPrefixes: string;
  overrideNames: string;
  profile: string;
  notes: string;
  disposable: boolean;
  containerName: string;
  requestBudget: string;
}

const PROFILE_OPTIONS = AVAILABLE_PROFILES.map((profile) => ({ value: profile, label: PROFILE_INFO[profile].label }));

export function TargetDialog({ target, trigger }: { target?: TargetFormValues; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [profile, setProfile] = useState(target?.profile ?? "standard");
  // Never pre-ticked, not even when editing a target that is already Deep: the confirmation is made each time.
  const [deepConfirmed, setDeepConfirmed] = useState(false);
  // A setting and not a confirmation of this save, so it shows what is stored. It holds for the address it was ticked for.
  const [disposable, setDisposable] = useState(target?.disposable ?? false);
  const [disposableFor, setDisposableFor] = useState(target?.baseUrl ?? "");
  const formRef = useRef<HTMLFormElement>(null);
  const tickDisposable = (on: boolean) => {
    setDisposable(on);
    if (on && formRef.current) setDisposableFor(String(new FormData(formRef.current).get("baseUrl") ?? ""));
  };

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const text = (name: string) => String(form.get(name) ?? "");
    startTransition(async () => {
      const result = await saveTargetAction({
        id: target?.id,
        name: text("name"),
        baseUrl: text("baseUrl"),
        pathPrefixes: text("pathPrefixes"),
        overrideNames: text("overrideNames"),
        profile,
        notes: text("notes"),
        deepConfirmed,
        disposable,
        disposableFor,
        containerName: text("containerName"),
        requestBudget: text("requestBudget"),
      });
      if (result.ok) {
        setErrors({});
        setOpen(false);
        setDeepConfirmed(false);
        toast({ title: target ? "Target saved." : "Target registered." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        if (!result.fieldErrors) toast({ title: "The target was not saved.", detail: result.error, tone: "error" });
      }
    });
  };

  const info = PROFILE_INFO[profile as keyof typeof PROFILE_INFO];
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent
        title={target ? "Edit target" : "New target"}
        description="A scan can only touch what is registered here. Register only an application you own or are authorised to test."
      >
        <form ref={formRef} onSubmit={submit} className="flex flex-col gap-4" noValidate>
          <Input label="Name" name="name" defaultValue={target?.name} error={errors.name} autoComplete="off" required />
          <Input
            label="Base URL"
            name="baseUrl"
            mono
            placeholder="http://localhost:3000"
            defaultValue={target?.baseUrl}
            error={errors.baseUrl}
            hint="The scan may reach this host and port and no other. A localhost address means this machine, and so does a name its hosts file gives to 127.0.0.1."
            autoComplete="off"
            inputMode="url"
            required
          />
          <Textarea
            label="Path scope (optional)"
            name="pathPrefixes"
            mono
            rows={2}
            placeholder="/"
            defaultValue={target?.pathPrefixes}
            error={errors.pathPrefixes}
            hint="Path prefixes the scan stays under, one per line. Leave empty for everything under the base URL's path."
          />
          <Textarea
            label="Routing headers and fields of your own (optional)"
            name="overrideNames"
            mono
            rows={2}
            placeholder="X-Acme-Action"
            defaultValue={target?.overrideNames}
            error={errors.overrideNames}
            hint="Does your application read a method, a path or a site from a header or field of its own? Enter the names, one per line. The usual ones are known. A scan cannot use them to leave the scope."
          />
          <Select label="Profile" options={PROFILE_OPTIONS} value={profile} onValueChange={setProfile} error={errors.profile} hint={info?.runs} />
          {info?.intrusive ? (
            <div className="flex flex-col gap-3 rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3">
              <p className="text-ink">
                <span className="font-medium">Deep is intrusive.</span> It sends attack-shaped requests to find injection, cross-site scripting and request forgery. It never runs a check meant to
                destroy data or overload the target, but any active probing can leave test values in logs or trip an alarm. Use it only on a target you control.
              </p>
              <Checkbox label={DEEP_CONFIRMATION} checked={deepConfirmed} onCheckedChange={setDeepConfirmed} error={errors.deepConfirmed} />
            </div>
          ) : null}
          <Input
            label="Most requests in one scan (optional)"
            name="requestBudget"
            mono
            inputMode="numeric"
            placeholder={String(DEFAULT_BUDGET[profile as Profile] ?? "")}
            defaultValue={target?.requestBudget}
            error={errors.requestBudget}
            hint={`Left empty, a scan may send ${(DEFAULT_BUDGET[profile as Profile] ?? 0).toLocaleString("en-US")} requests on this profile, which is more than a scan usually sends. Once that many were sent the proxy refuses the rest and the steps still to come do not run. Signing in and removing test records are not counted.`}
            autoComplete="off"
          />
          <Input
            label="Docker container (optional)"
            name="containerName"
            mono
            placeholder="shop-test"
            defaultValue={target?.containerName}
            error={errors.containerName}
            hint="The name of the container that the application runs in. Tests that change something need it: Qaphela then checks whether the container is cut off from everything else. Naming it proves nothing by itself."
            autoComplete="off"
          />
          <div role="group" aria-label="Write tests" className="flex flex-col gap-3 rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3">
            <p className="text-ink">
              <span className="font-medium">Disposable target.</span> Leave this off unless losing everything on the target would not matter. It is separate from the profile: Deep does not turn it on. It permits nothing by itself: the
              tests also need a container whose containment was verified, requests you confirm one by one, and your approval for each scan. For a container on an internal Docker network a scan then also reads what the container itself sends, such as a password sent without encryption.
            </p>
            <Checkbox label={DISPOSABLE_CONFIRMATION} checked={disposable} onCheckedChange={tickDisposable} error={errors.disposable} />
          </div>
          <Textarea label="Notes (optional)" name="notes" defaultValue={target?.notes} error={errors.notes} />
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              {target ? "Save target" : "Register target"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RemoveTargetDialog({ id, name }: { id: string; name: string }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const remove = () =>
    startTransition(async () => {
      const result = await removeTargetAction(id);
      if (result.ok) {
        setOpen(false);
        toast({ title: `Removed ${name}.` });
        router.refresh();
      } else {
        toast({ title: "The target was not removed.", detail: result.error, tone: "error" });
      }
    });
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="ghost" aria-label={`Remove target ${name}`}>
          Remove
        </Button>
      </DialogTrigger>
      <DialogContent title={`Remove ${name}?`} description="This also deletes the target's scans and findings. The history of changes to it stays. It cannot be undone.">
        <div className="flex justify-end gap-2">
          <Button onClick={() => setOpen(false)}>Keep it</Button>
          <Button variant="primary" onClick={remove} disabled={pending}>
            Remove target
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}
