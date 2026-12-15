"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useState, useTransition } from "react";
import { checkIdentityAction, removeIdentityAction, saveIdentityAction } from "@/app/(app)/targets/[id]/actions";
import { useDocker } from "@/components/shell/docker-status";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import type { IdentitySettings } from "@/db/schema";
import { IDENTITY_KINDS, type IdentityKind } from "@/lib/engine/types";
import { KIND_INFO, TEST_ACCOUNT_CONFIRMATION } from "@/lib/identities/validate";

/** What the form is given to edit. There is no credential in it: the server never sends one back. */
export interface IdentityFormValues {
  id: string;
  label: string;
  role: string;
  kind: IdentityKind;
  settings: IdentitySettings;
  enabled: boolean;
}

const KINDS = IDENTITY_KINDS.map((kind) => ({ value: kind, label: KIND_INFO[kind].label }));

export function IdentityDialog({ targetId, inClear, identity, trigger }: { targetId: string; inClear: boolean; identity?: IdentityFormValues; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [kind, setKind] = useState<IdentityKind>(identity?.kind ?? "form");
  const [enabled, setEnabled] = useState(identity?.enabled ?? true);
  const [testAccount, setTestAccount] = useState(false);
  const settings = identity?.settings;
  const info = KIND_INFO[kind];
  const signsIn = kind === "form" || kind === "json";
  const canKeep = identity !== undefined && identity.kind === kind;

  const submit = (event: FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const text = (name: string) => String(form.get(name) ?? "");
    startTransition(async () => {
      const result = await saveIdentityAction(targetId, identity?.id ?? null, {
        label: text("label"),
        role: text("role"),
        kind,
        username: text("username"),
        secret: text("secret"),
        headerName: text("headerName"),
        loginPath: text("loginPath"),
        usernameField: text("usernameField"),
        passwordField: text("passwordField"),
        tokenField: text("tokenField"),
        checkPath: text("checkPath"),
        checkText: text("checkText"),
        avoidPaths: text("avoidPaths"),
        enabled,
        testAccount,
      });
      if (result.ok) {
        setErrors({});
        setOpen(false);
        setTestAccount(false);
        toast({ title: identity ? "Identity saved." : "Identity added.", detail: "Check the sign-in before you scan." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        if (!result.fieldErrors) toast({ title: "The identity was not saved.", detail: result.error, tone: "error" });
      }
    });
  };

  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title={identity ? "Edit identity" : "New identity"} description="A test account the scan signs in with, to see what a signed-in user sees. Signed in, a scan only reads.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate autoComplete="off">
          <div className="grid grid-cols-2 gap-4 max-sm:grid-cols-1">
            <Input label="Label" name="label" placeholder="user A" defaultValue={identity?.label} error={errors.label} />
            <Input label="Role" name="role" placeholder="user" defaultValue={identity?.role} error={errors.role} />
          </div>
          <Select label="How it signs in" options={KINDS} value={kind} onValueChange={(value) => setKind(value as IdentityKind)} error={errors.kind} hint={info.hint} />

          {signsIn ? (
            <>
              <Input label="Sign-in address" name="loginPath" mono placeholder={kind === "form" ? "/login" : "/api/login"} defaultValue={settings?.loginPath} error={errors.loginPath} hint="A path on the target." />
              <div className="grid grid-cols-2 gap-4 max-sm:grid-cols-1">
                <Input label="Username field" name="usernameField" mono defaultValue={settings?.usernameField ?? "email"} error={errors.usernameField} />
                <Input label="Password field" name="passwordField" mono defaultValue={settings?.passwordField ?? "password"} error={errors.passwordField} />
              </div>
              <Input label="Username or email" name="username" defaultValue={settings?.username} error={errors.username} autoComplete="off" />
            </>
          ) : null}
          {kind === "json" ? (
            <Input label="Where the token is (optional)" name="tokenField" mono placeholder="data.token" defaultValue={settings?.tokenField} error={errors.tokenField} hint="In the JSON answer. Left empty, the usual places are tried. Not needed when the app sets a cookie." />
          ) : null}
          {kind === "header" ? <Input label="Header name" name="headerName" mono defaultValue={settings?.headerName ?? "Authorization"} error={errors.headerName} /> : null}

          <Input
            label={info.secretLabel}
            name="secret"
            type="password"
            mono
            // "new-password" keeps a browser from filling in, or offering to save, a real one.
            autoComplete="new-password"
            error={errors.secret}
            hint={
              canKeep
                ? "Leave empty to keep the saved one. It is never shown again."
                : kind === "header"
                  ? "The whole value, for example Bearer and the token. Encrypted before it is saved, and never shown again."
                  : kind === "cookie"
                    ? "As the browser sends it: name=value; name=value. Encrypted before it is saved, and never shown again."
                    : "Encrypted before it is saved, and never shown again."
            }
          />
          {inClear ? (
            <p className="rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3 text-ink">
              <span className="font-medium">This target is plain http.</span> The credential crosses the network unencrypted each time a scan signs in.
            </p>
          ) : null}

          <Input label="Signed-in check" name="checkPath" mono placeholder="/account" defaultValue={settings?.checkPath} error={errors.checkPath} hint="An address that opens only when signed in. It tells the scan whether the session still works." />
          <Input label="Text on that page (optional)" name="checkText" placeholder="Signed in as" defaultValue={settings?.checkText} error={errors.checkText} hint="Needed when the address also opens for a visitor, with other content." />
          <Textarea
            label="Never open (optional)"
            name="avoidPaths"
            mono
            rows={2}
            defaultValue={settings?.avoidPaths?.join("\n")}
            error={errors.avoidPaths}
            hint="Paths, one per line. Addresses that look like they sign out, delete, cancel or reset are never opened while signed in."
          />
          <Checkbox label="Use this identity in scans" checked={enabled} onCheckedChange={setEnabled} />
          <Checkbox label={TEST_ACCOUNT_CONFIRMATION} checked={testAccount} onCheckedChange={setTestAccount} error={errors.testAccount} />
          <div className="flex justify-end gap-2">
            <Button onClick={() => setOpen(false)}>Cancel</Button>
            <Button type="submit" variant="primary" disabled={pending}>
              {identity ? "Save identity" : "Add identity"}
            </Button>
          </div>
        </form>
      </DialogContent>
    </Dialog>
  );
}

export function RemoveIdentityDialog({ id, label }: { id: string; label: string }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const remove = () =>
    startTransition(async () => {
      const result = await removeIdentityAction(id);
      if (result.ok) {
        setOpen(false);
        toast({ title: `Removed ${label}.` });
        router.refresh();
      } else toast({ title: "The identity was not removed.", detail: result.error, tone: "error" });
    });
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>
        <Button size="sm" variant="ghost" aria-label={`Remove identity ${label}`}>
          Remove
        </Button>
      </DialogTrigger>
      <DialogContent title={`Remove ${label}?`} description="The saved credential is deleted. What past scans saw as this identity stays.">
        <div className="flex justify-end gap-2">
          <Button onClick={() => setOpen(false)}>Keep it</Button>
          <Button variant="primary" onClick={remove} disabled={pending}>
            Remove identity
          </Button>
        </div>
      </DialogContent>
    </Dialog>
  );
}

/** Try the sign-in without a scan. While the worker is at it the page refreshes itself. */
export function CheckIdentityButton({ id, label, checking }: { id: string; label: string; checking: boolean }) {
  const router = useRouter();
  const toast = useToast();
  const docker = useDocker();
  const [pending, startTransition] = useTransition();
  useEffect(() => {
    if (!checking) return;
    const timer = setInterval(() => router.refresh(), 1500);
    return () => clearInterval(timer);
  }, [checking, router]);
  const blocked = docker.state === "down";
  return (
    <Button
      size="sm"
      aria-label={`Check the sign-in of ${label}`}
      title={blocked ? "Blocked: Docker engine not reachable." : undefined}
      disabled={pending || checking || blocked}
      onClick={() =>
        startTransition(async () => {
          const result = await checkIdentityAction(id);
          if (result.ok) router.refresh();
          else toast({ title: "The check did not start.", detail: result.error, tone: "error" });
        })
      }
    >
      {checking ? "Checking" : "Check sign-in"}
    </Button>
  );
}
