"use client";

import { useRouter } from "next/navigation";
import { type FormEvent, type ReactNode, useEffect, useState, useTransition } from "react";
import { checkIdentityAction, closeSignInWindowAction, openSignInWindowAction, removeIdentityAction, saveIdentityAction } from "@/app/(app)/targets/[id]/actions";
import { useDocker } from "@/components/shell/docker-status";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Textarea } from "@/components/ui/textarea";
import { useToast } from "@/components/ui/toast";
import type { HandSignIn, IdentitySettings } from "@/db/schema";
import { IDENTITY_KINDS, type IdentityKind } from "@/lib/engine/types";
import { KIND_INFO, TEST_ACCOUNT_CONFIRMATION } from "@/lib/identities/validate";

/** What the form is given to edit. There is no credential in it: the server never sends one back. */
export interface IdentityFormValues {
  id: string;
  label: string;
  role: string;
  kind: IdentityKind;
  settings: IdentitySettings;
  hasOtp: boolean;
  enabled: boolean;
}

const KINDS = IDENTITY_KINDS.map((kind) => ({ value: kind, label: KIND_INFO[kind].label }));

const LOGOUT_METHODS = ["GET", "POST"].map((method) => ({ value: method, label: method }));

export function IdentityDialog({ targetId, inClear, identity, trigger }: { targetId: string; inClear: boolean; identity?: IdentityFormValues; trigger: ReactNode }) {
  const router = useRouter();
  const toast = useToast();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const [errors, setErrors] = useState<Record<string, string>>({});
  const [kind, setKind] = useState<IdentityKind>(identity?.kind ?? "form");
  const [enabled, setEnabled] = useState(identity?.enabled ?? true);
  const [otp, setOtp] = useState(identity?.hasOtp ?? false);
  const [testAccount, setTestAccount] = useState(false);
  const [logoutMethod, setLogoutMethod] = useState<string>(identity?.settings.logoutMethod ?? "POST");
  const settings = identity?.settings;
  const info = KIND_INFO[kind];
  const signsIn = kind === "form" || kind === "json";
  const canKeep = identity !== undefined && identity.kind === kind;

  // The dialog outlives each use of it, so it is put back to the saved values, and not to what was chosen last time.
  const show = (next: boolean) => {
    if (next) {
      setKind(identity?.kind ?? "form");
      setOtp(identity?.hasOtp ?? false);
      setEnabled(identity?.enabled ?? true);
      setTestAccount(false);
      setLogoutMethod(identity?.settings.logoutMethod ?? "POST");
      setErrors({});
    }
    setOpen(next);
  };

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
        otp: otp && signsIn,
        otpSecret: text("otpSecret"),
        otpField: text("otpField"),
        otpPath: text("otpPath"),
        checkPath: text("checkPath"),
        checkText: text("checkText"),
        avoidPaths: text("avoidPaths"),
        logoutPath: text("logoutPath"),
        logoutMethod,
        markers: text("markers"),
        enabled,
        testAccount,
      });
      if (result.ok) {
        setErrors({});
        setOpen(false);
        setTestAccount(false);
        toast({ title: identity ? "Identity saved." : "Identity added.", detail: kind === "browser" ? "Press Sign in by hand to open the window." : "Check the sign-in before you scan." });
        router.refresh();
      } else {
        setErrors(result.fieldErrors ?? {});
        if (!result.fieldErrors) toast({ title: "The identity was not saved.", detail: result.error, tone: "error" });
      }
    });
  };

  return (
    <Dialog open={open} onOpenChange={show}>
      <DialogTrigger asChild>{trigger}</DialogTrigger>
      <DialogContent title={identity ? "Edit identity" : "New identity"} description="A test account the scan signs in with, to see what a signed-in user sees. Signed in, a scan only reads.">
        <form onSubmit={submit} className="flex flex-col gap-4" noValidate autoComplete="off">
          <div className="grid grid-cols-2 gap-4 max-sm:grid-cols-1">
            <Input label="Label" name="label" placeholder="user A" defaultValue={identity?.label} error={errors.label} />
            <Input label="Role (optional)" name="role" placeholder="user" defaultValue={identity?.role} error={errors.role} hint="Left empty, a scan shows what it looks like." />
          </div>
          <Select label="How it signs in" options={KINDS} value={kind} onValueChange={(value) => setKind(value as IdentityKind)} error={errors.kind} hint={info.hint} />

          {signsIn || kind === "browser" ? (
            <Input label="Sign-in address" name="loginPath" mono placeholder={kind === "json" ? "/api/login" : "/login"} defaultValue={settings?.loginPath} error={errors.loginPath} hint={kind === "browser" ? "A path on the target. The window opens here." : "A path on the target."} />
          ) : null}
          {signsIn ? (
            <>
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

          {kind === "browser" ? null : <Input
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
          />}
          {signsIn ? <Checkbox label="This account asks for a code from an authenticator app" checked={otp} onCheckedChange={setOtp} /> : null}
          {signsIn && otp ? (
            <>
              <Input
                label="Setup key"
                name="otpSecret"
                type="password"
                mono
                autoComplete="new-password"
                error={errors.otpSecret}
                hint={identity?.hasOtp ? "Leave empty to keep the saved one. It is never shown again." : "The text shown next to the QR code when two-factor is set up, not a code. Qaphela makes the codes from it. Encrypted before it is saved, and never shown again."}
              />
              <Input label="Code field" name="otpField" mono defaultValue={settings?.otpField ?? "code"} error={errors.otpField} hint="The name of the field the code goes in." />
              {kind === "json" ? (
                <Input label="Code address (optional)" name="otpPath" mono placeholder="/api/login/verify" defaultValue={settings?.otpPath} error={errors.otpPath} hint="When the code goes in a second request. Left empty, it is sent together with the password." />
              ) : null}
            </>
          ) : null}
          {inClear ? (
            <p className="rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3 text-ink">
              <span className="font-medium">This target is plain http.</span> The credential crosses the network unencrypted each time a scan signs in.
            </p>
          ) : null}

          <Input label="Signed-in check" name="checkPath" mono placeholder="/account" defaultValue={settings?.checkPath} error={errors.checkPath} hint="An address that opens only when signed in. It tells the scan whether the session still works." />
          <Input label="Text on that page (optional)" name="checkText" placeholder="Signed in as" defaultValue={settings?.checkText} error={errors.checkText} hint="Needed when the address also opens for a visitor, with other content." />
          <Textarea
            label="Private text (optional)"
            name="markers"
            rows={2}
            placeholder="Marlin Quay 4471"
            defaultValue={settings?.markers?.join("\n")}
            error={errors.markers}
            hint="This proves the most: two accounts with the same role, each with its own text. Put a made-up text in this account's own records, such as an order note or an address, and enter it here, one per line. If it reaches anyone else, a check is missing. Without one, a leak cannot be proven. It is shown in evidence, so never use a password."
          />
          {signsIn ? (
            <div className="grid grid-cols-[1fr_8rem] gap-4 max-sm:grid-cols-1">
              <Input label="Sign-out address (optional)" name="logoutPath" mono placeholder="/logout" defaultValue={settings?.logoutPath} error={errors.logoutPath} hint="Tests whether signing out ends the session on the server. Opened once, at the end, with a sign-in made for it." />
              <Select label="Sent as" options={LOGOUT_METHODS} value={logoutMethod} onValueChange={setLogoutMethod} />
            </div>
          ) : null}
          <Textarea
            label="Never open (optional)"
            name="avoidPaths"
            mono
            rows={2}
            defaultValue={settings?.avoidPaths?.join("\n")}
            error={errors.avoidPaths}
            hint="Paths, one per line. Addresses that look like they sign out or change something, such as delete, cancel or refund, are never opened."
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

/** A person signs in, in a window the worker opens on this computer. While it is open the page refreshes itself. */
export function HandSignInButtons({ id, label, state }: { id: string; label: string; state: HandSignIn | null }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  useEffect(() => {
    if (!state) return;
    const timer = setInterval(() => router.refresh(), 1500);
    return () => clearInterval(timer);
  }, [state, router]);
  const run = (action: () => ReturnType<typeof openSignInWindowAction>) =>
    startTransition(async () => {
      const result = await action();
      if (!result.ok) toast({ title: "That did not work.", detail: result.error, tone: "error" });
      router.refresh();
    });
  if (!state) {
    return (
      <Button size="sm" aria-label={`Sign in by hand as ${label}`} disabled={pending} onClick={() => run(() => openSignInWindowAction(id))}>
        Sign in by hand
      </Button>
    );
  }
  const closing = pending || state === "save" || state === "cancel";
  return (
    <>
      <Button size="sm" disabled={closing} onClick={() => run(() => closeSignInWindowAction(id, false))}>
        Cancel
      </Button>
      <Button size="sm" variant="primary" disabled={closing || state !== "open"} onClick={() => run(() => closeSignInWindowAction(id, true))}>
        {state === "save" ? "Saving" : "I am signed in"}
      </Button>
    </>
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
