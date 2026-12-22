"use client";

import { useRouter } from "next/navigation";
import { useTransition } from "react";
import { setOwnershipRequiredAction } from "@/app/(app)/settings/actions";
import { checkOwnershipAction } from "@/app/(app)/targets/[id]/actions";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";

/** Asks for the proof now. The page shows what was found. */
export function CheckOwnershipButton({ targetId }: { targetId: string }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      disabled={pending}
      onClick={() =>
        startTransition(async () => {
          const result = await checkOwnershipAction(targetId);
          if (!result.ok) toast({ title: "The check did not run.", detail: result.error, tone: "error" });
          else if (!result.value.ok) toast({ title: "Not proven yet.", detail: result.value.note, tone: "error" });
          else toast({ title: "Proven.", detail: result.value.note });
          router.refresh();
        })
      }
    >
      {pending ? "Checking" : "Check the proof"}
    </Button>
  );
}

/** The switch of the platform admin. It says what it will do before it does it. */
export function RequireOwnershipSwitch({ on }: { on: boolean }) {
  const router = useRouter();
  const toast = useToast();
  const [pending, startTransition] = useTransition();
  return (
    <Button
      variant={on ? "secondary" : "primary"}
      disabled={pending}
      aria-pressed={on}
      onClick={() =>
        startTransition(async () => {
          const result = await setOwnershipRequiredAction(!on);
          if (!result.ok) toast({ title: "The setting was not changed.", detail: result.error, tone: "error" });
          router.refresh();
        })
      }
    >
      {on ? "Stop asking for the proof" : "Ask for the proof"}
    </Button>
  );
}
