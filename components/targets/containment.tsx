"use client";

import { useRouter } from "next/navigation";
import { useEffect, useTransition } from "react";
import { checkContainmentAction } from "@/app/(app)/targets/[id]/actions";
import { useDocker } from "@/components/shell/docker-status";
import { Button } from "@/components/ui/button";
import { useToast } from "@/components/ui/toast";
import { type Check, CHECK_TITLE, ISOLATED } from "@/lib/containment/rules-words";

/** The worker asks Docker and tries from inside the container. The page looks again until it is done. */
export function CheckContainmentButton({ targetId, checking }: { targetId: string; checking: boolean }) {
  const router = useRouter();
  const toast = useToast();
  const docker = useDocker();
  const [pending, startTransition] = useTransition();
  useEffect(() => {
    if (!checking) return;
    const timer = setInterval(() => router.refresh(), 1500);
    return () => clearInterval(timer);
  }, [checking, router]);
  return (
    <Button
      disabled={pending || checking || docker.state === "down"}
      title={docker.state === "down" ? "Blocked: Docker engine not reachable." : undefined}
      onClick={() =>
        startTransition(async () => {
          const result = await checkContainmentAction(targetId);
          if (result.ok) router.refresh();
          else toast({ title: "The check did not start.", detail: result.error, tone: "error" });
        })
      }
    >
      {checking ? "Checking" : "Check containment"}
    </Button>
  );
}

/** Each check with a word, never colour alone. What failed comes first. */
export function CheckList({ checks }: { checks: Check[] }) {
  return (
    <ul aria-label="What was checked">
      {[...checks].sort((a, b) => Number(a.ok) - Number(b.ok)).map((one) => (
        <li key={one.id} className="border-b border-rule px-5 py-2.5 last:border-b-0">
          <p>
            <span className={one.ok ? "font-medium text-ink" : "font-medium text-sev-high"}>{one.ok ? "Yes" : "No"}</span>
            <span className="text-ink">. {CHECK_TITLE[one.id]}.</span>
          </p>
          <p className="text-[13px] break-words text-ink-2">{one.detail}</p>
        </li>
      ))}
    </ul>
  );
}

const COMPOSE = `services:
  app:
    container_name: shop-test
    networks: [contained]
    # no "ports": the app is not published
networks:
  contained:
    internal: true
    driver_opts:
      ${ISOLATED}: isolated`;

export function ContainmentHelp() {
  return (
    <details className="border-t border-rule">
      <summary className="cursor-pointer px-5 py-3 text-ink-2">How to run an application like this</summary>
      <div className="flex flex-col gap-3 px-5 pb-4">
        <p className="text-ink-2">
          Put the application, its database and a test mailbox on one network that leads nowhere. The base URL is then the name of the container with the port inside it, for example http://shop-test:3000. Qaphela reaches it on that network. Your own browser cannot open it.
        </p>
        <pre className="overflow-x-auto rounded-panel border border-rule bg-panel-2 px-4 py-3 font-mono text-[12px] text-ink">{COMPOSE}</pre>
      </div>
    </details>
  );
}
