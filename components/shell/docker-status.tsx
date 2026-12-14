"use client";

import { createContext, type ReactNode, useContext, useEffect, useState } from "react";
import { cn } from "@/lib/cn";
import type { DockerSummary } from "@/lib/docker/summary";

const DockerContext = createContext<DockerSummary | null>(null);

export function useDocker(): DockerSummary {
  const value = useContext(DockerContext);
  if (!value) throw new Error("useDocker must be used inside <DockerStatusProvider>.");
  return value;
}

/** Holds the Docker state for the shell and refreshes it quietly, so the banner clears itself once Docker is back. */
export function DockerStatusProvider({ initial, children }: { initial: DockerSummary; children: ReactNode }) {
  const [summary, setSummary] = useState(initial);
  useEffect(() => {
    let cancelled = false;
    const refresh = async () => {
      try {
        const response = await fetch("/api/system/docker", { cache: "no-store" });
        if (response.ok && !cancelled) setSummary((await response.json()) as DockerSummary);
      } catch {
        // The dashboard itself is unreachable; the next tick tries again.
      }
    };
    const timer = setInterval(refresh, 10_000);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, []);
  return <DockerContext.Provider value={summary}>{children}</DockerContext.Provider>;
}

const DOT: Record<DockerSummary["state"], { colour: string; text: string }> = {
  ready: { colour: "bg-sev-low", text: "Docker ready" },
  images_missing: { colour: "bg-sev-medium", text: "Images missing" },
  down: { colour: "bg-sev-high", text: "Docker down" },
};

/** The rail's Docker dot. The words carry the state too, so it is never colour alone. */
export function DockerDot({ alwaysLabel = false }: { alwaysLabel?: boolean }) {
  const { state } = useDocker();
  const { colour, text } = DOT[state];
  return (
    <span className="inline-flex items-center gap-2 text-[13px] text-ink-2" title={text}>
      <span className={cn("h-2 w-2 shrink-0 rounded-full", colour)} aria-hidden="true" />
      <span className={cn(!alwaysLabel && "rail-collapsed:sr-only max-md:sr-only")}>{text}</span>
    </span>
  );
}

/** DESIGN.md 5.3: names the next step, and goes away on its own once Docker is back. */
export function DockerBanner() {
  const { state } = useDocker();
  if (state !== "down") return null;
  return (
    <div role="status" className="border-b border-rule bg-sev-medium-soft px-6 py-2 text-ink max-sm:px-4">
      Docker engine not reachable. Scans cannot run. Start Docker Desktop.
    </div>
  );
}
