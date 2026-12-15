import { DockerBanner, DockerStatusProvider } from "@/components/shell/docker-status";
import { MobileTabs } from "@/components/shell/mobile-tabs";
import { Rail } from "@/components/shell/rail";
import { ToastProvider } from "@/components/ui/toast";
import { TooltipProvider } from "@/components/ui/tooltip";
import { getDb } from "@/db/client";
import { openSeverityCounts } from "@/db/queries";
import { dockerHealth } from "@/lib/docker/client";
import { summarise } from "@/lib/docker/summary";
import { currentProject } from "@/lib/project";

// Every screen reads live state (the database, the Docker engine), so nothing here is prerendered.
export const dynamic = "force-dynamic";

export default async function AppLayout({ children }: { children: React.ReactNode }) {
  const project = await currentProject();
  const [health, counts] = await Promise.all([dockerHealth(), openSeverityCounts(getDb(), project?.id ?? null)]);
  return (
    <DockerStatusProvider initial={summarise(health)}>
      <TooltipProvider delayDuration={300}>
        <ToastProvider>
          <div className="flex min-h-dvh">
            <Rail openHigh={counts.high + counts.critical} projectName={project?.name ?? null} />
            <div className="flex min-w-0 flex-1 flex-col max-sm:pb-14">
              <DockerBanner />
              {children}
            </div>
          </div>
          <MobileTabs />
        </ToastProvider>
      </TooltipProvider>
    </DockerStatusProvider>
  );
}
