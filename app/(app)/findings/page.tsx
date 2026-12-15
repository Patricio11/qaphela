import Link from "next/link";
import { FindingList } from "@/components/findings/finding-list";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { findingViews } from "@/db/queries";
import { formatCount } from "@/lib/format";
import { currentProject } from "@/lib/project";

export const metadata = { title: "Findings" };

export default async function FindingsPage() {
  const project = await currentProject();
  if (!project) return <NoProject title="Findings" />;
  const found = await findingViews(getDb(), { projectId: project.id });

  return (
    <>
      <TopBar title="Findings" />
      <Page>
        {found.length === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No findings yet.</p>
            <p className="mt-1 text-ink-2">
              Scan a target from the <Link href="/targets">Targets</Link> screen.
            </p>
          </Panel>
        ) : (
          <Panel>
            <PanelHeader
              title={`${formatCount(found.length)} finding${found.length === 1 ? "" : "s"} in ${project.name}`}
              note="Highest severity first, each with its latest evidence. Filters, search, the finding page and the status control arrive in Phase 2."
            />
            <FindingList findings={found} showTarget />
          </Panel>
        )}
      </Page>
    </>
  );
}
