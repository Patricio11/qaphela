import Link from "next/link";
import { FindingFilterBar } from "@/components/findings/finding-filters";
import { FindingList } from "@/components/findings/finding-list";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { findingFacets, findingViews } from "@/db/queries";
import { LABEL_KINDS, marksMatch } from "@/lib/engine/impact";
import type { FindingFilters } from "@/lib/findings/view";
import { formatCount } from "@/lib/format";
import { currentProject } from "@/lib/project";
import { marksOfProject } from "@/lib/targets/labels";

export const metadata = { title: "Findings" };

const FILTER_KEYS = ["severity", "category", "status", "tool", "targetId", "label", "q", "sort"] as const;

export default async function FindingsPage({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const project = await currentProject();
  if (!project) return <NoProject title="Findings" />;
  const params = await searchParams;
  const filters: FindingFilters = {};
  for (const key of FILTER_KEYS) {
    const value = params[key];
    if (typeof value === "string" && value.length > 0 && value.length <= 200) filters[key] = value;
  }
  const db = getDb();
  const [all, facets, reach] = await Promise.all([findingViews(db, { projectId: project.id, filters }), findingFacets(db, project.id), marksOfProject(db, project.id)]);
  // What each finding reaches is worked out here and not in the database, so the filter by it is too.
  const wanted = filters.label && (filters.label === "any" || (LABEL_KINDS as readonly string[]).includes(filters.label)) ? filters.label : null;
  const found = all.map((one) => ({ ...one, reaches: reach.marks.get(one.id) ?? [] })).filter((one) => wanted === null || marksMatch(one.reaches, wanted));
  const filtered = FILTER_KEYS.some((key) => key !== "sort" && filters[key]);

  return (
    <>
      <TopBar title="Findings">
        <Link href="/findings/paths" className="font-medium whitespace-nowrap">
          Attack paths
        </Link>
      </TopBar>
      <Page>
        {facets.total === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No findings yet.</p>
            <p className="mt-1 text-ink-2">
              Scan a target from the <Link href="/targets">Targets</Link> screen.
            </p>
          </Panel>
        ) : (
          <Panel>
            <PanelHeader
              title={
                filtered
                  ? `${formatCount(found.length)} of ${formatCount(facets.total)} finding${facets.total === 1 ? "" : "s"} in ${project.name}`
                  : `${formatCount(facets.total)} finding${facets.total === 1 ? "" : "s"} in ${project.name}`
              }
              note={found.length >= 500 ? "Showing the first 500. Narrow the filters to see the rest." : "Each finding is listed once, however many scans and tools reported it."}
            />
            <FindingFilterBar filters={filters} facets={{ ...facets, labels: reach.kinds }} />
            {found.length === 0 ? <p className="px-5 py-4 text-ink-2">No finding matches these filters.</p> : <FindingList findings={found} showTarget />}
          </Panel>
        )}
      </Page>
    </>
  );
}
