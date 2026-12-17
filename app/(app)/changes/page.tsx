import { ChangeList, RequestGroups } from "@/components/scans/change-list";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { currentProject } from "@/lib/project";
import { changesForPerson, changesOfRemoved, requestsOfRemoved, signInChecks } from "@/lib/writes/changes";

export const metadata = { title: "Changes to targets" };

export default async function ChangesPage() {
  const project = await currentProject();
  if (!project) return <NoProject title="Changes to targets" />;
  const db = getDb();
  const [open, removed, requests, signIns] = await Promise.all([changesForPerson(db, project.id), changesOfRemoved(db, project.id), requestsOfRemoved(db, project.id), signInChecks(db, project.id)]);
  return (
    <>
      <TopBar title="Changes to targets" />
      <Page>
        <Panel aria-label="Needs you">
          <PanelHeader title="Needs you" note="Changes whose outcome nobody knows, and test records that Qaphela could not remove. While one is unresolved, the write tests and the account recovery of its target do not run." />
          {open.length === 0 ? <p className="px-5 py-4 text-ink-2">Nothing needs you. The page of a scan lists every change it made.</p> : <ChangeList changes={open} named />}
        </Panel>
        {signIns.length > 0 ? (
          <Panel aria-label="Sign-in checks">
            <PanelHeader title="Sign-in checks" note="Sign-ins that were tried from the page of a target, outside a scan." />
            <RequestGroups groups={signIns} />
          </Panel>
        ) : null}
        {removed.length + requests.length > 0 ? (
          <Panel aria-label="Targets that were removed">
            <PanelHeader title="Targets that were removed" note="The history of changes stays when a target is removed from Qaphela." />
            <ChangeList changes={removed} named />
            <RequestGroups groups={requests} />
          </Panel>
        ) : null}
      </Page>
    </>
  );
}
