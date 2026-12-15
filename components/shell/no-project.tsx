import Link from "next/link";
import { Panel } from "@/components/ui/panel";
import { Page, TopBar } from "./top-bar";

/** The empty state every project-scoped screen shares: one sentence and one action. */
export function NoProject({ title }: { title: string }) {
  return (
    <>
      <TopBar title={title} />
      <Page>
        <Panel className="p-5">
          <p className="font-medium text-ink">No project yet.</p>
          <p className="mt-1 text-ink-2">
            <Link href="/projects">Create a project</Link> for the application you want to scan.
          </p>
        </Panel>
      </Page>
    </>
  );
}
