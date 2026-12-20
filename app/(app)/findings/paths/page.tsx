import Link from "next/link";
import { AttackPath } from "@/components/findings/attack-path";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { attackPaths } from "@/db/queries";
import { pathsOf } from "@/lib/engine/paths";
import { currentProject } from "@/lib/project";

export const metadata = { title: "Attack paths" };

export default async function PathsPage() {
  const project = await currentProject();
  if (!project) return <NoProject title="Attack paths" />;
  const { links, steps } = await attackPaths(getDb(), project.id);
  const paths = pathsOf(links);

  return (
    <>
      <TopBar title="Attack paths">
        <Link href="/findings" className="font-medium whitespace-nowrap">
          All findings
        </Link>
      </TopBar>
      <Page>
        <Panel className="flex flex-col gap-2 px-5 py-4">
          <p className="break-words text-ink">How one finding leads to another. Two findings are joined only when a check saw the first give exactly what the second needs: the same thing, with the same value.</p>
          <p className="break-words text-ink-2">
            A link is proven when both findings are verified and one scan saw the join itself: the thing handed out and the same reader use it, a script that ran in a page read the cookie of the next finding, the repository that the site hands out is the source that was scanned, or a specification that is handed out names the address of the next finding. It is supported when one of the two holds: both findings are verified, or the join was seen. Everything else is not proven. Where a test that only reads can show a join, the verification stage runs it, and a link says which. No program guesses a link, and being in a path
            never raises the severity of a finding.
          </p>
        </Panel>
        {paths.length === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No attack path yet.</p>
            <p className="mt-1 text-ink-2">No finding of this project gives what another one needs. Six kinds of thing are followed: an identifier that an answer hands out and that opens a record of somebody else, a script that runs in the pages of the site, a cookie that holds a session and that scripts can read, being signed in, the source of the site where its .git folder is handed out, and an address that only a specification names.</p>
          </Panel>
        ) : (
          paths.map((path, index) => <AttackPath key={path.steps.join(" ")} path={path} steps={steps} number={index + 1} />)
        )}
      </Page>
    </>
  );
}
