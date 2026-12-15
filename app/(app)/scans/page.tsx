import Link from "next/link";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { LocalTime } from "@/components/ui/local-time";
import { Panel } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import { getDb } from "@/db/client";
import { listScans } from "@/db/queries";
import { cn } from "@/lib/cn";
import { formatCount, formatDuration } from "@/lib/format";
import { currentProject } from "@/lib/project";
import { PROFILE_INFO } from "@/lib/targets/validate";

export const metadata = { title: "Scans" };

const WORD = { queued: "Queued", running: "Running", done: "Done", failed: "Failed", cancelled: "Cancelled" } as const;

export default async function ScansPage() {
  const project = await currentProject();
  if (!project) return <NoProject title="Scans" />;
  const all = await listScans(getDb(), project.id);

  return (
    <>
      <TopBar title="Scans" />
      <Page>
        {all.length === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No scans yet.</p>
            <p className="mt-1 text-ink-2">
              Start one from a target on the <Link href="/targets">Targets</Link> screen.
            </p>
          </Panel>
        ) : (
          <Panel>
            <Table>
              <thead>
                <tr>
                  <Th>Target</Th>
                  <Th>Status</Th>
                  <Th>Profile</Th>
                  <Th>Queued</Th>
                  <Th className="text-right">Took</Th>
                  <Th className="text-right">New</Th>
                  <Th className="text-right">Seen before</Th>
                </tr>
              </thead>
              <tbody>
                {all.map((scan) => (
                  <tr key={scan.id}>
                    <Td>
                      <Link href={`/scans/${scan.id}`} className="font-medium whitespace-nowrap">
                        {scan.targetName}
                      </Link>
                      <p className="font-mono text-[13px] whitespace-nowrap text-ink-2">{scan.baseUrl}</p>
                    </Td>
                    <Td className={cn("whitespace-nowrap", scan.status === "failed" && "text-sev-high")}>{WORD[scan.status]}</Td>
                    <Td className="whitespace-nowrap">{scan.profile ? PROFILE_INFO[scan.profile].label : ""}</Td>
                    <Td>
                      <LocalTime iso={scan.queuedAt.toISOString()} />
                    </Td>
                    <Td className="text-right font-mono text-[13px] whitespace-nowrap tabular-nums">
                      {scan.startedAt && scan.finishedAt ? formatDuration(scan.finishedAt.getTime() - scan.startedAt.getTime()) : ""}
                    </Td>
                    <Td className="text-right font-mono text-[13px] tabular-nums">{scan.summary ? formatCount(scan.summary.findingsNew) : ""}</Td>
                    <Td className="text-right font-mono text-[13px] tabular-nums">{scan.summary ? formatCount(scan.summary.findingsSeenBefore) : ""}</Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
        )}
      </Page>
    </>
  );
}
