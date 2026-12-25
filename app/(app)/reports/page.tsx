import Link from "next/link";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import { getDb } from "@/db/client";
import { listScans } from "@/db/queries";
import { formatCount } from "@/lib/format";
import { currentProject } from "@/lib/project";
import { PROFILE_INFO } from "@/lib/targets/validate";

export const metadata = { title: "Reports" };

const ENDED = { done: "Ran to its end", failed: "Failed", cancelled: "Cancelled" } as const;

export default async function ReportsPage() {
  const project = await currentProject();
  if (!project) return <NoProject title="Reports" />;
  const ended = (await listScans(getDb(), project.id)).flatMap((scan) => (scan.status === "done" || scan.status === "failed" || scan.status === "cancelled" ? [{ ...scan, status: scan.status }] : []));

  return (
    <>
      <TopBar title="Reports" />
      <Page>
        {ended.length === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No report yet.</p>
            <p className="mt-1 text-ink-2">
              A scan that has ended has a report. Start one from a target on the <Link href="/targets">Targets</Link> screen.
            </p>
          </Panel>
        ) : (
          <Panel>
            <PanelHeader
              title="Scan reports"
              note="One for every scan that has ended. A report is made when it is opened, from what the scan kept: the findings with their evidence, the comparison with the scans before, and what the scan did not test. Every download is written to the audit log."
            />
            <Table>
              <thead>
                <tr>
                  <Th>Target</Th>
                  <Th>Scan</Th>
                  <Th>Profile</Th>
                  <Th className="text-right">Findings</Th>
                  <Th>Report</Th>
                  <Th>Save as</Th>
                </tr>
              </thead>
              <tbody>
                {ended.map((scan) => (
                  <tr key={scan.id}>
                    <Td>
                      <span className="font-medium whitespace-nowrap">{scan.targetName}</span>
                      <p className="font-mono text-[13px] whitespace-nowrap text-ink-2">{scan.baseUrl}</p>
                    </Td>
                    <Td className="whitespace-nowrap">
                      <LocalTime iso={scan.queuedAt.toISOString()} />
                      <p className="text-[13px] text-ink-2">{ENDED[scan.status]}</p>
                    </Td>
                    <Td className="whitespace-nowrap">{scan.profile ? PROFILE_INFO[scan.profile].label : ""}</Td>
                    <Td className="text-right font-mono text-[13px] tabular-nums">{scan.summary ? formatCount(scan.summary.findingsNew + scan.summary.findingsSeenBefore) : ""}</Td>
                    <Td className="whitespace-nowrap">
                      <Link href={`/scans/${scan.id}/report`} prefetch={false} className="font-medium">
                        Open to read or print
                      </Link>
                    </Td>
                    <Td className="whitespace-nowrap">
                      <a href={`/api/scans/${scan.id}/export?format=json`}>JSON</a>, <a href={`/api/scans/${scan.id}/export?format=sarif`}>SARIF</a>, <a href={`/api/scans/${scan.id}/export?format=csv`}>CSV</a>,{" "}
                      <a href={`/api/scans/${scan.id}/export?format=not-tested`}>not tested</a>
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          </Panel>
        )}
        <Panel className="p-5">
          <p className="font-medium text-ink">Not built yet.</p>
          <p className="mt-1 text-ink-2">A stored PDF, the report of a target over time, the mapping to standards and the incident record. They are the rest of Phase 9 of the roadmap. Until then the print dialog of a report saves a PDF.</p>
        </Panel>
      </Page>
    </>
  );
}
