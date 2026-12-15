import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { FindingList } from "@/components/findings/finding-list";
import { ScanLive } from "@/components/scans/scan-live";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { findingViews, scanProgress, scanWithTarget } from "@/db/queries";
import { ALL_IMAGES } from "@/lib/docker/images";
import { formatCount, shortDigest } from "@/lib/format";
import { isLive, toScanProgress } from "@/lib/scan/progress";
import { describeScope, PROFILE_INFO } from "@/lib/targets/validate";

export const metadata = { title: "Scan" };

export default async function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const db = getDb();
  const [meta, rows] = await Promise.all([scanWithTarget(db, id), scanProgress(db, id, 0)]);
  if (!meta || !rows || meta.scan.kind !== "scan" || !meta.scan.projectId) notFound();
  const { scan } = meta;
  const ended = !isLive(scan.status);
  const found = ended ? await findingViews(db, { projectId: meta.scan.projectId, scanId: id }) : [];
  const snapshot = scan.targetSnapshot;

  return (
    <>
      <TopBar title={`Scan of ${meta.targetName ?? "a removed target"}`}>
        <Link href="/scans" className="font-medium whitespace-nowrap">
          All scans
        </Link>
      </TopBar>
      <Page>
        <ScanLive initial={toScanProgress(rows)} />

        {ended ? (
          <Panel>
            <PanelHeader
              title="Findings"
              note={
                scan.summary
                  ? `${formatCount(scan.summary.findingsNew)} new, ${formatCount(scan.summary.findingsSeenBefore)} seen before, from ${formatCount(scan.summary.observations)} observation(s).`
                  : undefined
              }
            />
            {found.length === 0 ? (
              <p className="px-5 py-4 text-ink-2">
                {scan.status === "done" ? "This scan observed nothing to report. In this phase it runs httpx only, which fingerprints the target." : "No findings were stored by this scan."}
              </p>
            ) : (
              <FindingList findings={found} />
            )}
          </Panel>
        ) : null}

        <Panel>
          <PanelHeader title="What was scanned" note="The target exactly as it was when the scan was queued, and the images that ran." />
          <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 px-5 py-3">
            <dt className="text-ink-3">Base URL</dt>
            <dd className="font-mono text-[13px] break-all">{snapshot?.baseUrl}</dd>
            <dt className="text-ink-3">Scope</dt>
            <dd className="font-mono text-[13px] break-all">{snapshot ? describeScope(snapshot.scope) : ""}</dd>
            <dt className="text-ink-3">Profile</dt>
            <dd>{scan.profile ? PROFILE_INFO[scan.profile].label : ""}</dd>
            {scan.summary ? (
              <>
                <dt className="text-ink-3">Requests</dt>
                <dd>
                  <span className="font-mono text-[13px] font-medium tabular-nums">{formatCount(scan.summary.egress.allowed)}</span> allowed by the egress proxy,{" "}
                  <span className="font-mono text-[13px] font-medium tabular-nums">{formatCount(scan.summary.egress.refused)}</span> refused
                  {scan.summary.egress.refusedHosts.length > 0 ? (
                    <span className="font-mono text-[13px] break-all text-ink-2"> ({scan.summary.egress.refusedHosts.join(", ")})</span>
                  ) : null}
                </dd>
              </>
            ) : null}
            <dt className="text-ink-3">Images</dt>
            <dd>
              {scan.imageSet.length === 0 ? (
                <span className="text-ink-2">Recorded when the scan starts.</span>
              ) : (
                <ul className="flex flex-col gap-0.5 font-mono text-[13px]">
                  {scan.imageSet.map((image) => {
                    const pinned = ALL_IMAGES.find((i) => i.key === image.key);
                    const label = pinned?.kind === "remote" ? `${pinned.name}:${pinned.tag}` : image.ref;
                    const digest = image.ref.includes("@") ? image.ref.split("@")[1] : image.id;
                    return (
                      <li key={image.key} className="break-all">
                        {label} <span className="text-ink-2">{digest ? `sha256:${shortDigest(digest)}` : ""}</span>
                      </li>
                    );
                  })}
                </ul>
              )}
            </dd>
          </dl>
        </Panel>
      </Page>
    </>
  );
}
