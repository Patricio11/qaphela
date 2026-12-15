import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { FindingList } from "@/components/findings/finding-list";
import { ScanLive } from "@/components/scans/scan-live";
import { SiteMap } from "@/components/scans/site-map";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { findingViews, scanProgress, scanSiteMap, scanWithTarget } from "@/db/queries";
import { ALL_IMAGES } from "@/lib/docker/images";
import { siteMapTree } from "@/lib/engine/sitemap";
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
  const [found, siteMap] = ended ? await Promise.all([findingViews(db, { projectId: meta.scan.projectId, scanId: id }), scanSiteMap(db, id)]) : [[], []];
  const tree = siteMapTree(
    siteMap,
    found.flatMap((finding) => (finding.location.kind === "url" ? [finding.location.value] : [])),
  );
  const tools = rows.steps.filter((step) => step.tool !== "egress-proxy" && step.status === "done").map((step) => step.tool);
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
                {scan.status === "done" ? `This scan observed nothing to report. It ran: ${tools.join(", ") || "no tool"}. The site map below shows what it looked at.` : "No findings were stored by this scan."}
              </p>
            ) : (
              <FindingList findings={found} />
            )}
          </Panel>
        ) : null}

        {ended && siteMap.length > 0 ? (
          <Panel aria-label="Site map">
            <PanelHeader
              title="Site map"
              note={`${formatCount(siteMap.length)} URL${siteMap.length === 1 ? "" : "s"} in scope that the crawl found. This is what the scanners were pointed at. Links that lead out of scope are not listed and were not followed.`}
            />
            <SiteMap roots={tree} />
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
            <dd>
              {scan.profile ? PROFILE_INFO[scan.profile].label : ""}
              {scan.profile && PROFILE_INFO[scan.profile].intrusive ? <span className="ml-2 font-medium text-sev-high">Intrusive</span> : null}
            </dd>
            {scan.summary ? (
              <>
                <dt className="text-ink-3">Requests</dt>
                <dd>
                  <span className="font-mono text-[13px] font-medium tabular-nums">{formatCount(scan.summary.egress.allowed)}</span> allowed by the egress proxy,{" "}
                  <span className="font-mono text-[13px] font-medium tabular-nums">{formatCount(scan.summary.egress.refused)}</span> refused
                  {scan.summary.egress.refusedHosts.length > 0 ? (
                    <>
                      . Refused, because they are not this target:{" "}
                      <span className="font-mono text-[13px] break-all text-ink-2">
                        {/* All of them (the summary keeps at most 50): this list is how a reader checks where the scan was stopped. */}
                        {scan.summary.egress.refusedHosts.join(", ")}
                      </span>
                    </>
                  ) : null}
                  {scan.summary.egress.refusedMethods ? (
                    <>
                      . Also refused, because this profile does not send them:{" "}
                      <span className="font-mono text-[13px] text-ink-2">
                        {Object.entries(scan.summary.egress.refusedMethods)
                          .sort(([a], [b]) => a.localeCompare(b))
                          .map(([method, n]) => `${formatCount(n)} ${method}`)
                          .join(", ")}
                      </span>
                    </>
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
