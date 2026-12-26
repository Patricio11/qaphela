import Link from "next/link";
import { eq } from "drizzle-orm";
import { notFound } from "next/navigation";
import { z } from "zod";
import { FindingList } from "@/components/findings/finding-list";
import { CanaryList } from "@/components/scans/canary-list";
import { ChangeList, RequestGroups } from "@/components/scans/change-list";
import { ScanLive } from "@/components/scans/scan-live";
import { PaymentFlowResults } from "@/components/scans/payment-flow-results";
import { RecoveryResults, WriteResults } from "@/components/scans/write-results";
import { SiteMap } from "@/components/scans/site-map";
import { AllowPlaceDialog } from "@/components/scans/allow-place";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { LocalTime } from "@/components/ui/local-time";
import { getDb } from "@/db/client";
import { users } from "@/db/schema";
import { findingViews, scanExchanges, scanProgress, scanSbomInfo, scanSiteMap, scanWithTarget } from "@/db/queries";
import { ALL_IMAGES } from "@/lib/docker/images";
import { siteMapTree } from "@/lib/engine/sitemap";
import { formatCount, shortDigest } from "@/lib/format";
import { sayCompared } from "@/lib/engine/diff";
import { scanComparison } from "@/lib/scan/diff";
import { isLive, toScanProgress } from "@/lib/scan/progress";
import { allowancesOf } from "@/lib/scan/allowances";
import { marksOfProject } from "@/lib/targets/labels";
import { packSentences, sayPlace, sayPlaces, sayWay, sourceSentences } from "@/lib/scan/source-sentences";
import { sayScript } from "@/lib/engine/payment-page";
import { describeScope, PROFILE_INFO } from "@/lib/targets/validate";
import { canariesOf } from "@/lib/writes/canaries";
import { changesOfScan, requestsOfScan } from "@/lib/writes/changes";

export const metadata = { title: "Scan" };

export default async function ScanPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const db = getDb();
  const [meta, rows] = await Promise.all([scanWithTarget(db, id), scanProgress(db, id, 0)]);
  if (!meta || !rows || (meta.scan.kind !== "scan" && meta.scan.kind !== "retest") || !meta.scan.projectId) notFound();
  const { scan } = meta;
  const retestOf = scan.kind === "retest" ? scan.config.retest?.findingId : undefined;
  const ended = !isLive(scan.status);
  const [found, siteMap, recorded] = ended
    ? await Promise.all([findingViews(db, { projectId: meta.scan.projectId, scanId: id }), scanSiteMap(db, id), scanExchanges(db, id, { limit: 0, offset: 0 })])
    : [[], [], { total: 0 }];
  const compared = ended ? await scanComparison(db, id) : null;
  // The routes a person labelled, and which findings of this scan are at one or lead to one.
  const reach = found.length > 0 ? (await marksOfProject(db, meta.scan.projectId)).marks : new Map();
  const identities = scan.config.identities ?? [];
  const egress = scan.summary?.egress;
  const tree = siteMapTree(
    siteMap,
    found.flatMap((finding) => (finding.location.kind === "url" ? [finding.location.value] : [])),
  );
  const tools = [...new Set(rows.steps.filter((step) => step.tool !== "egress-proxy" && step.tool !== "sign-in" && step.status === "done").map((step) => step.tool))];
  // ZAP's active rules ran: the step without an identity, on Deep. Stopped half way counts, because what it sent was sent.
  const activeProbes = scan.profile === "deep" && rows.steps.some((step) => step.tool === "zap" && !step.title.includes("passive only") && (step.status === "done" || step.status === "failed"));
  const snapshot = scan.targetSnapshot;
  // Send less: the scan sent as many requests as it may, and the proxy refused the rest.
  const overBudget = scan.summary?.egress.budget && scan.summary.egress.budget.refused > 0 ? scan.summary.egress.budget : null;
  const notRunForBudget = overBudget ? rows.steps.filter((step) => step.status === "skipped" && step.summary?.includes("requests it may send")).length : 0;
  const canaries = snapshot?.disposable ? await canariesOf(db, id) : [];
  const [changes, requests, sbom] = await Promise.all([changesOfScan(db, id), requestsOfScan(db, id), scanSbomInfo(db, id)]);
  const made = canaries.filter((one) => one.state !== "not_made");
  const removed = canaries.filter((one) => one.state === "removed").length;
  const source = scan.summary?.source;
  const [by] = scan.config.approval ? await db.select({ name: users.name }).from(users).where(eq(users.id, scan.config.approval.by)).limit(1) : [];
  const approvedBy = by?.name;
  const allowedNow = new Set(source && scan.targetId ? (await allowancesOf(db, scan.targetId)).map((one) => one.place) : []);

  return (
    <>
      <TopBar title={`${retestOf ? "Retest of a finding" : "Scan"} of ${meta.targetName ?? "a removed target"}`}>
        {retestOf ? (
          <Link href={`/findings/${retestOf}`} className="font-medium whitespace-nowrap">
            The finding
          </Link>
        ) : (
          <>
            {ended ? (
              <Link href={`/scans/${id}/report`} prefetch={false} className="font-medium whitespace-nowrap">
                Report
              </Link>
            ) : null}
            <Link href="/scans" className="font-medium whitespace-nowrap">
              All scans
            </Link>
          </>
        )}
      </TopBar>
      <Page>
        {retestOf ? (
          <Panel className="px-5 py-3">
            <p className="break-words text-ink">
              This is a retest: {rows.steps.some((step) => step.tool === "httpx") ? `the crawl as a visitor${identities.length > 0 ? ` and as ${identities.map((one) => one.label).join(", ")}` : ""}, and then only the checks` : "the source folder is read again, by only the checks"} that reported <Link href={`/findings/${retestOf}`}>one finding</Link>. It is in no comparison of scans. What it says of the finding is on the page of the finding, when it has ended.
            </p>
          </Panel>
        ) : null}
        <ScanLive initial={toScanProgress(rows)} />

        {compared?.before ? (
          <Panel className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 px-5 py-3">
            <p className="min-w-0 break-words text-ink">
              Compared with the scans before: {sayCompared({ fresh: compared.fresh.length, back: compared.back.length, still: compared.still.length, gone: compared.gone.length, notLooked: compared.notLooked.length })}.
            </p>
            <Link href={`/scans/${id}/compare`} className="font-medium whitespace-nowrap">
              Open the comparison
            </Link>
          </Panel>
        ) : null}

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
              <FindingList findings={found.map((one) => ({ ...one, reaches: reach.get(one.id) ?? [] }))} />
            )}
          </Panel>
        ) : null}

        {overBudget ? (
          <Panel aria-label="Request budget reached" className="px-5 py-3">
            <p className="break-words text-ink">
              This scan sent the {formatCount(overBudget.limit)} requests it may send to this target, and the proxy refused {formatCount(overBudget.refused)} more. The step that was running ended with what it had
              {notRunForBudget > 0 ? `, and ${formatCount(notRunForBudget)} later ${notRunForBudget === 1 ? "step" : "steps"} did not run` : ""}. What they did not ask, the scan did not check: a finding that is missing below was not
              shown to be fixed. Signing in and removing test records were not held back. The limit is on the target: edit the target to change it.
            </p>
          </Panel>
        ) : null}

        {activeProbes ? (
          <Panel aria-label="Test inputs of the active scan" className="px-5 py-3">
            <p className="break-words text-ink">
              This Deep scan ran ZAP&apos;s active rules. They send test inputs in the query string of GET requests, and only of GET requests. Where an address of the target stores what it is sent in a GET, such as a search that keeps its last
              words, some of those inputs may still be in the target. Qaphela cannot see that from outside and does not list them below: that list holds only what Qaphela knew could change something before it was sent.
            </p>
          </Panel>
        ) : null}

        {changes.length + requests.length > 0 ? (
          <Panel aria-label="Changes to the target">
            <PanelHeader title="Changes to the target" note="Every request of this scan that could change something, sign-ins included. Each was saved here before it was sent. An answer of the target never counts as proof of a change." />
            <ChangeList changes={changes} />
            <RequestGroups groups={requests} />
          </Panel>
        ) : null}
        {scan.summary?.writeTests?.length ? <WriteResults rows={scan.summary.writeTests} /> : null}
        {canaries.length > 0 ? <CanaryList canaries={canaries} /> : null}
        {scan.summary?.recovery ? <RecoveryResults facts={scan.summary.recovery} /> : null}
        {scan.summary?.paymentFlow ? <PaymentFlowResults facts={scan.summary.paymentFlow} provider={scan.config.paymentFlow?.provider ?? null} /> : null}

        {ended && siteMap.length > 0 ? (
          <Panel aria-label="Site map">
            <PanelHeader
              title="Site map"
              note={`${formatCount(siteMap.length)} URL${siteMap.length === 1 ? "" : "s"} in scope that the crawl found. This is what the scanners were pointed at. Links that lead out of scope are not listed and were not followed.${identities.length > 0 ? " An address marked with an identity answered that identity, and nobody before it." : ""}`}
            />
            <SiteMap roots={tree} />
          </Panel>
        ) : null}

        <Panel>
          <PanelHeader title="What was scanned" note="The target exactly as it was when the scan was queued, and the images that ran." />
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 px-5 py-3">
            <dt className="text-ink-3">Base URL</dt>
            <dd className="font-mono text-[13px] break-all">{snapshot?.baseUrl}</dd>
            <dt className="text-ink-3">Scope</dt>
            <dd className="font-mono text-[13px] break-all">{snapshot ? describeScope(snapshot.scope) : ""}</dd>
            <dt className="text-ink-3">Profile</dt>
            <dd>
              {scan.profile ? PROFILE_INFO[scan.profile].label : ""}
              {scan.profile && PROFILE_INFO[scan.profile].intrusive ? <span className="ml-2 font-medium text-sev-high">Intrusive</span> : null}
            </dd>
            {snapshot?.disposable ? (
              <>
                <dt className="text-ink-3">Write tests</dt>
                <dd>{canaries.length > 0 ? `${made.length} test record${made.length === 1 ? "" : "s"} made, ${removed} removed, ${made.length - removed} left. They are listed above.` : "Disposable target. This scan made no records."}</dd>
              </>
            ) : null}
            {scan.config.approval ? (
              <>
                <dt className="text-ink-3">Changes</dt>
                <dd>
                  Approved for this {scan.kind === "retest" ? "retest" : "scan"} by {approvedBy ?? "a user who is no longer here"}, <LocalTime iso={scan.config.approval.at} />,{" "}
                  {scan.config.approval.uncontained ? (
                    <span className="font-medium text-sev-high">for a test system outside Docker, whose containment was not checked</span>
                  ) : (
                    <>
                      for the container <span className="font-mono text-[13px]">{scan.config.approval.container}</span>
                    </>
                  )}
                  . The log of the first step
                  has what was checked before anything was changed.
                  {scan.config.changeTemplates?.length ? (
                    <>
                      {" "}
                      It covered {scan.config.changeTemplates.length === 1 ? "this nuclei template" : "these nuclei templates"}: <span className="font-mono text-[13px] break-all">{scan.config.changeTemplates.map((one) => one.id).join(", ")}</span>.
                    </>
                  ) : null}
                </dd>
              </>
            ) : snapshot?.disposable && (scan.config.writeRecipes?.length || scan.config.recovery || scan.config.paymentFlow || scan.config.changeTemplates?.length) ? (
              <>
                <dt className="text-ink-3">Changes</dt>
                <dd>Not approved, so this scan ran no test that changes something.</dd>
              </>
            ) : null}
            {scan.summary?.packs ? (
              <>
                <dt className="text-ink-3">Framework checks</dt>
                <dd className="break-words">
                  {scan.summary.packs.length === 0 ? (
                    <p>No sign of Next.js or Laravel was seen, in the source or on the running target. Only the general checks ran.</p>
                  ) : (
                    <ul aria-label="Framework checks that ran">
                      {scan.summary.packs.map((one) => (
                        <li key={one.pack}>
                          {packSentences(one).join(" ")} They ran because: {one.why.join(" ")}
                        </li>
                      ))}
                    </ul>
                  )}
                </dd>
              </>
            ) : null}
            {scan.summary?.payment ? (
              <>
                <dt className="text-ink-3">Payment pages</dt>
                <dd className="break-words">
                  {scan.summary.payment.pages.length === 0 ? (
                    <p>None of the {scan.summary.payment.read} pages that were read has a card field, or a script, frame or form of a payment provider.</p>
                  ) : (
                    <>
                      <p>
                        The scripts that each payment page loads, as its HTML names them. The pages were not run, so a script that another script adds is not here.{" "}
                        {scan.summary.payment.compared ? "The list was compared with the one of the scan before." : "No scan before this one kept such a list, so nothing was compared."}
                      </p>
                      <ul aria-label="Payment pages and their scripts" className="mt-1 space-y-2">
                        {scan.summary.payment.pages.map((page) => (
                          <li key={`${page.as ?? ""} ${page.url}`}>
                            <p>
                              {page.url}
                              {page.as ? `, read as ${page.as}` : ""}. {page.why.join(" ")}
                            </p>
                            {page.scripts.length === 0 ? (
                              <p className="text-ink-3">It loads no script.</p>
                            ) : (
                              <ul aria-label={`Scripts of ${page.url}`} className="ml-4 list-disc text-ink-2">
                                {page.scripts.map((script, at) => (
                                  <li key={at}>{sayScript(script)}</li>
                                ))}
                              </ul>
                            )}
                          </li>
                        ))}
                      </ul>
                    </>
                  )}
                </dd>
              </>
            ) : null}
            {sbom ? (
              <>
                <dt className="text-ink-3">Packages</dt>
                <dd className="break-words">
                  {formatCount(sbom.packages)} package{sbom.packages === 1 ? "" : "s"} of the source, named in {sbom.files.length === 1 ? "one file" : `${formatCount(sbom.files.length)} files`}, as {sbom.tool} listed them.{" "}
                  <a href={`/api/scans/${id}/sbom`} download>
                    Save the list (SBOM, CycloneDX {sbom.specVersion})
                  </a>
                </dd>
              </>
            ) : null}
            <dt className="text-ink-3">Identities</dt>
            <dd className="break-words">{identities.length > 0 ? identities.map((i) => `${i.label} (${i.role || "no role set"})`).join(", ") : "None: the scan saw what a visitor sees."}</dd>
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
                      <span className="font-mono text-[13px] break-all text-ink-2">
                        {Object.entries(scan.summary.egress.refusedMethods)
                          .sort(([a], [b]) => a.localeCompare(b))
                          .map(([method, n]) => `${formatCount(n)} ${method}`)
                          .join(", ")}
                      </span>
                    </>
                  ) : null}
                  {egress?.refusedHostHeaders ? `. Also refused, because the Host header named another site: ${formatCount(egress.refusedHostHeaders)}` : null}
                  {egress?.refusedOverrides ? `. Also refused, because a header, the query or the body asked for another method, path or site: ${formatCount(egress.refusedOverrides)}` : null}
                  {egress?.refusedPaths ? `. Also refused, because the path is outside the scope: ${formatCount(egress.refusedPaths)}` : null}
                  {egress?.guardedPaths ? (
                    <>
                      . Not opened, because they look like they sign out or change something:{" "}
                      <span className="font-mono text-[13px] break-all text-ink-2">{egress.guardedPaths.join(", ")}</span>
                    </>
                  ) : null}
                  {egress?.guardedProbes ? `. Not sent, because they look like they change something, though only a scanner's guess: ${formatCount(egress.guardedProbes)}` : null}
                  {egress?.budget ? `. Most the scan might send: ${formatCount(egress.budget.limit)}${egress.budget.refused > 0 ? `, and ${formatCount(egress.budget.refused)} were refused once that many were sent` : ""}` : null}
                </dd>
                {scan.summary.source ? (
                  <>
                    <dt className="text-ink-3">Source</dt>
                    <dd className="break-words">
                      {sourceSentences(scan.summary.source).map((sentence) => (
                        <p key={sentence}>{sentence}</p>
                      ))}
                      {scan.summary.source.changingRoutes.length > 0 ? (
                        <ul aria-label="Routes whose source changes something" className="mt-1 font-mono text-[13px] break-all text-ink-2">
                          {scan.summary.source.changingRoutes.map((one) => (
                            <li key={`${one.route} ${one.file}`} className="py-0.5">
                              {sayPlace(one)}: {one.why}{" "}
                              {allowedNow.has(one.route) ? (
                                <span className="font-sans text-ink">Allowed for the next scan.</span>
                              ) : one.allowable && one.writes && scan.targetId ? (
                                <AllowPlaceDialog scanId={id} place={one.route} covers={one.covers ?? 1} writes={one.writes} ways={(one.ways ?? []).map(sayWay)} />
                              ) : null}
                              {(one.ways ?? []).map((way) => (
                                <span key={way.write} className="block pl-4 font-sans text-ink-3">
                                  {sayWay(way)}
                                </span>
                              ))}
                            </li>
                          ))}
                        </ul>
                      ) : null}
                      {scan.summary.source.tested?.never.length ? (
                        <>
                          <p className="mt-2">Routes in the source that no request of this scan went to:</p>
                          <ul aria-label="Routes in the source that were not tested" className="font-mono text-[13px] break-all text-ink-2">
                            {scan.summary.source.tested.never.map((one) => (
                              <li key={one.template}>
                                {one.template}
                                {one.refused ? <span className="font-sans text-ink-3"> (refused: the source changes something there)</span> : null}
                              </li>
                            ))}
                          </ul>
                        </>
                      ) : null}
                      {scan.summary.source.letThrough?.length ? (
                        <>
                          <p className="mt-2">Let through, because many applications do this on every visit:</p>
                          <ul aria-label="Writes that were let through" className="font-mono text-[13px] break-all text-ink-2">
                            {scan.summary.source.letThrough.map((one) => (
                              <li key={one.write}>
                                {one.write}: {sayPlaces(one)}
                              </li>
                            ))}
                          </ul>
                        </>
                      ) : null}
                      {scan.summary.source.allowed?.length ? (
                        <>
                          <p className="mt-2">Opened because a person allowed it:</p>
                          <ul aria-label="Allowed by a person">
                            {scan.summary.source.allowed.map((one) => (
                              <li key={one.place} className="break-words">
                                <span className="font-mono text-[13px] break-all text-ink-2">{one.place}</span>: {one.reason}
                              </li>
                            ))}
                          </ul>
                        </>
                      ) : null}
                    </dd>
                  </>
                ) : null}
                {recorded.total > 0 ? (
                  <>
                    <dt className="text-ink-3">Recorded</dt>
                    <dd>
                      <Link href={`/scans/${id}/requests`}>
                        {formatCount(recorded.total)} request{recorded.total === 1 ? "" : "s"} with their answers
                      </Link>
                    </dd>
                  </>
                ) : null}
                {egress?.certError ? (
                  <>
                    <dt className="text-ink-3">Certificate</dt>
                    <dd>
                      A browser would not trust it: <span className="font-mono text-[13px]">{egress.certError}</span>
                    </dd>
                  </>
                ) : null}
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
