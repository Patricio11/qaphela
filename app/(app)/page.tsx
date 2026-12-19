import Link from "next/link";
import { SeveritySummaryStrip } from "@/components/findings/severity";
import { Trend } from "@/components/findings/trend";
import { Page, TopBar } from "@/components/shell/top-bar";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { latestSelfTest, listScans, listTargets, openByCategory, openSeverityCounts, projectCounts, targetTrends } from "@/db/queries";
import { sayCompared, sayNeedsALook } from "@/lib/engine/diff";
import { CATEGORY_WORD } from "@/lib/findings/view";
import { scanComparison } from "@/lib/scan/diff";
import { dockerHealth } from "@/lib/docker/client";
import { formatCount } from "@/lib/format";
import { currentProject } from "@/lib/project";
import { countForPerson } from "@/lib/writes/changes";

export const metadata = { title: "Dashboard" };

type Attention = { text: string; href: string; action: string };

/** What needs a person, most pressing first. Each line names the next step. */
function attention(
  health: Awaited<ReturnType<typeof dockerHealth>>,
  selfTest: Awaited<ReturnType<typeof latestSelfTest>>,
  lastScan: { id: string; status: string; targetName: string } | undefined,
  changes: number,
  fresh: { targetName: string; scanId: string; high: { fresh: number; back: number } }[],
): Attention[] {
  const items: Attention[] = [];
  // What the last finished scan of a target found at High or above that no scan had seen before, or that came back.
  for (const one of fresh) {
    for (const text of sayNeedsALook(one.targetName, one.high)) items.push({ text, href: `/scans/${one.scanId}/compare`, action: "Open the comparison" });
  }
  if (changes > 0) items.push({ text: `${formatCount(changes)} change${changes === 1 ? "" : "s"} to a target need${changes === 1 ? "s" : ""} you.`, href: "/changes", action: "Open the changes" });
  if (health.state === "down") {
    items.push({ text: "Docker engine not reachable. Scans cannot run.", href: "/integrations", action: "See Docker status" });
  } else if (health.state === "images_missing") {
    const missing = health.images.filter((i) => !i.present).map((i) => i.label);
    items.push({ text: `Scanner image missing: ${missing.join(", ")}.`, href: "/integrations", action: "Pull or build it" });
  }
  if (lastScan?.status === "failed") {
    items.push({ text: `The last scan of ${lastScan.targetName} failed.`, href: `/scans/${lastScan.id}`, action: "Open the scan" });
  }
  if (!selfTest) {
    items.push({ text: "The self-test has not run on this machine yet.", href: "/integrations", action: "Run the self-test" });
  } else if (selfTest.status === "failed") {
    items.push({ text: `The last self-test failed: ${selfTest.error ?? "see its log"}`, href: "/integrations", action: "Open the self-test" });
  }
  return items;
}

const SCAN_WORD = { queued: "Queued", running: "Running", done: "Done", failed: "Failed", cancelled: "Cancelled" } as const;

export default async function DashboardPage() {
  const db = getDb();
  const project = await currentProject();
  const [severity, counts, recent, selfTest, health, changes] = await Promise.all([
    openSeverityCounts(db, project?.id ?? null),
    project ? projectCounts(db, project.id) : { targets: 0, scans: 0 },
    project ? listScans(db, project.id, 5) : [],
    latestSelfTest(db),
    dockerHealth(),
    project ? countForPerson(db, { projectId: project.id }) : 0,
  ]);
  const [categories, targetRows, trends] = project ? await Promise.all([openByCategory(db, project.id), listTargets(db, project.id), targetTrends(db, project.id)]) : [[], [], []];
  // Each target with the last scan of it that finished, and that scan compared with the one before.
  const results = await Promise.all(
    targetRows.map(async (target) => {
      const scansOf = trends.find((one) => one.targetId === target.id)?.scans ?? [];
      const last = scansOf.at(-1);
      return { target, scans: scansOf, last, compared: last ? await scanComparison(db, last.id) : null };
    }),
  );
  const serious = (rows: { severity: string }[]) => rows.filter((row) => row.severity === "high" || row.severity === "critical").length;
  const fresh = results.flatMap((one) => (one.last && one.compared ? [{ targetName: one.target.name, scanId: one.last.id, high: { fresh: serious(one.compared.fresh), back: serious(one.compared.back) } }] : []));
  const items = attention(health, selfTest, recent[0], changes, fresh);

  return (
    <>
      <TopBar title="Dashboard" />
      <Page>
        <section aria-labelledby="open-findings" className="flex flex-col gap-2">
          <h2 id="open-findings" className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">
            Open findings{project ? ` in ${project.name}` : ""}
          </h2>
          <SeveritySummaryStrip counts={severity} />
        </section>

        {!project ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No project yet.</p>
            <p className="mt-1 text-ink-2">
              <Link href="/projects">Create a project</Link> for the application you want to scan.
            </p>
          </Panel>
        ) : counts.targets === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No targets yet.</p>
            <p className="mt-1 text-ink-2">
              <Link href="/targets">Register the app you want to scan.</Link>
            </p>
          </Panel>
        ) : null}

        <div className="grid grid-cols-2 gap-5 max-md:grid-cols-1">
          <Panel>
            <PanelHeader title="Needs attention" />
            {items.length === 0 ? (
              <p className="px-5 py-4 text-ink-2">Nothing needs attention.</p>
            ) : (
              <ul>
                {items.map((item) => (
                  <li key={item.text} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-rule px-5 py-3 last:border-b-0">
                    <span className="min-w-0 break-words text-ink">{item.text}</span>
                    <Link href={item.href} className="font-medium whitespace-nowrap">
                      {item.action}
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </Panel>

          <Panel>
            <PanelHeader title="Recent scans" action={recent.length > 0 ? <Link href="/scans" className="font-medium">All scans</Link> : undefined} />
            {recent.length === 0 ? (
              <p className="px-5 py-4 text-ink-2">No scans yet.</p>
            ) : (
              <ul>
                {recent.map((scan) => (
                  <li key={scan.id} className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1 border-b border-rule px-5 py-3 last:border-b-0">
                    <Link href={`/scans/${scan.id}`} className="font-medium">
                      {scan.targetName}
                    </Link>
                    <span className="text-ink-2">
                      {SCAN_WORD[scan.status]}
                      {scan.summary ? `, ${formatCount(scan.summary.findingsNew)} new` : ""} <LocalTime iso={scan.queuedAt.toISOString()} />
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </Panel>
        </div>

        {results.length > 0 ? (
          <Panel aria-label="Targets">
            <PanelHeader title="Targets" note="Each with the last scan of it that finished, and how many findings its last finished scans saw. The line shows counts, oldest on the left. It is no score." action={<Link href="/targets" className="font-medium">All targets</Link>} />
            <ul>
              {results.map(({ target, scans, last, compared }) => (
                <li key={target.id} className="grid grid-cols-[minmax(0,1fr)_auto] items-start gap-x-6 gap-y-2 border-b border-rule px-5 py-4 last:border-b-0 max-md:grid-cols-1">
                  <div className="flex min-w-0 flex-col gap-1">
                    <p className="font-medium break-words text-ink">{target.name}</p>
                    <p className="font-mono text-[13px] break-all text-ink-2">{target.baseUrl}</p>
                    {last ? (
                      <p className="break-words text-ink-2">
                        <Link href={`/scans/${last.id}`}>The scan of <LocalTime iso={last.at.toISOString()} /></Link>
                        {compared?.before ? (
                          <>
                            , compared with the scans before: {sayCompared({ fresh: compared.fresh.length, back: compared.back.length, still: compared.still.length, gone: compared.gone.length, notLooked: compared.notLooked.length })}.{" "}
                            <Link href={`/scans/${last.id}/compare`}>Open the comparison</Link>
                          </>
                        ) : (
                          <> saw {formatCount(last.seen)} finding{last.seen === 1 ? "" : "s"}. No scan finished before it, so there is nothing to compare it with.</>
                        )}
                      </p>
                    ) : (
                      <p className="text-ink-2">No scan of it has finished yet.</p>
                    )}
                  </div>
                  {scans.length > 0 ? <Trend target={target.name} scans={scans} /> : null}
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}

        {project && categories.length > 0 ? (
          <Panel aria-label="Open findings by category">
            <PanelHeader title="Open findings by category" />
            <ul className="grid grid-cols-3 gap-x-8 px-5 py-3 max-md:grid-cols-2 max-sm:grid-cols-1">
              {categories.map((row) => (
                <li key={row.category} className="flex items-baseline justify-between gap-3 border-b border-rule py-1.5">
                  <Link href={`/findings?category=${row.category}&status=open`}>{CATEGORY_WORD[row.category]}</Link>
                  <span className="font-mono text-[13px] font-medium text-ink tabular-nums">{formatCount(row.n)}</span>
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}

        <Panel>
          <dl className="flex flex-wrap gap-x-10 gap-y-2 px-5 py-3">
            <div className="flex gap-2">
              <dt className="text-ink-2">Targets</dt>
              <dd className="font-mono text-[13px] font-medium tabular-nums">{formatCount(counts.targets)}</dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-ink-2">Scans</dt>
              <dd className="font-mono text-[13px] font-medium tabular-nums">{formatCount(counts.scans)}</dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-ink-2">Changes to targets</dt>
              <dd>
                <Link href="/changes">Open</Link>
              </dd>
            </div>
            <div className="flex gap-2">
              <dt className="text-ink-2">Last self-test</dt>
              <dd>
                {selfTest ? (
                  <>
                    <span className="mr-2">{selfTest.status === "done" ? "Passed" : selfTest.status === "failed" ? "Failed" : "In progress"}</span>
                    <LocalTime iso={selfTest.queuedAt.toISOString()} />
                  </>
                ) : (
                  <span className="text-ink-2">Not run</span>
                )}
              </dd>
            </div>
          </dl>
        </Panel>
      </Page>
    </>
  );
}
