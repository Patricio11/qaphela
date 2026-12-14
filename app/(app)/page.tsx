import Link from "next/link";
import { SeveritySummaryStrip } from "@/components/findings/severity";
import { Page, TopBar } from "@/components/shell/top-bar";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { instanceCounts, latestSelfTest, openSeverityCounts } from "@/db/queries";
import { dockerHealth } from "@/lib/docker/client";
import { formatCount } from "@/lib/format";

export const metadata = { title: "Dashboard" };

/** What needs a person, most pressing first. Each line names the next step. */
function attention(
  health: Awaited<ReturnType<typeof dockerHealth>>,
  selfTest: Awaited<ReturnType<typeof latestSelfTest>>,
): { text: string; href: string; action: string }[] {
  const items: { text: string; href: string; action: string }[] = [];
  if (health.state === "down") {
    items.push({ text: "Docker engine not reachable. Scans cannot run.", href: "/integrations", action: "See Docker status" });
  } else if (health.state === "images_missing") {
    const missing = health.images.filter((i) => !i.present).map((i) => i.label);
    items.push({ text: `Scanner image missing: ${missing.join(", ")}.`, href: "/integrations", action: "Pull or build it" });
  }
  if (!selfTest) {
    items.push({ text: "The self-test has not run on this machine yet.", href: "/integrations", action: "Run the self-test" });
  } else if (selfTest.status === "failed") {
    items.push({ text: `The last self-test failed: ${selfTest.error ?? "see its log"}`, href: "/integrations", action: "Open the self-test" });
  }
  return items;
}

export default async function DashboardPage() {
  const db = getDb();
  const [severity, counts, selfTest, health] = await Promise.all([
    openSeverityCounts(db),
    instanceCounts(db),
    latestSelfTest(db),
    dockerHealth(),
  ]);
  const items = attention(health, selfTest);

  return (
    <>
      <TopBar title="Dashboard" />
      <Page>
        <section aria-labelledby="open-findings" className="flex flex-col gap-2">
          <h2 id="open-findings" className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">
            Open findings
          </h2>
          <SeveritySummaryStrip counts={severity} />
        </section>

        {counts.targets === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No targets yet.</p>
            <p className="mt-1 text-ink-2">
              Registering a target and scanning it arrive in Phase 1. Until then,{" "}
              <Link href="/integrations">check that this machine can scan</Link>.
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
            <PanelHeader title="This instance" />
            <dl className="grid grid-cols-[1fr_auto] gap-x-6 px-5 py-2 [&>dd]:py-2 [&>dt]:py-2">
              <dt className="text-ink-2">Projects</dt>
              <dd className="text-right font-mono text-[13px] font-medium tabular-nums">{formatCount(counts.projects)}</dd>
              <dt className="text-ink-2">Targets</dt>
              <dd className="text-right font-mono text-[13px] font-medium tabular-nums">{formatCount(counts.targets)}</dd>
              <dt className="text-ink-2">Scans</dt>
              <dd className="text-right font-mono text-[13px] font-medium tabular-nums">{formatCount(counts.scans)}</dd>
              <dt className="text-ink-2">Last self-test</dt>
              <dd className="text-right">
                {selfTest ? (
                  <>
                    <span className="mr-2">{selfTest.status === "done" ? "Passed" : selfTest.status === "failed" ? "Failed" : "In progress"}</span>
                    <LocalTime iso={selfTest.queuedAt.toISOString()} />
                  </>
                ) : (
                  <span className="text-ink-2">Not run</span>
                )}
              </dd>
            </dl>
          </Panel>
        </div>
      </Page>
    </>
  );
}
