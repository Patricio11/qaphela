import Link from "next/link";
import { SeverityMark } from "@/components/findings/severity";
import { NoProject } from "@/components/shell/no-project";
import { Page, TopBar } from "@/components/shell/top-bar";
import { ScanButton } from "@/components/targets/scan-button";
import { RemoveTargetDialog, TargetDialog } from "@/components/targets/target-form";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { listTargets } from "@/db/queries";
import { systemClock } from "@/lib/clock";
import { changeOffer } from "@/lib/containment/check";
import { SEVERITIES } from "@/lib/engine/types";
import { formatCount } from "@/lib/format";
import { currentProject } from "@/lib/project";
import { describeScope, PROFILE_INFO } from "@/lib/targets/validate";

export const metadata = { title: "Targets" };

const SCAN_WORD = { queued: "Queued", running: "Running", done: "Done", failed: "Failed", cancelled: "Cancelled" } as const;

const offerIn = (found: Awaited<ReturnType<typeof changeOffer>> | undefined) => (found && "offer" in found ? found.offer : undefined);

export default async function TargetsPage() {
  const project = await currentProject();
  if (!project) return <NoProject title="Targets" />;
  const all = await listTargets(getDb(), project.id);
  const now = systemClock.now();
  const changes = new Map(await Promise.all(all.map(async (target) => [target.id, await changeOffer(getDb(), target, now)] as const)));

  return (
    <>
      <TopBar title="Targets">
        <TargetDialog trigger={<Button variant="primary">New target</Button>} />
      </TopBar>
      <Page>
        {all.length === 0 ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">No targets yet.</p>
            <p className="mt-1 text-ink-2">Register the app you want to scan. Nothing outside a registered target is ever scanned.</p>
          </Panel>
        ) : (
          <ul className="grid grid-cols-2 gap-5 max-md:grid-cols-1">
            {all.map((target) => {
              const open = [...SEVERITIES].reverse().filter((s) => target.open[s] > 0);
              const profile = PROFILE_INFO[target.profile];
              return (
                <li key={target.id}>
                  <Panel aria-label={target.name} className="flex h-full flex-col">
                    <div className="flex flex-wrap items-start justify-between gap-3 border-b border-rule px-5 py-3">
                      <div className="min-w-0">
                        <h2 className="text-[15px] font-semibold text-ink">
                          <Link href={`/targets/${target.id}`} className="text-ink hover:underline">
                            {target.name}
                          </Link>
                        </h2>
                        <p className="font-mono text-[13px] break-all text-ink-2">{target.baseUrl}</p>
                      </div>
                      <ScanButton targetId={target.id} name={target.name} busy={target.busy} offer={offerIn(changes.get(target.id))} />
                    </div>
                    <dl className="grid flex-1 grid-cols-[auto_1fr] content-start gap-x-5 gap-y-2 px-5 py-3">
                      <dt className="text-ink-3">Scope</dt>
                      <dd className="font-mono text-[13px] break-all">{describeScope(target.scope)}</dd>
                      <dt className="text-ink-3">Profile</dt>
                      <dd>
                        {profile.label}
                        {profile.intrusive ? <span className="ml-2 font-medium text-sev-high">Intrusive</span> : null}
                      </dd>
                      {target.disposableConfirmedAt ? (
                        <>
                          <dt className="text-ink-3">Write tests</dt>
                          <dd>
                            <Link href={`/targets/${target.id}/writes`}>Disposable target</Link>
                          </dd>
                        </>
                      ) : null}
                      <dt className="text-ink-3">Identities</dt>
                      <dd className="break-words">
                        <Link href={`/targets/${target.id}`}>{target.identities.length > 0 ? target.identities.join(", ") : "None, add one"}</Link>
                      </dd>
                      <dt className="text-ink-3">Last scan</dt>
                      <dd>
                        {target.lastScan ? (
                          <Link href={`/scans/${target.lastScan.id}`}>
                            {SCAN_WORD[target.lastScan.status]} <LocalTime iso={target.lastScan.queuedAt.toISOString()} />
                          </Link>
                        ) : (
                          <span className="text-ink-2">Never scanned</span>
                        )}
                      </dd>
                      <dt className="text-ink-3">Open findings</dt>
                      <dd className="flex flex-wrap gap-x-4 gap-y-1">
                        {open.length === 0 ? (
                          <span className="text-ink-2">None</span>
                        ) : (
                          open.map((severity) => (
                            <span key={severity} className="inline-flex items-center gap-1.5">
                              <span className="font-mono text-[13px] font-medium tabular-nums">{formatCount(target.open[severity])}</span>
                              <SeverityMark severity={severity} />
                            </span>
                          ))
                        )}
                      </dd>
                      {target.notes ? (
                        <>
                          <dt className="text-ink-3">Notes</dt>
                          <dd className="break-words whitespace-pre-wrap text-ink-2">{target.notes}</dd>
                        </>
                      ) : null}
                    </dl>
                    <div className="flex justify-end gap-2 border-t border-rule px-5 py-2">
                      <RemoveTargetDialog id={target.id} name={target.name} />
                      <TargetDialog
                        target={{
                          id: target.id,
                          name: target.name,
                          baseUrl: target.baseUrl,
                          pathPrefixes: target.scope.pathPrefixes.join("\n"),
                          overrideNames: target.scope.overrideNames?.join("\n") ?? "",
                          profile: target.profile,
                          notes: target.notes ?? "",
                          disposable: target.disposableConfirmedAt !== null,
                          containerName: target.containerName ?? "",
                          requestBudget: target.requestBudget === null ? "" : String(target.requestBudget),
                        }}
                        trigger={
                          <Button size="sm" aria-label={`Edit target ${target.name}`}>
                            Edit
                          </Button>
                        }
                      />
                    </div>
                  </Panel>
                </li>
              );
            })}
          </ul>
        )}
      </Page>
    </>
  );
}
