import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { AiReviewPanel } from "@/components/ai/ai-review";
import { reviewView } from "@/lib/ai/review";
import { aiSettings } from "@/lib/ai/settings";
import { Page, TopBar } from "@/components/shell/top-bar";
import { CheckIdentityButton, HandSignInButtons, IdentityDialog, RemoveIdentityDialog } from "@/components/targets/identity-form";
import { RemoveAllowanceButton } from "@/components/scans/allow-place";
import { CheckContainmentButton, CheckList, ContainmentHelp } from "@/components/targets/containment";
import { ActiveDeepSwitch, ActiveRulesForm, ActiveSignedInSwitch } from "@/components/targets/active-signed-in";
import { CheckOwnershipButton } from "@/components/targets/ownership";
import { ScanButton } from "@/components/targets/scan-button";
import { RemoveRouteLabelButton, RouteLabelForm } from "@/components/targets/route-labels";
import { RemoveImportButton, TrafficImportForm } from "@/components/targets/traffic-import";
import { Button } from "@/components/ui/button";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { ownershipRequired, proofAsked } from "@/lib/ownership/check";
import { ACTIVE_CONSENT, DEEP_CONSENT } from "@/lib/targets/active";
import { UNCONTAINED_CONSENT } from "@/lib/targets/uncontained";
import { NO_REAL_DATA_OUTSIDE } from "@/lib/containment/approval-words";
import { UncontainedSwitch } from "@/components/targets/uncontained";
import { proofLine, proofNames, proofUrl } from "@/lib/ownership/proof";
import { Table, Td, Th } from "@/components/ui/table";
import { getDb } from "@/db/client";
import { targetDetail } from "@/db/queries";
import type { HandSignIn } from "@/db/schema";
import { systemClock } from "@/lib/clock";
import { changeOffer } from "@/lib/containment/check";
import { byContainer } from "@/lib/containment/verify";
import { LABEL_WORD } from "@/lib/engine/impact";
import { formatCount } from "@/lib/format";
import { KIND_INFO, MAX_IDENTITIES, sendsInClear } from "@/lib/identities/validate";
import { allowancesOf } from "@/lib/scan/allowances";
import { isLive } from "@/lib/scan/progress";
import { labelCounts, labelsOf } from "@/lib/targets/labels";
import { describeScope, PROFILE_INFO } from "@/lib/targets/validate";
import { countForPerson } from "@/lib/writes/changes";
import { NO_KEY, vaultReady } from "@/lib/vault";

export const metadata = { title: "Target" };

type Identity = NonNullable<Awaited<ReturnType<typeof targetDetail>>>["identities"][number];

const WINDOW_TEXT: Record<HandSignIn, string> = {
  asked: "Opening a browser window on this computer. The worker has to be running.",
  open: "A browser window is open on this computer. Sign in there, then come back and press I am signed in. Leave the window open until then.",
  save: "Keeping the session and closing the window.",
  cancel: "Closing the window.",
};

function LastLogin({ identity }: { identity: Identity }) {
  if (identity.handSignIn) return <span className="text-ink">{WINDOW_TEXT[identity.handSignIn]}</span>;
  if (identity.checkRequestedAt) return <span className="text-ink-2">Checking. The worker has to be running.</span>;
  if (!identity.lastLoginAt) return <span className="text-ink-2">Not tried yet</span>;
  return (
    <>
      <span className={identity.lastLoginOk ? "font-medium text-ink" : "font-medium text-sev-high"}>{identity.lastLoginOk ? "Worked" : "Failed"}</span>{" "}
      <span className="text-ink-2">
        <LocalTime iso={identity.lastLoginAt.toISOString()} />
      </span>
      {identity.lastLoginNote ? <span className="block text-[13px] break-words text-ink-2">{identity.lastLoginNote}</span> : null}
    </>
  );
}

export default async function TargetPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const detail = await targetDetail(getDb(), id);
  if (!detail) notFound();
  const { target, identities, imports, lastScan } = detail;
  const allowances = await allowancesOf(getDb(), id);
  const [labels, reached] = await Promise.all([labelsOf(getDb(), id), labelCounts(getDb(), id)]);
  const waiting = await countForPerson(getDb(), { targetId: id, baseUrl: target.baseUrl });
  const { containment } = target;
  const [proofRequired, proofWanted] = await Promise.all([ownershipRequired(getDb()), proofAsked(getDb(), target)]);
  const changes = await changeOffer(getDb(), target, systemClock.now());
  const ready = vaultReady();
  const ai = await aiSettings(getDb());
  const review = await reviewView(getDb(), target.aiReview);
  // To a container it goes over a network inside Docker, and no other.
  const inClear = sendsInClear(target.baseUrl) && !byContainer(target);

  return (
    <>
      <TopBar title={target.name}>
        {identities.length > 0 ? (
          <Link href={`/targets/${target.id}/access`} className="font-medium whitespace-nowrap">
            Access table
          </Link>
        ) : null}
        <Link href="/targets" className="font-medium whitespace-nowrap max-sm:hidden">
          All targets
        </Link>
        <ScanButton targetId={target.id} name={target.name} busy={lastScan ? isLive(lastScan.status) : false} offer={changes && "offer" in changes ? changes.offer : undefined} />
      </TopBar>
      <Page>
        {ai.enabled || review ? <AiReviewPanel targetId={target.id} review={review} /> : null}
        <Panel>
          <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 px-5 py-4">
            <dt className="text-ink-3">Base URL</dt>
            <dd className="font-mono text-[13px] break-all">{target.baseUrl}</dd>
            <dt className="text-ink-3">Scope</dt>
            <dd className="font-mono text-[13px] break-all">{describeScope(target.scope)}</dd>
            <dt className="text-ink-3">Profile</dt>
            <dd>
              {PROFILE_INFO[target.profile].label}
              {PROFILE_INFO[target.profile].intrusive ? <span className="ml-2 font-medium text-sev-high">Intrusive</span> : null}
            </dd>
            <dt className="text-ink-3">Write tests</dt>
            <dd>
              {target.disposableConfirmedAt ? (
                <>
                  Disposable, according to the operator, since <LocalTime iso={target.disposableConfirmedAt.toISOString()} />. <Link href={`/targets/${target.id}/writes`}>Write recipes</Link>
                </>
              ) : (
                <span className="text-ink-2">Off. This target is not marked as disposable.</span>
              )}
            </dd>
            <dt className="text-ink-3">Containment</dt>
            <dd>
              {!target.containerName ? (
                <span className="text-ink-2">Not checked. No container is named for this target.</span>
              ) : !containment ? (
                <>Not checked</>
              ) : (
                <>
                  <span className={containment.ok ? "font-medium" : "font-medium text-sev-high"}>{containment.ok ? "Verified" : "Not verified"}</span> <LocalTime iso={containment.at} />
                </>
              )}
            </dd>
            {changes && "why" in changes ? (
              <>
                <dt className="text-ink-3">Next scan</dt>
                <dd>It only reads: {changes.why}.</dd>
              </>
            ) : null}
            {waiting > 0 ? (
              <>
                <dt className="text-ink-3">Changes</dt>
                <dd>
                  <span className="font-medium text-sev-high">
                    {formatCount(waiting)} change{waiting === 1 ? " needs" : "s need"} you.
                  </span>{" "}
                  <Link href="/changes">Open the changes</Link>
                </dd>
              </>
            ) : null}
          </dl>
        </Panel>

        <Panel aria-label="Ownership">
          <PanelHeader
            title="Ownership"
            note="The proof that this target is yours. One of the two ways is enough. It is asked for again before every scan, so leave it in place."
            action={<CheckOwnershipButton targetId={target.id} />}
          />
          <div className="space-y-3 px-5 py-4">
            <p>
              {target.ownership ? (
                <>
                  <span className={target.ownership.ok ? "font-medium text-ink" : "font-medium text-sev-high"}>{target.ownership.ok ? "Proven" : "Not proven"}</span> <LocalTime iso={target.ownership.checkedAt} />.{" "}
                  <span className="text-ink-2">{target.ownership.note}</span>
                </>
              ) : (
                <span className="text-ink-2">Not checked yet.</span>
              )}{" "}
              <span className="text-ink-2">{proofWanted ? "This platform refuses a scan without it." : proofRequired ? "It is not asked of this target: it is this computer itself, or a container on it." : "This platform does not ask for it now, so a scan starts without it."}</span>
            </p>
            <div>
              <p className="text-ink-3">The line of this target</p>
              <p className="font-mono text-[13px] break-all">{proofLine(target.ownershipToken)}</p>
            </div>
            <div>
              <p className="text-ink-3">As a file</p>
              <p className="text-ink-2">
                A text file with that line, alone on a line, that answers at <span className="font-mono text-[13px] break-all">{proofUrl(target.baseUrl)}</span>
              </p>
            </div>
            <div>
              <p className="text-ink-3">Or in DNS</p>
              <p className="text-ink-2">
                {proofNames(target.baseUrl) ? (
                  <>
                    A TXT record with that line as its value, on <span className="font-mono text-[13px] break-all">{proofNames(target.baseUrl)?.join(" or ")}</span>
                  </>
                ) : (
                  "Not for this target: it is an address without a name."
                )}
              </p>
            </div>
          </div>
        </Panel>

        {target.containerName || target.disposableConfirmedAt ? (
          <Panel aria-label="Containment">
            <PanelHeader
              title="Containment"
              note="Whether the container of this target is cut off from the internet, from this computer and from everything else. Tests that change something run only where this was verified, and it is checked again before each."
              action={target.containerName ? <CheckContainmentButton targetId={target.id} checking={target.containmentRequestedAt !== null} /> : undefined}
            />
            {!target.containerName ? (
              <p className="px-5 py-4 text-ink-2">Name the Docker container of this target, with Edit on the list of targets. That this target is disposable says nothing about what it can reach.</p>
            ) : containment ? (
              <CheckList checks={containment.checks} />
            ) : (
              <p className="px-5 py-4 text-ink-2">Not checked yet. The check asks Docker, and tries from inside the container to reach the internet and this computer. It changes nothing.</p>
            )}
            <ContainmentHelp />
          </Panel>
        ) : null}

        <Panel aria-label="A test system outside Docker">
          <PanelHeader
            title="A test system outside Docker"
            note="Whether a scan may run its write tests and its payment checks here without a container that Qaphela checked. Off by default: then they run in a checked container only."
            action={<UncontainedSwitch targetId={target.id} on={target.uncontainedAt !== null} told={UNCONTAINED_CONSENT} box={NO_REAL_DATA_OUTSIDE} />}
          />
          <div className="space-y-2 px-5 py-4">
            <p>
              {target.uncontainedAt ? (
                <>
                  <span className="font-medium text-sev-high">Declared</span> since <LocalTime iso={target.uncontainedAt.toISOString()} />.{" "}
                  <span className="text-ink-2">Qaphela cannot check that nothing leaves this system. A scan asks again before it changes anything, and runs nothing but the write tests and the payment checks that are confirmed for this target.</span>
                </>
              ) : (
                <span className="text-ink-2">Off. Nothing is changed on this target unless it is a container whose containment was checked.</span>
              )}
            </p>
            <p className="text-ink-2">{UNCONTAINED_CONSENT}</p>
          </div>
        </Panel>

        <Panel aria-label="Signed-in attack requests">
          <PanelHeader
            title="Signed-in attack requests"
            note="Whether a Deep scan may send its forms and attack requests as the identities of this target. Off by default: signed in, a scan only reads."
            action={<ActiveSignedInSwitch targetId={target.id} on={target.activeSignedInAt !== null} told={ACTIVE_CONSENT} />}
          />
          <div className="space-y-2 px-5 py-4">
            <p>
              {target.activeSignedInAt ? (
                <>
                  <span className="font-medium text-sev-high">Allowed</span> since <LocalTime iso={target.activeSignedInAt.toISOString()} />.{" "}
                  <span className="text-ink-2">
                    {!PROFILE_INFO[target.profile].intrusive ? "The profile of this target is not Deep, so nothing is sent yet." : identities.filter((one) => one.enabled).length === 0 ? "No identity is switched on for this target, so nothing is sent yet." : "The next Deep scan sends them."}
                  </span>
                </>
              ) : (
                <span className="text-ink-2">Off. Signed in, every scan of this target only reads.</span>
              )}
            </p>
            <p className="text-ink-2">{ACTIVE_CONSENT}</p>
            <div className="pt-3">
              <ActiveRulesForm targetId={target.id} never={target.activeRules?.never ?? []} may={target.activeRules?.may ?? []} />
            </div>
            {target.activeSignedInAt ? (
              <div className="mt-4 border-t border-line pt-4">
                <div className="flex items-start justify-between gap-4">
                  <div className="space-y-2">
                    <p>
                      Test destructive routes:{" "}
                      {target.activeDeepAt ? (
                        <>
                          <span className="font-medium text-sev-high">On</span> since <LocalTime iso={target.activeDeepAt.toISOString()} />.
                        </>
                      ) : (
                        <span className="text-ink-2">Off. Routes that delete or change an account stay shut.</span>
                      )}
                    </p>
                    <p className="text-ink-2">{DEEP_CONSENT}</p>
                  </div>
                  <ActiveDeepSwitch targetId={target.id} on={target.activeDeepAt !== null} told={DEEP_CONSENT} />
                </div>
              </div>
            ) : null}
          </div>
        </Panel>

        <Panel aria-label="Identities">
          <PanelHeader
            title="Identities"
            note="Test accounts a scan signs in with, after it has looked at the target signed out. Signed in, it only reads, on every profile."
            action={
              ready && identities.length < MAX_IDENTITIES ? <IdentityDialog targetId={target.id} inClear={inClear} trigger={<Button>Add identity</Button>} /> : undefined
            }
          />
          {!ready ? <p className="px-5 py-4 text-sev-high">{NO_KEY}</p> : null}
          {identities.length === 0 ? (
            ready ? (
              <p className="px-5 py-4 text-ink-2">No identities yet. Without one, a scan sees only what a visitor sees. Use accounts made for testing, never a real person&apos;s.</p>
            ) : null
          ) : (
            <ul>
              {identities.map((identity) => (
                <li key={identity.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 border-b border-rule px-5 py-4 last:border-b-0">
                  <div className="min-w-0 flex-1 basis-72">
                    <h3 className="font-semibold break-words text-ink">
                      {identity.label}
                      {identity.enabled ? null : <span className="ml-2 font-normal text-ink-2">Not used in scans</span>}
                    </h3>
                    <dl className="mt-1 grid grid-cols-[auto_1fr] gap-x-5 gap-y-1">
                      <dt className="text-ink-3">Role</dt>
                      <dd className="break-words">{identity.role || <span className="text-ink-2">Not set. The access table shows what it looks like after a scan.</span>}</dd>
                      <dt className="text-ink-3">Credential</dt>
                      <dd className="break-words">
                        {KIND_INFO[identity.kind].label}
                        {identity.settings.username ? <span className="text-ink-2">, {identity.settings.username}</span> : null}
                        {identity.hasOtp ? <span className="text-ink-2">, with two-factor codes</span> : null}
                      </dd>
                      <dt className="text-ink-3">Private text</dt>
                      <dd className="break-words">{identity.settings.markers?.join(", ") ?? <span className="text-ink-2">None. A leak of its records cannot be proven.</span>}</dd>
                      <dt className="text-ink-3">Last sign-in</dt>
                      <dd>
                        <LastLogin identity={identity} />
                      </dd>
                    </dl>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    <RemoveIdentityDialog id={identity.id} label={identity.label} />
                    <IdentityDialog
                      // A saved change gives the form new starting values.
                      key={identity.updatedAt.toISOString()}
                      targetId={target.id}
                      inClear={inClear}
                      identity={{ id: identity.id, label: identity.label, role: identity.role, kind: identity.kind, settings: identity.settings, hasOtp: identity.hasOtp, enabled: identity.enabled }}
                      trigger={
                        <Button size="sm" aria-label={`Edit identity ${identity.label}`}>
                          Edit
                        </Button>
                      }
                    />
                    {identity.handSignIn ? null : <CheckIdentityButton id={identity.id} label={identity.label} checking={identity.checkRequestedAt !== null} />}
                    {identity.kind === "browser" ? <HandSignInButtons id={identity.id} label={identity.label} state={identity.handSignIn} /> : null}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </Panel>

        {allowances.length > 0 ? (
          <Panel aria-label="Allowed routes">
            <PanelHeader title="Allowed routes" note="Opened by scans although their source changes something. Each holds only for the changes listed with it. If the source does anything else there, it is refused again." />
            <ul>
              {allowances.map((one) => (
                <li key={one.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3 border-b border-rule px-5 py-4 last:border-b-0">
                  <div className="min-w-0 flex-1 basis-72">
                    <h3 className="font-mono text-[13px] font-semibold break-all text-ink">{one.place}</h3>
                    <p className="break-words">{one.reason}</p>
                    <p className="font-mono text-[12px] break-all text-ink-3">{one.writes.join(", ")}</p>
                    <p className="text-[13px] text-ink-2">
                      Allowed <LocalTime iso={one.allowedAt.toISOString()} />
                    </p>
                  </div>
                  <RemoveAllowanceButton id={one.id} place={one.place} />
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}

        <Panel aria-label="What matters on this target">
          <PanelHeader
            title="What matters on this target"
            note="Label the routes where payments, personal data or admin functions are. Each finding then says whether it is at such a route, or leads to one through an attack path. Only you label: Qaphela does not guess what a route is for, and a label changes no severity."
          />
          <div className="flex flex-col gap-3 px-5 py-4">
            <RouteLabelForm targetId={target.id} />
          </div>
          {labels.length > 0 ? (
            <ul className="border-t border-rule">
              {labels.map((one) => {
                const count = reached.get(one.id) ?? { at: 0, leads: 0 };
                return (
                  <li key={one.id} className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2 border-b border-rule px-5 py-3 last:border-b-0">
                    <div className="min-w-0 flex-1 basis-72">
                      <h3 className="break-all text-ink">
                        <span className="font-medium">{LABEL_WORD[one.kind]}</span> <span className="font-mono text-[13px]">{one.route}</span>
                      </h3>
                      {one.note ? <p className="break-words text-ink-2">{one.note}</p> : null}
                      <p className="text-[13px] text-ink-2">
                        {formatCount(count.at)} {count.at === 1 ? "finding is" : "findings are"} at it{count.leads > 0 ? `, and ${formatCount(count.leads)} more ${count.leads === 1 ? "leads" : "lead"} to it` : ""}. Labelled <LocalTime iso={one.labelledAt.toISOString()} />
                      </p>
                    </div>
                    <RemoveRouteLabelButton id={one.id} route={one.route} word={LABEL_WORD[one.kind]} />
                  </li>
                );
              })}
            </ul>
          ) : null}
        </Panel>

        <Panel aria-label="Recorded traffic">
          <PanelHeader title="Recorded traffic" note="Requests you recorded in your own browser or in Burp. The next scan starts its crawl from the pages in them." />
          <div className="flex flex-col gap-3 px-5 py-4">
            <TrafficImportForm targetId={target.id} />
            <p className="text-[13px] text-ink-2">
              Kept: the address, the method, the headers and the fields that were sent. Passwords, cookies and tokens are removed, requests outside the scope are dropped, and what the pages answered is not stored.
            </p>
          </div>
          {imports.length > 0 ? (
            <Table>
              <thead>
                <tr>
                  <Th>File</Th>
                  <Th>From</Th>
                  <Th className="text-right">Requests</Th>
                  <Th className="text-right">Out of scope</Th>
                  <Th>Added</Th>
                  <Th>
                    <span className="sr-only">Remove</span>
                  </Th>
                </tr>
              </thead>
              <tbody>
                {imports.map((item) => (
                  <tr key={item.id}>
                    <Td className="min-w-40 break-all">{item.fileName}</Td>
                    <Td>{item.format === "har" ? "Browser (HAR)" : "Burp"}</Td>
                    <Td className="text-right font-mono text-[13px] tabular-nums">{formatCount(item.kept)}</Td>
                    <Td className="text-right font-mono text-[13px] tabular-nums">{formatCount(item.offScope)}</Td>
                    <Td className="whitespace-nowrap">
                      <LocalTime iso={item.createdAt.toISOString()} />
                    </Td>
                    <Td className="text-right">
                      <RemoveImportButton targetId={target.id} id={item.id} fileName={item.fileName} />
                    </Td>
                  </tr>
                ))}
              </tbody>
            </Table>
          ) : null}
        </Panel>
      </Page>
    </>
  );
}
