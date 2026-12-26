"use client";

import { useRouter } from "next/navigation";
import { useState, useTransition } from "react";
import { startScanAction } from "@/app/(app)/scans/actions";
import { useDocker } from "@/components/shell/docker-status";
import { Button } from "@/components/ui/button";
import { Checkbox } from "@/components/ui/checkbox";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { LocalTime } from "@/components/ui/local-time";
import { useToast } from "@/components/ui/toast";
import { type ApprovalInput, APPROVE_CHANGES, NO_REAL_DATA, NO_REAL_DATA_OUTSIDE, NOT_CHECKED, VALID_MINUTES } from "@/lib/containment/approval-words";
import type { ChangeOffer } from "@/lib/containment/check";
import { CHECK_TITLE } from "@/lib/containment/rules-words";

/**
 * Starts a scan of a registered target and opens its page, where the steps run live. `offer`: this scan could
 * change something, so it is asked first. Every time, and "without them" is what the keyboard starts on.
 */
export function ScanButton({ targetId, name, busy, offer }: { targetId: string; name: string; busy: boolean; offer?: ChangeOffer }) {
  const router = useRouter();
  const toast = useToast();
  const docker = useDocker();
  const [open, setOpen] = useState(false);
  const [pending, startTransition] = useTransition();
  const blocked = docker.state === "down";
  const start = (approval?: ApprovalInput) =>
    startTransition(async () => {
      const result = await startScanAction(targetId, approval);
      if (result.ok) router.push(`/scans/${result.value.scanId}`);
      else {
        setOpen(false);
        toast({ title: "The scan did not start.", detail: result.error, tone: "error" });
        router.refresh();
      }
    });
  const button = (
    <Button
      variant="primary"
      size="sm"
      aria-label={`Scan ${name}`}
      title={blocked ? "Blocked: Docker engine not reachable." : undefined}
      disabled={pending || busy || blocked}
      onClick={offer ? undefined : () => start()}
    >
      {busy ? "Scanning" : "Scan"}
    </Button>
  );
  if (!offer) return button;
  return (
    <Dialog open={open} onOpenChange={setOpen}>
      <DialogTrigger asChild>{button}</DialogTrigger>
      <DialogContent title="This scan can change the target" description="You approve it for this one scan, or scan without it.">
        {/* Made again each time it opens, so no box is ever ticked already. */}
        <Approve offer={offer} pending={pending} start={start} without="Scan without them" unticked="Tick this, or scan without the changes." />
      </DialogContent>
    </Dialog>
  );
}

/** Those that change or delete what is there come first and apart, so that nobody takes one for a test that only adds. */
export function OfferedTests({ tests }: { tests: ChangeOffer["tests"] }) {
  const modifying = tests.filter((one) => one.modifies !== undefined);
  const others = tests.filter((one) => one.modifies === undefined);
  return (
    <>
      {modifying.length > 0 ? (
        <div className="rounded-panel border border-sev-high bg-sev-high-soft px-4 py-3">
          <h3 className="font-semibold text-ink">Changes or deletes what is already there</h3>
          <ul aria-label="Tests that change or delete what is already there" className="mt-1 max-h-60 overflow-y-auto">
            {modifying.map((one) => (
              <li key={one.name} className="border-b border-rule py-2 text-[13px] break-words text-ink-2 last:border-b-0">
                <p className="text-[14px] font-medium text-ink">{one.name}</p>
                <p>
                  <span className="font-medium text-ink">What it does:</span> {one.what}
                </p>
                <p>
                  <span className="font-medium text-ink">What it changes or deletes:</span> {one.modifies}
                </p>
                <p className="font-medium text-ink">{one.leaves}</p>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {others.length > 0 ? (
        <div>
          <h3 className="font-semibold text-ink">What it does</h3>
          <ul aria-label="Tests that change something" className="mt-1 max-h-48 overflow-y-auto">
            {others.map((one) => (
              <li key={one.name} className="border-b border-rule py-2 last:border-b-0">
                <p className="font-medium break-words text-ink">{one.name}</p>
                <p className="text-[13px] break-words text-ink-2">
                  {one.what} {one.leaves}
                </p>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
    </>
  );
}

/**
 * What is asked before anything is changed. `without`: the name of the way on that changes nothing, which the keyboard
 * starts on. For a scan it scans without the changes. For a retest it starts nothing: `start` is then called with no approval.
 */
export function Approve({ offer, pending, start, without, unticked }: { offer: ChangeOffer; pending: boolean; start: (approval?: ApprovalInput) => void; without: string; unticked: string }) {
  const [noRealData, setNoRealData] = useState(false);
  const [approved, setApproved] = useState(false);
  const [missing, setMissing] = useState(false);
  return (
    <div className="flex flex-col gap-4">
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-1">
        <dt className="text-ink-3">Address</dt>
        <dd className="font-mono text-[13px] break-all">{offer.baseUrl}</dd>
        {offer.uncontained ? null : (
          <>
            <dt className="text-ink-3">Container</dt>
            <dd className="font-mono text-[13px] break-all">{offer.container}</dd>
          </>
        )}
        {offer.group.length > 1 ? (
          <>
            <dt className="text-ink-3">With it</dt>
            <dd className="font-mono text-[13px] break-all">{offer.group.filter((one) => one !== offer.container).join(", ")}</dd>
          </>
        ) : null}
        <dt className="text-ink-3">Containment</dt>
        {offer.uncontained ? (
          <dd>
            <span className="font-medium text-sev-high">Not checked.</span> You declared this target a test system outside Docker <LocalTime iso={offer.uncontained} />.
          </dd>
        ) : (
          <dd>
            Verified <LocalTime iso={offer.checkedAt} />. The worker checks it again before it changes anything.
          </dd>
        )}
      </dl>
      <OfferedTests tests={offer.tests} />
      {offer.notRun?.length ? (
        <ul aria-label="What will not run" className="rounded-panel border border-rule-strong px-4 py-3 text-[13px] text-ink-2">
          {offer.notRun.map((one) => (
            <li key={one.name} className="break-words">
              <span className="font-medium text-ink">{one.name}.</span> {one.why}
            </li>
          ))}
        </ul>
      ) : null}
      <details hidden={Boolean(offer.uncontained)}>
        <summary className="cursor-pointer text-ink-2">What was checked</summary>
        <ul className="mt-1 text-[13px] text-ink-2">
          {offer.checks.map((one) => (
            <li key={one.id} className="py-0.5">
              {CHECK_TITLE[one.id]}. {one.detail}
            </li>
          ))}
        </ul>
      </details>
      <div className="flex flex-col gap-3 rounded-panel border border-sev-medium bg-sev-medium-soft px-4 py-3">
        {offer.uncontained ? (
          <p className="text-ink">
            <span className="font-medium">{NOT_CHECKED}</span>
          </p>
        ) : (
          <p className="text-ink">
            <span className="font-medium">Qaphela cannot see whether the data is a copy of real data.</span> Only you can say that.
          </p>
        )}
        <Checkbox label={offer.uncontained ? NO_REAL_DATA_OUTSIDE : NO_REAL_DATA} checked={noRealData} onCheckedChange={setNoRealData} error={missing && !noRealData ? unticked : undefined} />
        <Checkbox label={APPROVE_CHANGES} checked={approved} onCheckedChange={setApproved} error={missing && !approved ? unticked : undefined} />
        <p className="text-[13px] text-ink-2">It ends after {VALID_MINUTES} minutes in the queue, or when the target, its recipes, the templates or its container change.</p>
      </div>
      <div className="flex flex-wrap justify-end gap-2">
        <Button autoFocus disabled={pending} onClick={() => start()}>
          {without}
        </Button>
        <Button variant="primary" disabled={pending} onClick={() => (noRealData && approved ? start({ plan: offer.plan, fingerprint: offer.fingerprint, noRealData, approved, ...(offer.uncontained ? { uncontained: true } : {}) }) : setMissing(true))}>
          Run these tests
        </Button>
      </div>
    </div>
  );
}
