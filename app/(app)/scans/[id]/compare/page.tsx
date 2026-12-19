import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { SeverityMark } from "@/components/findings/severity";
import { Page, TopBar } from "@/components/shell/top-bar";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { scanWithTarget } from "@/db/queries";
import { sayCompared } from "@/lib/engine/diff";
import { locationText, STATUS_WORD } from "@/lib/findings/view";
import { formatCount } from "@/lib/format";
import { type ComparedRow, scanComparison } from "@/lib/scan/diff";
import { isLive } from "@/lib/scan/progress";

export const metadata = { title: "Scan compared" };

function Group({ title, note, rows, empty }: { title: string; note: string; rows: ComparedRow[]; empty: string }) {
  return (
    <Panel aria-label={title}>
      <PanelHeader title={`${title}: ${formatCount(rows.length)}`} note={note} />
      {rows.length === 0 ? (
        <p className="px-5 py-4 text-ink-2">{empty}</p>
      ) : (
        <ul>
          {rows.map((row) => (
            <li key={row.id} className="flex flex-col gap-1 border-b border-rule px-5 py-3 last:border-b-0">
              <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1">
                <Link href={`/findings/${row.id}`} className="min-w-0 font-medium break-words">
                  {row.title}
                </Link>
                <SeverityMark severity={row.severity} />
              </div>
              <p className="font-mono text-[13px] break-all text-ink-2">{locationText(row.location)}</p>
              <p className="text-[13px] text-ink-2">
                Status: {STATUS_WORD[row.status]}.{row.reopened ? " A person had marked it fixed, and this scan found it again." : ""}
              </p>
              {row.why ? <p className="break-words text-ink-2">{row.why}</p> : null}
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

export default async function ScanComparePage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const db = getDb();
  const meta = await scanWithTarget(db, id);
  if (!meta || meta.scan.kind !== "scan") notFound();
  const compared = isLive(meta.scan.status) ? null : await scanComparison(db, id);

  return (
    <>
      <TopBar title={`Scan of ${meta.targetName ?? "a removed target"}, compared`}>
        <Link href={`/scans/${id}`} className="font-medium whitespace-nowrap">
          The scan
        </Link>
      </TopBar>
      <Page>
        {!compared ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">The scan is still running.</p>
            <p className="mt-1 text-ink-2">It is compared with the scan before it when it has ended.</p>
          </Panel>
        ) : !compared.before ? (
          <Panel className="p-5">
            <p className="font-medium text-ink">Nothing to compare with.</p>
            <p className="mt-1 text-ink-2">No scan of this target finished before this one. Everything it found is on <Link href={`/scans/${id}`}>its own page</Link>.</p>
          </Panel>
        ) : (
          <>
            <Panel className="flex flex-col gap-2 px-5 py-4">
              <p className="break-words text-ink">
                Compared with the {compared.followed === 1 ? "one scan" : `${formatCount(compared.followed)} scans`} of this target that finished before it, the last of them <Link href={`/scans/${compared.before.id}`}>the scan of <LocalTime iso={compared.before.queuedAt.toISOString()} /></Link>:{" "}
                {sayCompared({ fresh: compared.fresh.length, back: compared.back.length, still: compared.still.length, gone: compared.gone.length, notLooked: compared.notLooked.length })}.
              </p>
              <p className="break-words text-ink-2">
                Each finding is followed back to the last scan that saw it. It is called not seen again only when this scan looked for it: every step that reported it then ran to its end now, signed in as the same people. A scan that did not look says nothing. Nothing here changes a finding. Whether one that was not seen again is fixed is for a person to say, on its page.
                {meta.scan.status === "done" ? "" : " This scan did not finish, so much of what the scan before saw was not looked for."}
              </p>
            </Panel>
            <Group title="New" note="No scan saw these before." rows={compared.fresh} empty="This scan found nothing that no scan had seen before." />
            {compared.back.length > 0 ? <Group title="Came back" note="An earlier scan saw these, a scan since looked for them and did not see them, and this one saw them again." rows={compared.back} empty="" /> : null}
            <Group title="Still there" note="An earlier scan saw these, and so did this one." rows={compared.still} empty="Nothing that an earlier scan saw was seen again." />
            <Group title="Not seen again" note="An earlier scan saw these. This scan is the first that looked for them and did not see them." rows={compared.gone} empty="Nothing that this scan looked for is gone." />
            {compared.notLooked.length > 0 ? <Group title="Not looked for" note="An earlier scan saw these, and no scan since has looked for them. This one says nothing about them." rows={compared.notLooked} empty="" /> : null}
          </>
        )}
      </Page>
    </>
  );
}
