import Link from "next/link";
import { LocalTime } from "@/components/ui/local-time";
import { CHANGE_WORD, cleanupWord, needsPerson, opWord, whatToDo } from "@/lib/writes/change-words";
import type { ChangeView } from "@/lib/writes/changes";
import { CheckAgainButton, ReportSettledDialog } from "./change-actions";

/** One entry of the ledger: what was sent, what is known about it, and what a person has to do. `named`: say which target and scan. */
function ChangeRow({ view, named }: { view: ChangeView; named: boolean }) {
  const { change, events, checkable, scanThere, targetThere } = view;
  const open = needsPerson(change);
  const todo = whatToDo(change);
  const request = `${change.method} ${change.url}`;
  const cleanup = cleanupWord(change);
  return (
    <li className="border-b border-rule px-5 py-4 last:border-b-0">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0 flex-1 basis-72">
          <p className={open ? "font-medium text-sev-high" : "font-medium text-ink"}>
            {CHANGE_WORD[change.state]}
            {cleanup ? <span className="font-normal text-ink-2">. Clean-up: {cleanup}</span> : null}
          </p>
          <p className="break-words text-ink-2">
            {opWord(change)}
            {change.identityLabel ? `, as ${change.identityLabel}` : ", signed out"}, <LocalTime iso={change.createdAt.toISOString()} />
            {change.responseStatus === null ? null : `. The answer was ${change.responseStatus}`}
          </p>
          {named ? (
            <p className="break-words text-ink-2">
              {change.targetName}, {change.origin}
              {targetThere ? null : ". The target was removed from Qaphela"}
              {scanThere ? (
                <>
                  . <Link href={`/scans/${change.scanId}`}>Open the scan</Link>
                </>
              ) : null}
            </p>
          ) : null}
          <p className="mt-1 font-mono text-[13px] break-all text-ink">{request}</p>
          {change.note ? <p className="mt-1 break-words text-ink-2">{change.note}</p> : null}
          {todo ? <p className="mt-2 break-words text-ink">{todo}</p> : null}
        </div>
        {open || checkable ? (
          <div className="flex flex-wrap gap-2">
            {checkable ? <CheckAgainButton id={change.id} what={request} checking={change.checkRequestedAt !== null} /> : null}
            {open ? <ReportSettledDialog id={change.id} what={request} removes={change.op === "create"} /> : null}
          </div>
        ) : null}
      </div>
      <details className="mt-2">
        <summary className="cursor-pointer text-[13px] text-ink-2">History and what was sent</summary>
        <ol className="mt-2 flex flex-col gap-1 text-[13px]">
          {events.map((event) => (
            <li key={event.id} className="break-words text-ink-2">
              <LocalTime iso={event.at.toISOString()} />: {event.by ? `${event.by} reported: ` : ""}
              {event.detail}
            </li>
          ))}
        </ol>
        {change.bodyExcerpt ? <p className="mt-2 font-mono text-[12px] break-all whitespace-pre-wrap text-ink-2">{change.bodyExcerpt}</p> : null}
        {change.marker ? <p className="mt-1 font-mono text-[12px] break-all text-ink-3">{change.marker}</p> : null}
      </details>
    </li>
  );
}

/** What needs a person is open. The rest is folded, with its number. */
export function ChangeList({ changes, named = false }: { changes: ChangeView[]; named?: boolean }) {
  const open = changes.filter((one) => needsPerson(one.change));
  const rest = changes.filter((one) => !needsPerson(one.change));
  return (
    <>
      {open.length > 0 ? (
        <ul aria-label="Changes that need you">
          {open.map((view) => (
            <ChangeRow key={view.change.id} view={view} named={named} />
          ))}
        </ul>
      ) : null}
      {rest.length > 0 ? (
        <details className={open.length > 0 ? "border-t border-rule" : undefined}>
          <summary className="cursor-pointer px-5 py-3 text-ink-2">
            {rest.length} {open.length > 0 ? "other " : ""}change{rest.length === 1 ? "" : "s"} that need{rest.length === 1 ? "s" : ""} nothing from you
          </summary>
          <ul aria-label="Other changes" className="border-t border-rule">
            {rest.map((view) => (
              <ChangeRow key={view.change.id} view={view} named={named} />
            ))}
          </ul>
        </details>
      ) : null}
    </>
  );
}
