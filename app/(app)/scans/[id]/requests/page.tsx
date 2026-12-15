import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { EvidenceBlock } from "@/components/findings/evidence-block";
import { Page, TopBar } from "@/components/shell/top-bar";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { scanExchanges, scanWithTarget } from "@/db/queries";
import { cn } from "@/lib/cn";
import { formatCount } from "@/lib/format";

export const metadata = { title: "Recorded requests" };

const PAGE_SIZE = 50;

type Row = Awaited<ReturnType<typeof scanExchanges>>["rows"][number];

const headerLines = (headers: Record<string, string | string[]>) => Object.entries(headers).flatMap(([name, value]) => (Array.isArray(value) ? value : [value]).map((one) => `${name}: ${one}`));

function messages(row: Row) {
  const url = new URL(row.url);
  const request = [`${row.method} ${url.pathname}${url.search} HTTP/1.1`, `host: ${url.host}`, ...headerLines(row.requestHeaders)];
  if (row.identityLabel) request.push(`[the session of ${row.identityLabel} goes here]`);
  const response = [`HTTP/1.1 ${row.status ?? ""}`, ...headerLines(row.responseHeaders)];
  const body = row.responseBody === null ? (row.responseBytes ? `[${formatCount(row.responseBytes)} bytes, not text, not stored]` : "") : row.responseBody;
  return { request: request.join("\n") + (row.requestBody ? `\n\n${row.requestBody}` : ""), response: response.join("\n") + (body ? `\n\n${body}` : "") };
}

/** The requests a scan recorded, credentials removed: what a later check replays, and what a person can read. */
export default async function RequestsPage({ params, searchParams }: { params: Promise<{ id: string }>; searchParams: Promise<{ as?: string | string[]; page?: string | string[] }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const db = getDb();
  const meta = await scanWithTarget(db, id);
  if (!meta || meta.scan.kind !== "scan") notFound();
  const query = await searchParams;
  const as = typeof query.as === "string" ? query.as : undefined;
  const page = Math.min(1000, Math.max(1, Math.floor(Number(query.page)) || 1));
  const { rows, total, byIdentity } = await scanExchanges(db, id, { as, limit: PAGE_SIZE, offset: (page - 1) * PAGE_SIZE });
  const all = byIdentity.reduce((n, group) => n + group.n, 0);
  const href = (next: { as?: string; page?: number }) => {
    const q = new URLSearchParams();
    if (next.as !== undefined) q.set("as", next.as);
    if (next.page && next.page > 1) q.set("page", String(next.page));
    return `/scans/${id}/requests${q.size > 0 ? `?${q}` : ""}`;
  };
  // "" stands for signed out: no label can be empty.
  const choices = [{ value: undefined, label: "Everyone", n: all }, ...byIdentity.map((group) => ({ value: group.label ?? "", label: group.label ?? "Signed out", n: group.n }))];

  return (
    <>
      <TopBar title="Recorded requests">
        <Link href={`/scans/${id}`} className="font-medium whitespace-nowrap">
          Back to the scan
        </Link>
      </TopBar>
      <Page>
        <Panel>
          <PanelHeader title={`Scan of ${meta.targetName ?? "a removed target"}`} note="Up to three requests per method, path and set of parameters, for each identity. Credentials were removed before these were stored." />
          <nav aria-label="Requested by" className="flex flex-wrap gap-x-5 gap-y-2 border-b border-rule px-5 py-3">
            {choices.map((choice) => (
              <Link key={choice.label} href={href({ as: choice.value })} aria-current={choice.value === as ? "page" : undefined} className={cn("whitespace-nowrap", choice.value === as ? "font-semibold text-ink" : "")}>
                {choice.label} <span className="font-mono text-[13px] tabular-nums">{formatCount(choice.n)}</span>
              </Link>
            ))}
          </nav>
          {rows.length === 0 ? (
            <p className="px-5 py-4 text-ink-2">{all === 0 ? "Nothing is recorded for this scan. Recordings are kept for a target's five most recent scans." : "No requests match."}</p>
          ) : (
            <ul>
              {rows.map((row) => {
                const url = new URL(row.url);
                const { request, response } = messages(row);
                return (
                  <li key={row.id} className="border-b border-rule last:border-b-0">
                    <details className="group">
                      <summary className="flex cursor-pointer list-none flex-wrap items-baseline gap-x-3 gap-y-0.5 px-5 py-2.5 hover:bg-panel-2 [&::-webkit-details-marker]:hidden">
                        <span aria-hidden="true" className="w-3 font-mono text-[13px] text-ink-3 group-open:rotate-90">
                          &gt;
                        </span>
                        <span className="min-w-0 flex-1 basis-60 font-mono text-[13px] break-all text-ink">
                          <span className="text-ink-2">{row.method}</span> {url.pathname}
                          {url.search}
                        </span>
                        <span className="text-[13px] whitespace-nowrap text-ink-2">
                          {row.status ?? "no answer"}, {row.identityLabel ?? "signed out"}
                        </span>
                      </summary>
                      <div className="flex min-w-0 flex-col gap-3 px-5 pb-4">
                        <EvidenceBlock evidence={{ kind: "text", text: request }} source="Request" />
                        <EvidenceBlock evidence={{ kind: "text", text: response }} source="Response" />
                      </div>
                    </details>
                  </li>
                );
              })}
            </ul>
          )}
          {total > PAGE_SIZE ? (
            <nav aria-label="Pages" className="flex items-center justify-between gap-3 border-t border-rule px-5 py-3">
              {page > 1 ? <Link href={href({ as, page: page - 1 })}>Previous</Link> : <span className="text-ink-3">Previous</span>}
              <span className="text-ink-2">
                Page {formatCount(page)} of {formatCount(Math.ceil(total / PAGE_SIZE))}
              </span>
              {page * PAGE_SIZE < total ? <Link href={href({ as, page: page + 1 })}>Next</Link> : <span className="text-ink-3">Next</span>}
            </nav>
          ) : null}
        </Panel>
      </Page>
    </>
  );
}
