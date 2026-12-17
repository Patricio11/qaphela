import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { Page, TopBar } from "@/components/shell/top-bar";
import { AccessDecisionDialog } from "@/components/targets/access-decision";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { Table, Td, Th } from "@/components/ui/table";
import { getDb } from "@/db/client";
import { accessTable } from "@/db/queries";
import type { AccessCell, Expectation } from "@/lib/engine/access";
import { accountView, cellState, EXPECTED_WORD, needsDecision, OUTCOME_WORD, rowRank, ruleOf } from "@/lib/findings/access-view";
import { formatCount } from "@/lib/format";

export const metadata = { title: "Access table" };

function Cell({ cell, decided, findingId }: { cell: AccessCell; decided: Expectation | null; findingId: string | undefined }) {
  const state = cellState(cell, decided);
  const word = OUTCOME_WORD[cell.outcome];
  return (
    <div className="flex flex-col gap-0.5">
      <p className="whitespace-nowrap text-ink">
        <span className={cell.outcome === "untested" ? "text-ink-3" : "font-medium"}>{word}</span>
        {cell.status ? <span className="ml-1.5 font-mono text-[12px] text-ink-3">{cell.status}</span> : null}
      </p>
      {state === "unexpected" ? findingId ? <Link href={`/findings/${findingId}`} className="font-medium text-sev-high">Not expected</Link> : <p className="font-medium text-sev-high">Not expected</p> : null}
      <p className="text-[13px] text-ink-2">{cell.detail}</p>
      {decided ? (
        <p className="text-[13px] text-ink-2">Decided: {EXPECTED_WORD[decided].toLowerCase()}</p>
      ) : needsDecision(cell, decided) ? (
        <p className="text-[13px] font-medium text-ink">{cell.proposed ? `Suggested: ${EXPECTED_WORD[cell.proposed].toLowerCase()}. ` : ""}Needs a decision</p>
      ) : null}
    </div>
  );
}

const SOURCE_WORD = { crawl: null, source: "Read from the source. Nothing links to it.", derived: "Worked out from another address." } as const;

export default async function AccessPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const data = await accessTable(getDb(), id);
  if (!data) notFound();
  const { target, scan, rows, rules, findingIds, identityIds } = data;
  const readers = rows[0]?.cells.map(({ subject, label }) => ({ subject, label })) ?? [];
  const ordered = [...rows].sort((a, b) => rowRank(a.cells, a.route, rules) - rowRank(b.cells, b.route, rules) || a.route.localeCompare(b.route));
  const accounts = (scan?.summary?.roles ?? []).map((report) => accountView(report, rows));
  const open = rows.filter((row) => row.cells.some((cell) => needsDecision(cell, ruleOf(rules, row.route, cell.subject)))).length;
  const unexpected = rows.filter((row) => rowRank(row.cells, row.route, rules) === 0).length;

  return (
    <>
      <TopBar title={`Access to ${target.name}`}>
        <Link href={`/targets/${target.id}`} className="font-medium whitespace-nowrap">
          Back to the target
        </Link>
      </TopBar>
      <Page>
        {accounts.length > 0 ? (
          <Panel aria-label="Accounts">
            <PanelHeader title="The accounts" note="What each account reached in this scan, and what the application says about its role. That is a hint for you to confirm, not proof, and never a finding." />
            <ul>
              {accounts.map((account) => (
                <li key={account.id} className="border-b border-rule px-5 py-4 last:border-b-0">
                  <h3 className="font-semibold break-words text-ink">{account.label}</h3>
                  <dl className="mt-1 grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-1">
                    <dt className="text-ink-3">Role</dt>
                    <dd className="break-words">{account.role || <span className="text-ink-2">Not set</span>}</dd>
                    <dt className="text-ink-3">Evidence</dt>
                    <dd className="break-words">{account.evidence.length > 0 ? account.evidence.join(" ") : <span className="text-ink-2">None found.</span>}</dd>
                    <dt className="text-ink-3">Reached</dt>
                    <dd className="break-words">
                      {formatCount(account.opened)} of the routes below opened, {formatCount(account.refused)} refused it.
                      {account.alone.length > 0 ? (
                        <>
                          {" "}
                          Opened for this account only: <span className="font-mono text-[13px] break-all">{account.alone.slice(0, 10).join(", ")}</span>
                          {account.alone.length > 10 ? `, and ${formatCount(account.alone.length - 10)} more` : null}
                        </>
                      ) : null}
                    </dd>
                  </dl>
                  {account.question ? <p className="mt-2 font-medium text-ink">{account.question}</p> : null}
                  {account.secondStep ? <p className="mt-2 font-medium text-ink">{account.secondStep}</p> : null}
                </li>
              ))}
            </ul>
          </Panel>
        ) : null}
        <Panel aria-label="Access table">
          <PanelHeader
            title="Who can open what"
            note="Every route a scan asked for as each identity and as a visitor. Where an address holds one person's record, a cell says what happened when this reader asked for somebody else's. Reads only."
          />
          {scan ? (
            <>
              <p className="border-b border-rule px-5 py-3 text-ink-2">
                From <Link href={`/scans/${scan.id}`}>the scan of <LocalTime iso={scan.queuedAt.toISOString()} /></Link>. {formatCount(rows.length)} route(s), {formatCount(unexpected)} not as expected, {formatCount(open)} waiting for a decision.
              </p>
              <Table>
                <thead>
                  <tr>
                    <Th>Route</Th>
                    {readers.map((reader) => (
                      <Th key={reader.subject ?? ""} className="normal-case">
                        {reader.label}
                      </Th>
                    ))}
                    <Th>
                      <span className="sr-only">Decide</span>
                    </Th>
                  </tr>
                </thead>
                <tbody>
                  {ordered.map((row) => (
                    <tr key={row.route}>
                      <Td className="min-w-52 py-3 align-top">
                        <p className="font-mono text-[13px] break-all text-ink">{row.route}</p>
                        {SOURCE_WORD[row.source] ? <p className="text-[13px] text-ink-2">{SOURCE_WORD[row.source]}</p> : null}
                        {row.sourceFile ? <p className="font-mono text-[12px] break-all text-ink-3">{row.sourceFile}</p> : null}
                      </Td>
                      {row.cells.map((cell) => (
                        <Td key={cell.subject ?? ""} className="min-w-48 py-3 align-top">
                          <Cell cell={cell} decided={ruleOf(rules, row.route, cell.subject)} findingId={cell.finding ? findingIds.get(cell.finding) : undefined} />
                        </Td>
                      ))}
                      <Td className="py-3 text-right align-top">
                        <AccessDecisionDialog
                          targetId={target.id}
                          route={row.route}
                          readers={row.cells
                            .filter((cell) => cell.subject === null || identityIds.has(cell.subject))
                            .map((cell) => ({ subject: cell.subject, label: cell.label, happened: OUTCOME_WORD[cell.outcome].toLowerCase(), decided: ruleOf(rules, row.route, cell.subject), proposed: cell.proposed }))}
                        />
                      </Td>
                    </tr>
                  ))}
                </tbody>
              </Table>
            </>
          ) : (
            <p className="px-5 py-4 text-ink-2">No comparison yet. Add at least one identity, give it a private text, then run a Standard or Deep scan. Two accounts with the same role show the most.</p>
          )}
        </Panel>
      </Page>
    </>
  );
}
