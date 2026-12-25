import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { SeverityMark, SeveritySummaryStrip, severityWord } from "@/components/findings/severity";
import { PrintButton } from "@/components/reports/print-button";
import { Page, TopBar } from "@/components/shell/top-bar";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { getDb } from "@/db/client";
import { LOCAL_USER_ID } from "@/db/seed";
import { logAction } from "@/lib/audit";
import { systemClock } from "@/lib/clock";
import { ALL_IMAGES } from "@/lib/docker/images";
import { SEVERITIES } from "@/lib/engine/types";
import { CATEGORY_WORD, STATUS_WORD } from "@/lib/findings/view";
import { formatCount, formatDuration, shortDigest } from "@/lib/format";
import { loadScanReport } from "@/lib/report/load";
import type { NotTestedGroup } from "@/lib/report/not-tested";
import { evidenceText, type ReportComparedRow, type ReportFinding } from "@/lib/report/scan-report";
import { PROFILE_INFO } from "@/lib/targets/validate";

export const metadata = { title: "Scan report" };

const VERIFIED = { unverified: "Not verified", verified: "Verified", refuted: "Refuted by a second method" } as const;
const STEP = { queued: "Did not start", running: "Did not end", done: "Done", failed: "Failed", skipped: "Not run" } as const;

/** On paper a finding shows this much of its proof. The whole is in the JSON file and on the page of the finding. */
const EVIDENCE_LINES = 30;

function cut(text: string): { shown: string; left: number } {
  const lines = text.split("\n");
  return { shown: lines.slice(0, EVIDENCE_LINES).join("\n"), left: Math.max(0, lines.length - EVIDENCE_LINES) };
}

function NotTested({ group }: { group: NotTestedGroup }) {
  return (
    <li className="break-inside-avoid border-b border-rule px-5 py-3 last:border-b-0">
      <h3 className="font-medium text-ink">
        {group.title}
        {group.count !== null ? <span className="ml-2 font-mono text-[13px] font-medium text-ink-2 tabular-nums">{formatCount(group.count)}</span> : null}
      </h3>
      <p className="mt-1 break-words text-ink-2">{group.why}</p>
      {group.items.length > 0 ? (
        <ul aria-label={group.title} className="mt-1 list-disc pl-5 text-[13px] break-words text-ink-2">
          {group.items.map((item, at) => (
            <li key={at} className="py-0.5">
              {item}
            </li>
          ))}
          {group.more > 0 ? <li className="py-0.5 text-ink-3">And {formatCount(group.more)} more. The JSON file and the scan&apos;s own page have what was kept of them.</li> : null}
        </ul>
      ) : null}
    </li>
  );
}

function Finding({ finding, number }: { finding: ReportFinding; number: number }) {
  const [first] = finding.evidence;
  const proof = first ? cut(evidenceText(first.evidence)) : null;
  return (
    <li className="break-inside-avoid border-b border-rule px-5 py-4 last:border-b-0">
      <h4 className="flex flex-wrap items-baseline gap-x-3 gap-y-1 font-medium text-ink">
        <span className="font-mono text-[13px] text-ink-3 tabular-nums">{number}</span>
        <Link href={`/findings/${finding.id}`} className="min-w-0 break-words print:text-black print:no-underline">
          {finding.title}
        </Link>
        {finding.isNew ? <span className="text-[13px] font-medium text-ink-2">New in this scan</span> : null}
      </h4>
      <p className="mt-1 font-mono text-[13px] break-all text-ink-2">{finding.where}</p>
      <p className="mt-1 text-[13px] text-ink-2">
        {CATEGORY_WORD[finding.category]}
        {finding.cwe ? `, ${finding.cwe}` : ""}. Confidence {finding.confidence}. {VERIFIED[finding.verification]}. Status: {STATUS_WORD[finding.status]}. Reported by {finding.tools.join(", ") || "no tool that is still known"}.
        {finding.knownExploited ? ` Known to be used in attacks (${finding.knownExploited}, CISA).` : ""}
      </p>
      <p className="mt-2 break-words text-ink">{finding.description}</p>
      {finding.severityReasons.length > 0 ? <p className="mt-1 break-words text-[13px] text-ink-2">Why {severityWord(finding.severity)}: {finding.severityReasons.join(" ")}</p> : null}
      {finding.reaches.length > 0 ? <p className="mt-1 break-words text-[13px] text-ink-2">{finding.reaches.join(" ")}</p> : null}
      {proof ? (
        <figure className="mt-2 rounded-panel border border-rule bg-panel-2 print:bg-white">
          <figcaption className="border-b border-rule px-3 py-1 font-mono text-[12.5px] text-ink-3">
            {first?.tool} {first?.ruleId}
            {first?.identity ? `, seen as ${first.identity}` : ""}
          </figcaption>
          <pre className="overflow-x-auto px-3 py-2 font-mono text-[12.5px] leading-[1.5] break-all whitespace-pre-wrap text-ink">{proof.shown}</pre>
          {proof.left > 0 ? <p className="border-t border-rule px-3 py-1 text-[12.5px] text-ink-3">Cut here: {formatCount(proof.left)} more lines are on the page of the finding and in the JSON file.</p> : null}
        </figure>
      ) : null}
      <p className="mt-2 break-words text-ink">
        <span className="font-medium">How to fix it.</span> {finding.remediation}
      </p>
    </li>
  );
}

function Compared({ title, note, rows }: { title: string; note: string; rows: ReportComparedRow[] }) {
  if (rows.length === 0) return null;
  return (
    <div className="break-inside-avoid border-b border-rule px-5 py-3 last:border-b-0">
      <h3 className="font-medium text-ink">
        {title} <span className="ml-1 font-mono text-[13px] text-ink-2 tabular-nums">{formatCount(rows.length)}</span>
      </h3>
      <p className="text-[13px] text-ink-2">{note}</p>
      <ul aria-label={title} className="mt-1">
        {rows.map((row) => (
          <li key={row.id} className="flex flex-wrap items-baseline gap-x-3 py-0.5">
            <SeverityMark severity={row.severity} showWord={false} />
            <span className="min-w-0 break-words">{row.title}</span>
            <span className="min-w-0 font-mono text-[13px] break-all text-ink-2">{row.where}</span>
            {row.why ? <span className="min-w-0 text-[13px] break-words text-ink-3">{row.why}</span> : null}
          </li>
        ))}
      </ul>
    </div>
  );
}

export default async function ScanReportPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const db = getDb();
  const loaded = await loadScanReport(db, systemClock, id);
  if (!loaded) notFound();
  const { report, projectId } = loaded;
  await logAction(db, systemClock, { action: "report.opened", subjectType: "scan", subjectId: id, projectId, userId: LOCAL_USER_ID, detail: { findings: report.totals.findings, notTested: report.notTested.length } });
  const { scan, totals } = report;
  const took = scan.startedAt && scan.finishedAt ? formatDuration(new Date(scan.finishedAt).getTime() - new Date(scan.startedAt).getTime()) : null;
  const bySeverity = [...SEVERITIES].reverse().map((severity) => ({ severity, list: report.findings.filter((one) => one.severity === severity) })).filter((one) => one.list.length > 0);
  let number = 0;

  return (
    <>
      <TopBar title={`Report of the scan of ${report.target.name}`}>
        <span className="flex items-center gap-2 print:hidden">
          <Link href={`/scans/${id}`} className="font-medium whitespace-nowrap">
            The scan
          </Link>
          <PrintButton />
        </span>
      </TopBar>
      <Page>
        <Panel>
          <PanelHeader title="What was scanned" note="The target as it was when the scan was queued." />
          <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-5 gap-y-2 px-5 py-3">
            <dt className="text-ink-3">Target</dt>
            <dd className="break-words">{report.target.name}</dd>
            <dt className="text-ink-3">Base URL</dt>
            <dd className="font-mono text-[13px] break-all">{report.target.baseUrl}</dd>
            <dt className="text-ink-3">Scope</dt>
            <dd className="font-mono text-[13px] break-all">{report.target.scope}</dd>
            <dt className="text-ink-3">Profile</dt>
            <dd className="break-words">{scan.profile ? `${PROFILE_INFO[scan.profile].label}. ${PROFILE_INFO[scan.profile].runs}` : ""}</dd>
            <dt className="text-ink-3">Identities</dt>
            <dd className="break-words">{report.identities.length > 0 ? report.identities.map((one) => `${one.label} (${one.role || "no role set"})`).join(", ") : "None: the scan saw what a visitor sees."}</dd>
            <dt className="text-ink-3">Queued</dt>
            <dd>
              <LocalTime iso={scan.queuedAt} />
              {took ? `, took ${took}` : ""}
            </dd>
            <dt className="text-ink-3">Ended</dt>
            <dd className="break-words">{scan.status === "done" ? "It ran to its end." : scan.status === "failed" ? `It failed${scan.error ? `: ${scan.error}` : "."}` : "It was cancelled."}</dd>
            <dt className="text-ink-3">Report made</dt>
            <dd>
              <LocalTime iso={report.generatedAt} /> by Qaphela {report.generator.version}. A status is shown as it is now, not as it was when the scan ended.
            </dd>
          </dl>
        </Panel>

        <section aria-label="Summary" className="flex flex-col gap-3">
          <SeveritySummaryStrip counts={report.counts} />
          <Panel className="px-5 py-3">
            <p className="break-words text-ink">
              {formatCount(totals.findings)} finding{totals.findings === 1 ? "" : "s"}, {formatCount(totals.fresh)} of them new in this scan
              {totals.observations !== null ? `, from ${formatCount(totals.observations)} observation${totals.observations === 1 ? "" : "s"} of the tools` : ""}.
              {totals.requestsAllowed !== null ? ` The scan sent ${formatCount(totals.requestsAllowed)} requests to the target, and its proxy refused ${formatCount(totals.requestsRefused ?? 0)} more.` : ""}
              {totals.urls !== null ? ` The crawl found ${formatCount(totals.urls)} addresses in scope.` : ""}
            </p>
            {report.comparison ? <p className="mt-1 break-words text-ink">Compared with the scans before: {report.comparison.sentence}.</p> : <p className="mt-1 text-ink-2">The target has no earlier scan to compare this one with.</p>}
            <p className="mt-1 break-words text-ink-2">A scan shows weak points that it found. It does not show that there are no others, and it never says that a target complies with a standard. What this scan did not test is listed next, before the findings.</p>
          </Panel>
        </section>

        <Panel aria-label="What was not tested">
          <PanelHeader title="What was not tested" note="Every place where this scan did not look, could not look or was told not to look, with the reason. Nothing here is a finding, and nothing here was shown to be safe." />
          <ul>
            {report.notTested.map((group) => (
              <NotTested key={group.id} group={group} />
            ))}
          </ul>
        </Panel>

        <Panel aria-label="Findings">
          <PanelHeader title="Findings" note="By severity, the highest first. One weakness that several tools reported is one finding, with every tool named." />
          {report.findings.length === 0 ? (
            <p className="px-5 py-4 text-ink-2">This scan observed nothing to report. Read the section above before taking that as good news.</p>
          ) : (
            bySeverity.map(({ severity, list }) => (
              <section key={severity} aria-label={`${severityWord(severity)} findings`}>
                <h3 className="flex items-center gap-3 border-b border-rule bg-panel-2 px-5 py-2 print:bg-white">
                  <SeverityMark severity={severity} />
                  <span className="font-mono text-[13px] font-medium text-ink-2 tabular-nums">{formatCount(list.length)}</span>
                </h3>
                <ol>
                  {list.map((finding) => (
                    <Finding key={finding.id} finding={finding} number={++number} />
                  ))}
                </ol>
              </section>
            ))
          )}
        </Panel>

        {report.comparison ? (
          <Panel aria-label="Compared with the scans before">
            <PanelHeader title="Compared with the scans before" note={`${report.comparison.sentence}. A finding that was not seen again is not called fixed: a person decides that.`} />
            <Compared title="New" note="This scan is the first that saw them." rows={report.comparison.fresh} />
            <Compared title="Back" note="Seen before, not by the scan before this one, and seen again now." rows={report.comparison.back} />
            <Compared title="Not seen again" note="The scan looked where they were and did not see them." rows={report.comparison.gone} />
            <Compared title="Not looked for" note="This scan did not look for them, so it says nothing about them." rows={report.comparison.notLooked} />
          </Panel>
        ) : null}

        <Panel aria-label="What ran">
          <PanelHeader title="What ran" note="Every step of the scan in its order, with how it ended, and the images that ran, each by its digest." />
          <ol className="px-5 py-3">
            {report.steps.map((step, at) => (
              <li key={at} className="break-inside-avoid py-1">
                <span className="font-medium text-ink">{step.title}.</span> <span className="text-ink-2">{STEP[step.status]}.</span> <span className="break-words text-ink-2">{step.summary ?? ""}</span>
              </li>
            ))}
          </ol>
          <ul aria-label="Images" className="border-t border-rule px-5 py-3 font-mono text-[13px]">
            {report.images.map((image) => {
              const pinned = ALL_IMAGES.find((one) => one.key === image.key);
              const label = pinned?.kind === "remote" ? `${pinned.name}:${pinned.tag}` : image.ref;
              const digest = image.ref.includes("@") ? image.ref.split("@")[1] : image.id;
              return (
                <li key={image.key} className="break-all">
                  {label} <span className="text-ink-2">{digest ? `sha256:${shortDigest(digest)}` : ""}</span>
                </li>
              );
            })}
          </ul>
        </Panel>

        <Panel className="px-5 py-3 print:hidden">
          <p className="text-ink">
            Save it as a file: <a href={`/api/scans/${id}/export?format=json`}>JSON, everything in this report</a>, <a href={`/api/scans/${id}/export?format=sarif`}>SARIF 2.1.0</a>, <a href={`/api/scans/${id}/export?format=csv`}>CSV of the findings</a>,{" "}
            <a href={`/api/scans/${id}/export?format=not-tested`}>CSV of what was not tested</a>. Every download is written to the audit log.
          </p>
        </Panel>
      </Page>
    </>
  );
}
