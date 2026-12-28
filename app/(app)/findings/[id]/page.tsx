import Link from "next/link";
import { notFound } from "next/navigation";
import { z } from "zod";
import { AiNotePanel, type AiNoteView } from "@/components/ai/ai-note";
import { STATE_WORD } from "@/components/findings/attack-path";
import { EvidenceBlock } from "@/components/findings/evidence-block";
import { SeverityMark } from "@/components/findings/severity";
import { StatusControl } from "@/components/findings/status-control";
import { RetestControl } from "@/components/findings/retest-control";
import { Page, TopBar } from "@/components/shell/top-bar";
import { aiSettings } from "@/lib/ai/settings";
import { systemClock } from "@/lib/clock";
import { retestPlanOf, retestsOf } from "@/lib/scan/retest";
import { sayRetest } from "@/lib/engine/retest";
import { LocalTime } from "@/components/ui/local-time";
import { Panel, PanelHeader } from "@/components/ui/panel";
import { RichText } from "@/components/ui/rich-text";
import { getDb } from "@/db/client";
import { findingDetail, sightingsOf } from "@/db/queries";
import { abuseLines, checkFixLines, foundLines, LABEL_WORD, reproduce, sayNoReach, sayReach } from "@/lib/engine/impact";
import { sayExploited } from "@/lib/engine/kev";
import { alsoLooked } from "@/lib/engine/risk";
import { CATEGORY_WORD, locationText, STATUS_WORD } from "@/lib/findings/view";
import { formatCount } from "@/lib/format";
import { reachOfFinding } from "@/lib/targets/labels";

export const metadata = { title: "Finding" };

const VERIFICATION_WORD = {
  unverified: "Not verified by a second method",
  verified: "Verified by a second method",
  refuted: "A second method did not find it again",
} as const;

function Prose({ text }: { text: string }) {
  return (
    <div className="flex flex-col gap-2 break-words text-ink">
      {text.split(/\n{2,}/).map((paragraph, index) => (
        <p key={index} className="whitespace-pre-line">
          <RichText text={paragraph} />
        </p>
      ))}
    </div>
  );
}

export default async function FindingPage({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!z.uuid().safeParse(id).success) notFound();
  const detail = await findingDetail(getDb(), id);
  if (!detail) notFound();
  const { finding } = detail;
  const [retest, retests] = await Promise.all([retestPlanOf(getDb(), id, systemClock.now()), retestsOf(getDb(), id)]);
  const retestPlan = retest?.plan;
  // Impact (lib/engine/impact.ts): what a person labelled on the target, and the words that no tool supplies.
  const { labels, reach } = await reachOfFinding(getDb(), finding);
  // Every sighting, not only the evidence that is shown: who saw it is all who ever did.
  const sightings = await sightingsOf(getDb(), id);
  const found = foundLines(sightings, finding);
  const abuse = abuseLines(finding, sightings, reach.length);
  const again = reproduce(finding, detail.evidence);
  const checkFix = checkFixLines(retestPlan ?? null, finding);
  // What a model wrote beside the finding, if a person asked it (lib/ai/explain.ts). Never a part of the finding.
  const ai = await aiSettings(getDb());
  const aiNote: AiNoteView | null =
    finding.ai && finding.ai.explained
      ? {
          explained: finding.ai.explained,
          reproduce: finding.ai.reproduce ?? [],
          fix: finding.ai.fix ?? [],
          severity: finding.ai.severity ?? null,
          reachability: finding.ai.reachability ?? null,
          check: finding.ai.check ?? [],
          patch: finding.ai.patch ?? null,
          patchLeft: finding.ai.patchLeft ?? false,
          evidence: (finding.ai.evidence ?? []).map((item) => ({ id: item.id, word: item.tool === "source" ? `the source of ${item.ruleId}` : `${item.tool}, rule ${item.ruleId}` })),
          model: finding.ai.model,
          generatedAt: finding.ai.generatedAt,
          readAt: finding.ai.readAt ?? null,
        }
      : null;
  const inSource = detail.sameWeakness.find((other) => other.kind === "correlates");
  const inSourceToo = inSource !== undefined;
  // A pair is the code of a route, or a setting of the whole application (lib/engine/correlate.ts).
  const ofRoute = (about: string | null | undefined) => (about ?? "").startsWith("the code of the route");
  const tools = [...new Set([...detail.evidence.map((e) => e.tool), ...detail.sameWeakness.flatMap((other) => other.tools)])];
  const looked = alsoLooked(
    { ...finding, severity: finding.baseSeverity ?? finding.severity, reasons: finding.baseSeverityReasons ?? finding.severityReasons },
    detail.evidence.map((item) => item.identity),
    detail.leadsTo.length + detail.ledFrom.length > 0,
  );

  return (
    <>
      <TopBar title="Finding">
        <Link href="/findings" className="font-medium whitespace-nowrap">
          All findings
        </Link>
      </TopBar>
      <Page>
        <Panel className="flex flex-col gap-2 px-5 py-4">
          <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-2">
            <h2 className="min-w-0 flex-1 basis-80 text-[20px] font-semibold tracking-[-0.01em] break-words text-ink">{finding.title}</h2>
            <SeverityMark severity={finding.severity} />
          </div>
          <p className="font-mono text-[13px] break-all text-ink-2">{locationText(finding.location)}</p>
          {detail.inFront.length > 0 ? (
            <p className="break-words text-ink-2">
              {detail.inFront[0]?.kind === "correlates"
                ? `${ofRoute(detail.inFront[0]?.about) ? "The running target showed this mistake at an address that this file serves" : "The running target was seen to run with what this file sets"}${detail.inFront[0]?.about ? ` (${detail.inFront[0].about})` : ""}, so the list shows that finding and this one under it:`
                : `Another finding says the same weakness${detail.inFront[0]?.about ? ` (${detail.inFront[0].about})` : ""} more exactly, so the list shows that one and this one under it:`}{" "}
              {detail.inFront.map((front, index) => (
                <span key={front.id}>
                  {index > 0 ? ", " : ""}
                  <Link href={`/findings/${front.id}`}>{front.title}</Link>
                </span>
              ))}
              .
            </p>
          ) : null}
        </Panel>

        <div className="grid grid-cols-[minmax(0,1fr)_340px] items-start gap-5 max-lg:grid-cols-1">
          <div className="flex min-w-0 flex-col gap-5">
            <Panel>
              <PanelHeader title="What it is" />
              <div className="px-5 py-4">
                <Prose text={finding.description} />
              </div>
            </Panel>

            <Panel aria-label="How it was found">
              <PanelHeader title="How it was found" />
              <ul className="flex list-disc flex-col gap-1 py-4 pr-5 pl-10 text-ink">
                {found.map((line) => (
                  <li key={line} className="break-words">
                    {line}
                  </li>
                ))}
              </ul>
            </Panel>

            {finding.knownExploited ? (
              <Panel>
                <PanelHeader title="Known to be exploited" />
                <div className="flex flex-col gap-2 px-5 py-4">
                  <p className="break-words text-ink">{sayExploited(finding.knownExploited)}</p>
                  {finding.knownExploited.product ? <p className="break-words text-ink-2">The catalogue names the product: {finding.knownExploited.product}. The match is by the CVE number alone, so check that this is what was found here.</p> : null}
                  {finding.knownExploited.action ? (
                    <p className="break-words text-ink-2">
                      What CISA tells United States agencies to do{finding.knownExploited.due ? `, by ${finding.knownExploited.due}` : ""}: {finding.knownExploited.action}
                    </p>
                  ) : null}
                  <p className="text-ink-2">This is why it is listed first and rated at least High. It does not say that this target was attacked.</p>
                </div>
              </Panel>
            ) : null}

            <Panel>
              <PanelHeader title="Why this severity" />
              <div className="flex flex-col gap-2 px-5 py-4">
                <ul className="list-disc pl-5 text-ink">
                  {finding.severityReasons.map((reason) => (
                    <li key={reason} className="break-words">
                      <RichText text={reason} />
                    </li>
                  ))}
                </ul>
                {finding.cvssVector ? (
                  <p className="text-ink-2">
                    CVSS vector, as given by the tool: <span className="font-mono text-[13px] break-all text-ink">{finding.cvssVector}</span>
                  </p>
                ) : null}
                {looked.length > 0 ? (
                  <>
                    <p className="text-ink-2">Also looked at, and it changed nothing:</p>
                    <ul className="list-disc pl-5 text-ink-2">
                      {looked.map((line) => (
                        <li key={line} className="break-words">
                          {line}
                        </li>
                      ))}
                    </ul>
                  </>
                ) : null}
              </div>
            </Panel>

            <Panel>
              <PanelHeader title="Evidence" note="The latest from each tool rule that reported it. Secrets were redacted before it was stored." />
              <div className="flex flex-col gap-4 px-5 py-4">
                {detail.evidence.map((item) => (
                  <div key={`${item.tool}:${item.ruleId}`} className="flex min-w-0 flex-col gap-1.5">
                    <EvidenceBlock evidence={item.evidence} source={item.ruleId} />
                    <p className="text-[13px] text-ink-2">
                      From <Link href={`/scans/${item.scanId}`}>the scan of <LocalTime iso={item.at.toISOString()} /></Link>
                      {item.identity ? `, signed in as ${item.identity}` : ""}
                      {item.toolSeverity ? `. The tool's own rating: ${item.toolSeverity}.` : "."}
                    </p>
                  </div>
                ))}
              </div>
            </Panel>

            {detail.sameWeakness.length > 0 ? (
              <Panel>
                <PanelHeader title="The same weakness, as other tools reported it" note="Each has a finding of its own, with its own words and severity. The list shows them here, as one. Nothing was changed or removed." />
                <div className="flex flex-col gap-4 px-5 py-4">
                  {detail.sameWeakness.map((other) => (
                    <div key={other.id} className="flex min-w-0 flex-col gap-1.5">
                      <p className="break-words text-ink">
                        <Link href={`/findings/${other.id}`} className="font-medium">
                          {other.title}
                        </Link>
                      </p>
                      <p className="text-[13px] text-ink-2">
                        From <span className="font-mono">{other.tools.join(", ")}</span>, which rates it <span className="capitalize">{other.severity}</span>
                        {other.about && other.kind !== "grouped" ? `. The same because both are about ${other.about}.` : "."}
                        {other.kind === "grouped" ? " A person put them together, on a proposal of the AI." : ""}
                        {other.kind === "correlates" ? " It was read in the source, and this finding was seen on the running target: each says what the other could not." : ""}
                      </p>
                      {other.evidence.map((item) => (
                        <EvidenceBlock key={`${item.tool}:${item.ruleId}`} evidence={item.evidence} source={item.ruleId} />
                      ))}
                    </div>
                  ))}
                </div>
              </Panel>
            ) : null}

            <Panel aria-label="How it could be abused">
              <PanelHeader title="How it could be abused" note="About a weakness of this kind, not about this target." />
              <div className="flex flex-col gap-2 px-5 py-4">
                {abuse.map((line, index) => (
                  <p key={line} className={index === 0 ? "break-words text-ink" : "break-words text-ink-2"}>
                    {line}
                  </p>
                ))}
              </div>
            </Panel>

            <Panel aria-label="What it reaches on this target">
              <PanelHeader
                title="What it reaches on this target"
                note="Only what a person labelled on the target, and only by where a finding is or by an attack path. A label changes no severity."
                action={<Link href={`/targets/${finding.targetId}`} className="font-medium whitespace-nowrap">Labels of the target</Link>}
              />
              {reach.length === 0 ? (
                <p className="break-words px-5 py-4 text-ink-2">{sayNoReach(finding.location, labels)}</p>
              ) : (
                <ul className="flex flex-col">
                  {reach.map((one) => (
                    <li key={`${one.how} ${one.label.id} ${one.to?.id ?? ""}`} className="flex flex-col gap-1 border-b border-rule px-5 py-3 last:border-b-0">
                      <p className="break-words text-ink">
                        <span className="font-medium">{LABEL_WORD[one.label.kind]}.</span> {sayReach(one)}
                      </p>
                      {one.label.note ? <p className="break-words text-[13px] text-ink-2">The note with the label: {one.label.note}</p> : null}
                      {one.to ? (
                        <p className="break-words text-[13px] text-ink-2">
                          The finding there: <Link href={`/findings/${one.to.id}`}>{one.to.title}</Link> <span className="font-mono break-all">{locationText(one.to.location)}</span>
                        </p>
                      ) : null}
                    </li>
                  ))}
                </ul>
              )}
            </Panel>

            {detail.fixedTogether.length > 0 ? (
              <Panel aria-label="Repaired together with">
                <PanelHeader title="Repaired together with" note="Other weaknesses of the same piece of code. Each is a finding of its own, with its own proof, and stays in the list. Joined by a table that a person wrote, never by titles. This is no attack path, and it changes no severity." />
                <div className="flex flex-col gap-4 px-5 py-4">
                  {detail.fixedTogether.map((other) => (
                    <div key={other.id} className="flex min-w-0 flex-col gap-1">
                      <p className="break-words text-ink">
                        <Link href={`/findings/${other.id}`} className="font-medium">
                          {other.title}
                        </Link>
                      </p>
                      <p className="font-mono text-[13px] break-all text-ink-2">{locationText(other.location)}</p>
                      <p className="break-words text-[13px] text-ink-2">
                        {other.about} The other finding is rated <span className="capitalize">{other.severity}</span>.
                      </p>
                    </div>
                  ))}
                </div>
              </Panel>
            ) : null}

            {detail.leadsTo.length + detail.ledFrom.length > 0 ? (
              <Panel>
                <PanelHeader title="What it leads to" note="Joined only where a check saw one finding give exactly what the other needs. Being in a path does not change this severity." action={<Link href="/findings/paths" className="font-medium whitespace-nowrap">All attack paths</Link>} />
                <div className="flex flex-col gap-4 px-5 py-4">
                  {[...detail.leadsTo.map((other) => ({ ...other, lead: "This finding gives what the next one needs:" })), ...detail.ledFrom.map((other) => ({ ...other, lead: "This finding needs what an earlier one gives:" }))].map((other) => (
                    <div key={`${other.lead} ${other.id}`} className="flex min-w-0 flex-col gap-1">
                      <p className="break-words text-ink">
                        {other.lead}{" "}
                        <Link href={`/findings/${other.id}`} className="font-medium">
                          {other.title}
                        </Link>
                      </p>
                      <p className="font-mono text-[13px] break-all text-ink-2">{locationText(other.location)}</p>
                      <p className="break-words text-[13px] text-ink-2">
                        <span className="font-medium">{STATE_WORD[other.state ?? "unproven"]}.</span> {other.about} The other finding is rated <span className="capitalize">{other.severity}</span>.
                      </p>
                    </div>
                  ))}
                </div>
              </Panel>
            ) : null}

            <Panel aria-label="How to reproduce it safely">
              <PanelHeader title="How to reproduce it safely" note="Only a request that reads, and never with a credential in it." />
              <div className="flex flex-col gap-2 px-5 py-4">
                {again.command ? <EvidenceBlock evidence={{ kind: "text", text: again.command }} source="command" /> : null}
                {again.lines.map((line, index) => (
                  <p key={line} className={index === 0 && !again.command ? "break-words text-ink" : "break-words text-ink-2"}>
                    {line}
                  </p>
                ))}
              </div>
            </Panel>

            <Panel>
              <PanelHeader title="How to fix it" />
              <div className="px-5 py-4">
                <Prose text={finding.remediation} />
              </div>
            </Panel>

            <AiNotePanel findingId={finding.id} on={ai.enabled} note={aiNote} />

            <Panel aria-label="How to check the fix">
              <PanelHeader title="How to check the fix" />
              <ul className="flex list-disc flex-col gap-1 py-4 pr-5 pl-10 text-ink">
                {checkFix.map((line) => (
                  <li key={line} className="break-words">
                    {line}
                  </li>
                ))}
              </ul>
            </Panel>

            {finding.references.length > 0 ? (
              <Panel>
                <PanelHeader title="References" />
                <ul className="flex flex-col gap-1 px-5 py-4">
                  {finding.references.map((reference) => (
                    <li key={reference}>
                      <a href={reference} target="_blank" rel="noreferrer noopener" className="text-[13px] break-all">
                        {reference}
                      </a>
                    </li>
                  ))}
                </ul>
              </Panel>
            ) : null}
          </div>

          <div className="flex min-w-0 flex-col gap-5">
            <Panel>
              <PanelHeader title="Status" note={`Now: ${STATUS_WORD[finding.status]}`} />
              <StatusControl findingId={finding.id} current={finding.status} />
            </Panel>

            <Panel aria-label="Retest">
              <PanelHeader title="Retest" note="Runs the checks that reported this finding again, without a whole scan. It changes no status, but a finding that was marked fixed and is seen again is opened again." />
              <div className="flex flex-col gap-3 px-5 py-4">
                {retestPlan?.ok ? (
                  <>
                    {sayRetest(retestPlan, retest?.profile ?? "").map((line) => (
                      <p key={line} className="break-words text-ink-2">
                        {line}
                      </p>
                    ))}
                    {retest?.asks && "why" in retest.asks ? (
                      <p className="break-words text-ink">It cannot be started now: {retest.asks.why}. The page of the target has the check of the containment.</p>
                    ) : (
                      <div>
                        <RetestControl findingId={finding.id} {...(retest?.asks && "offer" in retest.asks ? { offer: retest.asks.offer } : {})} />
                      </div>
                    )}
                  </>
                ) : (
                  <p className="break-words text-ink-2">{retestPlan && !retestPlan.ok ? retestPlan.why : "This finding belongs to no target, so nothing can be run again for it."}</p>
                )}
                {retests.length > 0 ? (
                  <ul className="flex flex-col border-t border-rule">
                    {retests.map((one) => (
                      <li key={one.scanId} className="flex flex-col gap-0.5 border-b border-rule py-2 last:border-b-0">
                        <Link href={`/scans/${one.scanId}`} className="font-medium">
                          Retest of <LocalTime iso={one.queuedAt.toISOString()} />
                        </Link>
                        <p className="break-words text-ink">{one.outcome.text}</p>
                      </li>
                    ))}
                  </ul>
                ) : null}
              </div>
            </Panel>

            <Panel>
              <PanelHeader title="Details" />
              <dl className="grid grid-cols-[auto_1fr] gap-x-5 gap-y-2 px-5 py-4">
                <dt className="text-ink-3">Target</dt>
                <dd className="break-words">{detail.targetName}</dd>
                <dt className="text-ink-3">Category</dt>
                <dd>{CATEGORY_WORD[finding.category]}</dd>
                {finding.cwe ? (
                  <>
                    <dt className="text-ink-3">CWE</dt>
                    <dd className="font-mono text-[13px]">{finding.cwe}</dd>
                  </>
                ) : null}
                <dt className="text-ink-3">Confidence</dt>
                <dd>
                  {inSourceToo ? (ofRoute(inSource.about) ? "High. The source rules found the code of this mistake in the file that serves this address, so two methods that share nothing say the same." : "High. The source rules found where the source sets this, and the running target was seen to run with it, so two methods that share nothing say the same.") : <span className="capitalize">{finding.confidence}</span>}
                </dd>
                <dt className="text-ink-3">Verification</dt>
                <dd>{VERIFICATION_WORD[finding.verification]}</dd>
                <dt className="text-ink-3">Reported by</dt>
                <dd className="font-mono text-[13px]">{tools.join(", ")}</dd>
                <dt className="text-ink-3">First seen</dt>
                <dd>{detail.firstSeen ? <Link href={`/scans/${detail.firstSeen.id}`}><LocalTime iso={detail.firstSeen.queuedAt.toISOString()} /></Link> : "Unknown"}</dd>
                <dt className="text-ink-3">Last seen</dt>
                <dd>{detail.lastSeen ? <Link href={`/scans/${detail.lastSeen.id}`}><LocalTime iso={detail.lastSeen.queuedAt.toISOString()} /></Link> : "Unknown"}</dd>
                <dt className="text-ink-3">Seen in</dt>
                <dd>
                  <span className="font-mono text-[13px] font-medium tabular-nums">{formatCount(detail.scansSeenIn)}</span> scan{detail.scansSeenIn === 1 ? "" : "s"}
                </dd>
              </dl>
            </Panel>

            <Panel>
              <PanelHeader title="History" />
              {detail.history.length === 0 ? (
                <p className="px-5 py-4 text-ink-2">No status change yet.</p>
              ) : (
                <ol className="flex flex-col">
                  {detail.history.map((entry) => (
                    <li key={entry.id} className="flex flex-col gap-0.5 border-b border-rule px-5 py-3 last:border-b-0">
                      <p className="text-ink">
                        {entry.from ? `${STATUS_WORD[entry.from]} to ${STATUS_WORD[entry.to]}` : STATUS_WORD[entry.to]}
                      </p>
                      <p className="text-[13px] text-ink-2">
                        {entry.userName ?? "Qaphela"}, <LocalTime iso={entry.at.toISOString()} />
                      </p>
                      {entry.note ? <p className="break-words whitespace-pre-line text-ink-2">{entry.note}</p> : null}
                    </li>
                  ))}
                </ol>
              )}
            </Panel>
          </div>
        </div>
      </Page>
    </>
  );
}
