"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import Link from "next/link";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { RichText } from "@/components/ui/rich-text";
import { cn } from "@/lib/cn";
import { markWords } from "@/lib/engine/impact";
import type { Severity } from "@/lib/engine/types";
import { CATEGORY_WORD, type FindingView, locationText, STATUS_WORD } from "@/lib/findings/view";
import { EvidenceBlock } from "./evidence-block";
import { SeverityMark } from "./severity";

// The severity rail: the one place colour lives in a list (DESIGN.md section 4).
const RAIL: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
};

const VERIFICATION_NOTE = {
  unverified: "Not verified by a second method.",
  verified: "Verified by a second method. Its evidence is below.",
  refuted: "A second method did not find it again. Its evidence is below. The finding stays until a person decides.",
} as const;

function Tag({ children }: { children: React.ReactNode }) {
  return <span className="rounded-mark border border-rule px-1.5 text-[12px] whitespace-nowrap text-ink-2">{children}</span>;
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <h4 className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">{title}</h4>
      {children}
    </div>
  );
}

function FindingRow({ finding, showTarget }: { finding: FindingView; showTarget: boolean }) {
  const [open, setOpen] = useState(false);
  // With the tools whose own finding of the same weakness stands behind this one.
  const tools = [...new Set([...finding.evidence.map((e) => e.tool), ...finding.alsoReportedBy])];
  return (
    // A low-confidence finding wears a lighter rail, so it never reads as loud as a certain one.
    <li className="relative border-b border-rule pl-[3px] last:border-b-0">
      <span aria-hidden="true" className={cn("absolute inset-y-0 left-0 w-[3px]", RAIL[finding.severity], finding.confidence === "low" && "opacity-40")} />
      <div className="flex min-h-[52px] flex-wrap items-start gap-x-4 gap-y-1 px-4 py-2">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-expanded={open}
          aria-label={`${open ? "Hide" : "Show"} the evidence for: ${finding.title}`}
          onClick={() => setOpen(!open)}
          className="-ml-2"
        >
          {open ? <ChevronDown size={16} strokeWidth={1.5} className="shrink-0" /> : <ChevronRight size={16} strokeWidth={1.5} className="shrink-0" />}
        </Button>
        <div className="min-w-0 flex-1 basis-72">
          <h3 className="text-[15px] font-semibold break-words text-ink">
            <Link href={`/findings/${finding.id}`} className="text-ink hover:text-blue">
              {finding.title}
            </Link>
          </h3>
          <p className="font-mono text-[13px] break-all text-ink-2">{locationText(finding.location)}</p>
          <div className="mt-1 flex flex-wrap items-center gap-1.5">
            {finding.knownExploited ? (
              <span className="rounded-mark border border-ink px-1.5 text-[12px] font-medium whitespace-nowrap text-ink" title={`${finding.knownExploited.cve} is in CISA's catalogue since ${finding.knownExploited.added}`}>
                Known to be exploited
              </span>
            ) : null}
            {(finding.reaches ?? []).map((mark) => {
              const words = markWords(mark);
              return (
                <span key={mark.kind} className="rounded-mark border border-ink px-1.5 text-[12px] font-medium whitespace-nowrap text-ink" title={words.long}>
                  {words.short}
                </span>
              );
            })}
            {finding.imported?.state === "not-imported" ? (
              <Tag>Not imported by the source</Tag>
            ) : null}
            {finding.verification === "verified" ? <Tag>Verified</Tag> : null}
            {finding.verification === "refuted" ? <Tag>Not found again</Tag> : null}
            <Tag>{CATEGORY_WORD[finding.category]}</Tag>
            <Tag>Confidence: {finding.confidence}</Tag>
            {finding.cwe ? <Tag>{finding.cwe}</Tag> : null}
            {tools.map((tool) => (
              <Tag key={tool}>
                <span className="font-mono">{tool}</span>
              </Tag>
            ))}
            {showTarget ? <Tag>{finding.targetName}</Tag> : null}
          </div>
        </div>
        <div className="flex w-24 flex-col items-start gap-0.5 pt-0.5">
          <SeverityMark severity={finding.severity} />
        </div>
        <div className="w-28 pt-0.5 text-right max-sm:w-auto max-sm:text-left">
          <p className="text-ink">{STATUS_WORD[finding.status]}</p>
          {finding.isNew === null ? null : <p className="text-[13px] text-ink-3">{finding.isNew ? "First seen in this scan" : "Seen before"}</p>}
        </div>
      </div>
      {open ? (
        <div className="flex flex-col gap-4 border-t border-rule px-5 py-4 pl-[52px] max-sm:pl-5">
          <Section title="What it is">
            <p className="break-words whitespace-pre-line text-ink">
              <RichText text={finding.description} />
            </p>
          </Section>
          <Section title="Why this severity">
            <ul className="list-disc pl-5 text-ink">
              {finding.severityReasons.map((reason) => (
                <li key={reason}>{reason}</li>
              ))}
            </ul>
            <p className="text-[13px] text-ink-2">{VERIFICATION_NOTE[finding.verification]}</p>
          </Section>
          <Section title="Evidence">
            {finding.evidence.map((item) => (
              <EvidenceBlock key={`${item.tool}:${item.ruleId}`} evidence={item.evidence} source={item.ruleId} />
            ))}
          </Section>
          <Section title="How to fix it">
            <p className="break-words text-ink">
              <RichText text={finding.remediation} />
            </p>
          </Section>
          {finding.references.length > 0 ? (
            <Section title="References">
              <ul className="flex flex-col gap-0.5">
                {finding.references.map((reference) => (
                  <li key={reference}>
                    <a href={reference} target="_blank" rel="noreferrer noopener" className="text-[13px] break-all">
                      {reference}
                    </a>
                  </li>
                ))}
              </ul>
            </Section>
          ) : null}
          <p>
            <Link href={`/findings/${finding.id}`} className="font-medium">
              Open the finding to change its status
            </Link>
          </p>
        </div>
      ) : null}
    </li>
  );
}

/** Finding rows lead with what and where. The severity mark supports the title, it does not replace it. */
export function FindingList({ findings, showTarget = false }: { findings: FindingView[]; showTarget?: boolean }) {
  return (
    <ul>
      {findings.map((finding) => (
        <FindingRow key={finding.id} finding={finding} showTarget={showTarget} />
      ))}
    </ul>
  );
}
