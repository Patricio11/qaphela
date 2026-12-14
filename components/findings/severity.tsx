import { SEVERITIES, type Severity } from "@/lib/engine/types";
import { cn } from "@/lib/cn";
import { formatCount } from "@/lib/format";

const WORD: Record<Severity, string> = { critical: "Critical", high: "High", medium: "Medium", low: "Low", info: "Info" };
const GLYPH: Record<Severity, string> = { critical: "C", high: "H", medium: "M", low: "L", info: "I" };
// Written out in full so Tailwind can see every class name.
const FILL: Record<Severity, string> = {
  critical: "bg-sev-critical",
  high: "bg-sev-high",
  medium: "bg-sev-medium",
  low: "bg-sev-low",
  info: "bg-sev-info",
};

export const severityWord = (severity: Severity) => WORD[severity];

/**
 * The severity mark: a small square in the severity colour with a one-letter glyph, and the word
 * beside it. Never colour alone, so it survives colour blindness and print (DESIGN.md section 6).
 */
export function SeverityMark({ severity, showWord = true }: { severity: Severity; showWord?: boolean }) {
  return (
    <span className="inline-flex items-center gap-2">
      <span
        aria-hidden={showWord}
        aria-label={showWord ? undefined : WORD[severity]}
        className={cn(
          "inline-flex h-5 w-5 items-center justify-center rounded-mark font-mono text-[12px] font-medium text-panel print:border print:border-black print:bg-white print:text-black",
          FILL[severity],
        )}
      >
        {GLYPH[severity]}
      </span>
      {showWord ? <span className="text-ink">{WORD[severity]}</span> : null}
    </span>
  );
}

/** The answer to the single-score hero: five real counts under their marks. No gauge, no total. */
export function SeveritySummaryStrip({ counts }: { counts: Record<Severity, number> }) {
  const order = [...SEVERITIES].reverse();
  return (
    <dl className="grid grid-cols-5 divide-x divide-rule rounded-panel border border-rule bg-panel max-sm:grid-cols-2 max-sm:divide-x-0">
      {order.map((severity) => (
        <div key={severity} className="flex min-w-0 flex-col gap-1 px-4 py-3 max-sm:border-b max-sm:border-rule max-sm:last:border-b-0">
          <dt>
            <SeverityMark severity={severity} />
          </dt>
          <dd className="font-mono text-[20px] font-medium text-ink tabular-nums">{formatCount(counts[severity])}</dd>
        </div>
      ))}
    </dl>
  );
}
