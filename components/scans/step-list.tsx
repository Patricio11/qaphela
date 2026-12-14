"use client";

import { ChevronDown, ChevronRight } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { Button } from "@/components/ui/button";
import { systemClock } from "@/lib/clock";
import { cn } from "@/lib/cn";
import type { StepStatus } from "@/lib/engine/types";
import { formatDuration } from "@/lib/format";
import type { ScanProgress } from "@/lib/scan/progress";

type Step = ScanProgress["steps"][number];
type LogLine = ScanProgress["logs"][number];

const STATUS_WORD: Record<StepStatus, string> = {
  queued: "Queued",
  running: "Running",
  done: "Done",
  failed: "Failed",
  skipped: "Skipped",
};

/** Ticks once a second while something is running, so elapsed times move. */
function useNow(active: boolean): number {
  const [now, setNow] = useState(() => systemClock.now().getTime());
  useEffect(() => {
    if (!active) return;
    const timer = setInterval(() => setNow(systemClock.now().getTime()), 1000);
    return () => clearInterval(timer);
  }, [active]);
  return now;
}

function duration(step: Step, now: number): string | null {
  if (!step.startedAt) return null;
  const end = step.finishedAt ? new Date(step.finishedAt).getTime() : now;
  return formatDuration(Math.max(0, end - new Date(step.startedAt).getTime()));
}

function StepLog({ lines, live }: { lines: LogLine[]; live: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  // Follow the tail while the step runs, unless the reader has scrolled up to read something.
  useEffect(() => {
    const el = box.current;
    if (el && live && el.scrollHeight - el.scrollTop - el.clientHeight < 80) el.scrollTop = el.scrollHeight;
  }, [lines.length, live]);
  return (
    <div
      ref={box}
      tabIndex={0}
      role="log"
      aria-label="Step log"
      className="max-h-72 overflow-auto border-t border-rule bg-panel-2 px-5 py-3 font-mono text-[12.5px] leading-[1.5]"
    >
      {lines.length === 0 ? (
        <p className="text-ink-3">No output yet.</p>
      ) : (
        lines.map((line) => (
          <div
            key={line.id}
            className={cn("break-all whitespace-pre-wrap", line.stream === "system" ? "text-ink-3" : line.stream === "stderr" ? "text-ink-2" : "text-ink")}
          >
            {line.stream === "system" ? `# ${line.line}` : line.line || " "}
          </div>
        ))
      )}
    </div>
  );
}

function StepRow({ step, lines, now }: { step: Step; lines: LogLine[]; now: number }) {
  const running = step.status === "running";
  // Open by default where there is something to watch or something to fix.
  const [open, setOpen] = useState<boolean | null>(null);
  const expanded = open ?? (running || step.status === "failed");
  const time = duration(step, now);
  return (
    <li className="border-b border-rule last:border-b-0">
      <div className="flex min-h-11 flex-wrap items-center gap-x-4 gap-y-1 px-5 py-2">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-expanded={expanded}
          aria-label={`${expanded ? "Hide" : "Show"} the log for: ${step.title}`}
          onClick={() => setOpen(!expanded)}
          className="-ml-2"
        >
          {expanded ? <ChevronDown size={16} strokeWidth={1.5} className="shrink-0" /> : <ChevronRight size={16} strokeWidth={1.5} className="shrink-0" />}
        </Button>
        <div className="min-w-0 flex-1 basis-56">
          <p className="font-medium text-ink">{step.title}</p>
          <p className="font-mono text-[13px] text-ink-3">{step.tool}</p>
        </div>
        <p
          className={cn(
            "w-16 font-medium",
            running && "animate-pulse-slow text-blue",
            step.status === "failed" && "text-sev-high",
            step.status === "done" && "text-ink",
            (step.status === "queued" || step.status === "skipped") && "text-ink-3",
          )}
        >
          {STATUS_WORD[step.status]}
        </p>
        <p className="w-16 text-right font-mono text-[13px] text-ink-2 tabular-nums">{time ?? ""}</p>
      </div>
      {step.summary ? (
        <p className={cn("px-5 pb-2 pl-[52px] text-[13px]", step.status === "failed" ? "text-sev-high" : "text-ink-2")}>{step.summary}</p>
      ) : null}
      {running ? (
        <div className="h-px overflow-hidden bg-rule" aria-hidden="true">
          <div className="h-px w-1/4 animate-progress bg-blue" />
        </div>
      ) : null}
      {expanded ? <StepLog lines={lines} live={running} /> : null}
    </li>
  );
}

/** DESIGN.md section 6, "Scan step list": one row per tool, a status word, a duration, an expandable live log. */
export function StepList({ steps, logs }: { steps: Step[]; logs: LogLine[] }) {
  const now = useNow(steps.some((s) => s.status === "running"));
  return (
    <ol>
      {steps.map((step) => (
        <StepRow key={step.id} step={step} lines={logs.filter((l) => l.stepId === step.id)} now={now} />
      ))}
    </ol>
  );
}
