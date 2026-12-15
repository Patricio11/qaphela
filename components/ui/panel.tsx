import type { HTMLAttributes, ReactNode } from "react";
import { cn } from "@/lib/cn";

/** A flat panel: 1px rule, 6px radius, no shadow (DESIGN.md section 4). */
export function Panel({ className, ...props }: HTMLAttributes<HTMLElement>) {
  return <section className={cn("min-w-0 rounded-panel border border-rule bg-panel", className)} {...props} />;
}

export function PanelHeader({ title, note, action }: { title: string; note?: string; action?: ReactNode }) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-rule px-5 py-3">
      <div className="min-w-0">
        <h2 className="text-[15px] font-semibold text-ink">{title}</h2>
        {note ? <p className="text-[13px] text-ink-2">{note}</p> : null}
      </div>
      {action}
    </header>
  );
}
