import type { HTMLAttributes, TdHTMLAttributes, ThHTMLAttributes } from "react";
import { cn } from "@/lib/cn";

/** A real table with real headers. On a narrow screen it scrolls inside itself, never the page. */
export function Table({ className, ...props }: HTMLAttributes<HTMLTableElement>) {
  return (
    // "relative" keeps absolutely positioned children (a screen-reader-only label) inside the scroll box.
    <div className="relative overflow-x-auto">
      <table className={cn("w-full border-collapse text-left", className)} {...props} />
    </div>
  );
}

export function Th({ className, ...props }: ThHTMLAttributes<HTMLTableCellElement>) {
  return (
    <th
      scope="col"
      className={cn(
        "h-9 border-b border-rule bg-panel-2 px-4 text-[12px] font-medium tracking-[0.04em] whitespace-nowrap text-ink-3 uppercase",
        className,
      )}
      {...props}
    />
  );
}

export function Td({ className, ...props }: TdHTMLAttributes<HTMLTableCellElement>) {
  return <td className={cn("h-11 border-b border-rule px-4 align-middle text-ink", className)} {...props} />;
}
