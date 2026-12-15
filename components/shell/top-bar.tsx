import type { ReactNode } from "react";

/** DESIGN.md 5.2: 56px, sticky, solid panel, one rule beneath. Left: the page title. Right: the screen's primary action. */
export function TopBar({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <header className="sticky top-0 z-20 flex h-14 shrink-0 items-center justify-between gap-4 border-b border-rule bg-panel px-6 max-sm:px-4 print:static">
      <h1 className="truncate text-[20px] font-semibold tracking-[-0.01em] text-ink">{title}</h1>
      {children ? <div className="flex items-center gap-2">{children}</div> : null}
    </header>
  );
}

export function Page({ children }: { children: ReactNode }) {
  return <main className="flex min-w-0 flex-col gap-5 p-6 max-sm:p-4 [&>*]:min-w-0">{children}</main>;
}
