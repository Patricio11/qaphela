"use client";

import { PanelLeft, PanelLeftClose } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";
import { formatCount } from "@/lib/format";
import { DockerDot } from "./docker-status";
import { Mark } from "./mark";
import { isActive, type NavItem, SETUP, WORK } from "./nav";
import { ThemeSwitch } from "./theme-switch";

function toggleRail() {
  const root = document.documentElement;
  const collapsed = root.dataset.rail === "collapsed";
  if (collapsed) delete root.dataset.rail;
  else root.dataset.rail = "collapsed";
  try {
    localStorage.setItem("qaphela-rail", collapsed ? "open" : "collapsed");
  } catch {
    // Storage blocked: the choice lasts for this page only.
  }
}

// A label is hidden from sight, never from a screen reader, when the rail is icons only.
const LABEL = "rail-collapsed:sr-only max-md:sr-only";

function RailLink({ item, active, badge }: { item: NavItem; active: boolean; badge?: number }) {
  const Icon = item.icon;
  return (
    <li>
      <Link
        href={item.href}
        aria-current={active ? "page" : undefined}
        title={item.label}
        className={cn(
          "relative flex h-10 items-center gap-3 rounded-panel px-3 no-underline transition-colors duration-[120ms]",
          active ? "bg-blue-soft text-blue" : "text-ink-2 hover:bg-panel-2 hover:text-ink",
        )}
      >
        {active ? <span className="absolute top-2 bottom-2 left-0 w-0.5 rounded-full bg-blue" aria-hidden="true" /> : null}
        <Icon size={18} strokeWidth={1.5} className="shrink-0" />
        <span className={cn("flex-1 font-medium", LABEL)}>{item.label}</span>
        {badge ? (
          <span className={cn("font-mono text-[13px] font-medium tabular-nums", LABEL)}>
            {formatCount(badge)}
            <span className="sr-only"> open at high or above</span>
          </span>
        ) : null}
      </Link>
    </li>
  );
}

function Group({ label, items, pathname, openHigh }: { label: string; items: NavItem[]; pathname: string; openHigh: number }) {
  return (
    <div>
      <p className={cn("px-3 pb-1 text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase", LABEL)}>{label}</p>
      <ul className="flex flex-col gap-0.5">
        {items.map((item) => (
          <RailLink
            key={item.href}
            item={item}
            active={isActive(pathname, item.href)}
            badge={item.href === "/findings" ? openHigh : undefined}
          />
        ))}
      </ul>
    </div>
  );
}

/** DESIGN.md 5.1. 216px, 60px when collapsed or under 820px, replaced by the tab bar at 640px and below. */
export function Rail({ openHigh, projectName }: { openHigh: number; projectName: string | null }) {
  const pathname = usePathname();
  return (
    <nav
      aria-label="Main"
      className="sticky top-0 flex h-dvh w-[216px] shrink-0 flex-col gap-5 border-r border-rule bg-panel p-3 transition-[width] duration-[220ms] rail-collapsed:w-[60px] max-md:w-[60px] max-sm:hidden print:hidden"
    >
      <div className="flex h-10 items-center gap-2.5 px-2">
        <Mark />
        <div className={cn("min-w-0 leading-tight", LABEL)}>
          <p className="font-semibold text-ink">Qaphela</p>
          <Link href="/projects" title="Projects: switch or create" className="block truncate text-[12px] text-ink-3 hover:text-blue">
            {projectName ?? "No project yet"}
          </Link>
        </div>
      </div>
      <Group label="Work" items={WORK} pathname={pathname} openHigh={openHigh} />
      <Group label="Setup" items={SETUP} pathname={pathname} openHigh={0} />
      <div className="mt-auto flex flex-col gap-1">
        <Link href="/integrations" className="flex h-10 items-center px-3 no-underline">
          <DockerDot />
        </Link>
        <div className="flex items-center justify-between rail-collapsed:flex-col max-md:flex-col">
          <ThemeSwitch />
          <Button variant="ghost" size="icon" aria-label="Collapse or expand the navigation" onClick={toggleRail} className="max-md:hidden">
            <PanelLeftClose size={18} strokeWidth={1.5} className="rail-collapsed:hidden" />
            <PanelLeft size={18} strokeWidth={1.5} className="hidden rail-collapsed:block" />
          </Button>
        </div>
      </div>
    </nav>
  );
}
