"use client";

import { Ellipsis, FolderClosed } from "lucide-react";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useState } from "react";
import { Dialog, DialogContent, DialogTrigger } from "@/components/ui/dialog";
import { cn } from "@/lib/cn";
import { DockerDot } from "./docker-status";
import { isActive, type NavItem, SETUP, WORK } from "./nav";
import { ThemeSwitch } from "./theme-switch";

const TABS = WORK.filter((item) => item.href !== "/targets");
const MORE: NavItem[] = [...WORK.filter((item) => item.href === "/targets"), { href: "/projects", label: "Projects", icon: FolderClosed }, ...SETUP];

const TAB = "relative flex h-14 flex-1 cursor-pointer flex-col items-center justify-center gap-0.5 text-[12px] font-medium no-underline";

/** DESIGN.md 5.1: at 640px and below the rail gives way to a bottom tab bar. */
export function MobileTabs() {
  const pathname = usePathname();
  const [open, setOpen] = useState(false);
  const moreActive = MORE.some((item) => isActive(pathname, item.href));
  return (
    <nav aria-label="Main" className="fixed inset-x-0 bottom-0 z-30 hidden border-t border-rule bg-panel max-sm:flex print:hidden">
      {TABS.map((item) => {
        const active = isActive(pathname, item.href);
        const Icon = item.icon;
        return (
          <Link key={item.href} href={item.href} aria-current={active ? "page" : undefined} className={cn(TAB, active ? "text-blue" : "text-ink-2")}>
            {active ? <span className="absolute inset-x-4 top-0 h-0.5 bg-blue" aria-hidden="true" /> : null}
            <Icon size={18} strokeWidth={1.5} />
            {item.label}
          </Link>
        );
      })}
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogTrigger className={cn(TAB, moreActive ? "text-blue" : "text-ink-2")}>
          {moreActive ? <span className="absolute inset-x-4 top-0 h-0.5 bg-blue" aria-hidden="true" /> : null}
          <Ellipsis size={18} strokeWidth={1.5} />
          More
        </DialogTrigger>
        <DialogContent title="More" placement="sheet">
          <ul className="flex flex-col">
            {MORE.map((item) => {
              const Icon = item.icon;
              const active = isActive(pathname, item.href);
              return (
                <li key={item.href}>
                  <Link
                    href={item.href}
                    onClick={() => setOpen(false)}
                    aria-current={active ? "page" : undefined}
                    className={cn("flex h-11 items-center gap-3 rounded-panel px-2 font-medium no-underline", active ? "text-blue" : "text-ink")}
                  >
                    <Icon size={18} strokeWidth={1.5} />
                    {item.label}
                  </Link>
                </li>
              );
            })}
          </ul>
          <div className="mt-3 flex items-center justify-between border-t border-rule pt-3">
            <DockerDot alwaysLabel />
            <ThemeSwitch />
          </div>
        </DialogContent>
      </Dialog>
    </nav>
  );
}
