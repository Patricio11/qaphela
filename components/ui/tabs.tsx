"use client";

import { Tabs as RadixTabs } from "radix-ui";
import type { ReactNode } from "react";

export const Tabs = RadixTabs.Root;
export const TabsContent = RadixTabs.Content;

export function TabsList({ children, label }: { children: ReactNode; label: string }) {
  return (
    <RadixTabs.List aria-label={label} className="flex gap-1 border-b border-rule">
      {children}
    </RadixTabs.List>
  );
}

export function TabsTrigger({ value, children }: { value: string; children: ReactNode }) {
  return (
    <RadixTabs.Trigger
      value={value}
      className="-mb-px h-10 cursor-pointer border-b-2 border-transparent px-3 font-medium text-ink-2 hover:text-ink data-[state=active]:border-blue data-[state=active]:text-blue"
    >
      {children}
    </RadixTabs.Trigger>
  );
}
