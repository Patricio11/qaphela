"use client";

import { X } from "lucide-react";
import { Dialog as RadixDialog } from "radix-ui";
import type { ReactNode } from "react";
import { cn } from "@/lib/cn";

export const Dialog = RadixDialog.Root;
export const DialogTrigger = RadixDialog.Trigger;
export const DialogClose = RadixDialog.Close;

export interface DialogContentProps {
  title: string;
  description?: string;
  children: ReactNode;
  /** "sheet" rises from the bottom edge; used for the phone's More menu. */
  placement?: "center" | "sheet";
}

/** Radix traps focus inside and returns it to the trigger on close. */
export function DialogContent({ title, description, children, placement = "center" }: DialogContentProps) {
  return (
    <RadixDialog.Portal>
      <RadixDialog.Overlay className="fixed inset-0 z-40 bg-scrim" />
      <RadixDialog.Content
        className={cn(
          "fixed z-50 border border-rule-strong bg-panel p-5 shadow-float",
          placement === "center"
            ? "top-1/2 left-1/2 max-h-[85dvh] w-[min(520px,calc(100vw-32px))] -translate-x-1/2 -translate-y-1/2 overflow-y-auto rounded-panel"
            : "inset-x-0 bottom-0 max-h-[80dvh] overflow-y-auto rounded-t-panel",
        )}
      >
        <div className="mb-4 flex items-start justify-between gap-4">
          <div>
            <RadixDialog.Title className="text-[15px] font-semibold text-ink">{title}</RadixDialog.Title>
            {description ? (
              <RadixDialog.Description className="mt-1 text-ink-2">{description}</RadixDialog.Description>
            ) : null}
          </div>
          <RadixDialog.Close
            aria-label="Close"
            className="-mt-2 -mr-2 inline-flex h-10 w-10 cursor-pointer items-center justify-center rounded-panel text-ink-3 hover:bg-panel-2 hover:text-ink"
          >
            <X size={16} strokeWidth={1.5} />
          </RadixDialog.Close>
        </div>
        {children}
      </RadixDialog.Content>
    </RadixDialog.Portal>
  );
}
