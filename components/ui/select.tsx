"use client";

import { Check, ChevronDown } from "lucide-react";
import { Select as RadixSelect } from "radix-ui";
import { useId } from "react";
import { cn } from "@/lib/cn";

export interface SelectOption {
  value: string;
  label: string;
  disabled?: boolean;
}

export interface SelectProps {
  label: string;
  hint?: string;
  error?: string;
  options: SelectOption[];
  value?: string;
  defaultValue?: string;
  onValueChange?: (value: string) => void;
  name?: string;
  disabled?: boolean;
  className?: string;
}

/** The Qaphela select. No native <select> anywhere (DESIGN.md 6.1). */
export function Select({ label, hint, error, options, className, ...props }: SelectProps) {
  const id = useId();
  return (
    <div className={cn("flex flex-col gap-1.5", className)}>
      <label id={`${id}-label`} htmlFor={id} className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">
        {label}
      </label>
      <RadixSelect.Root {...props}>
        <RadixSelect.Trigger
          id={id}
          aria-labelledby={`${id}-label`}
          className="inline-flex h-10 cursor-pointer items-center justify-between gap-2 rounded-panel border border-rule-strong bg-panel px-3 text-ink disabled:cursor-not-allowed disabled:opacity-50"
        >
          <RadixSelect.Value />
          <RadixSelect.Icon>
            <ChevronDown size={16} strokeWidth={1.5} className="text-ink-3" />
          </RadixSelect.Icon>
        </RadixSelect.Trigger>
        <RadixSelect.Portal>
          <RadixSelect.Content
            position="popper"
            sideOffset={4}
            className="z-50 min-w-[var(--radix-select-trigger-width)] rounded-panel border border-rule-strong bg-panel p-1 shadow-float"
          >
            <RadixSelect.Viewport>
              {options.map((option) => (
                <RadixSelect.Item
                  key={option.value}
                  value={option.value}
                  disabled={option.disabled}
                  className="flex h-9 cursor-pointer items-center justify-between gap-3 rounded-mark px-2 text-ink data-[disabled]:cursor-not-allowed data-[disabled]:text-ink-3 data-[highlighted]:bg-blue-soft data-[highlighted]:outline-none"
                >
                  <RadixSelect.ItemText>{option.label}</RadixSelect.ItemText>
                  <RadixSelect.ItemIndicator>
                    <Check size={16} strokeWidth={1.5} className="text-blue" />
                  </RadixSelect.ItemIndicator>
                </RadixSelect.Item>
              ))}
            </RadixSelect.Viewport>
          </RadixSelect.Content>
        </RadixSelect.Portal>
      </RadixSelect.Root>
      {(error ?? hint) ? <p className={cn("text-[13px]", error ? "text-sev-high" : "text-ink-2")}>{error ?? hint}</p> : null}
    </div>
  );
}
