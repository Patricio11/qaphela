"use client";

import { Check } from "lucide-react";
import { Checkbox as RadixCheckbox } from "radix-ui";
import { useId } from "react";
import { cn } from "@/lib/cn";

export interface CheckboxProps {
  label: string;
  checked: boolean;
  onCheckedChange: (checked: boolean) => void;
  error?: string;
  disabled?: boolean;
}

/** The Qaphela checkbox: a real checkbox role with its label, drawn from the tokens (DESIGN.md 6.1). */
export function Checkbox({ label, checked, onCheckedChange, error, disabled }: CheckboxProps) {
  const id = useId();
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-start gap-3">
        <RadixCheckbox.Root
          id={id}
          checked={checked}
          disabled={disabled}
          onCheckedChange={(value) => onCheckedChange(value === true)}
          aria-invalid={error ? true : undefined}
          className={cn(
            "mt-0.5 inline-flex h-5 w-5 shrink-0 cursor-pointer items-center justify-center rounded-mark border bg-panel disabled:cursor-not-allowed disabled:opacity-50",
            error ? "border-sev-high" : "border-rule-strong",
            "data-[state=checked]:border-transparent data-[state=checked]:bg-action data-[state=checked]:text-on-action",
          )}
        >
          <RadixCheckbox.Indicator>
            <Check size={14} strokeWidth={2} />
          </RadixCheckbox.Indicator>
        </RadixCheckbox.Root>
        <label htmlFor={id} className="cursor-pointer text-ink">
          {label}
        </label>
      </div>
      {error ? <p className="text-[13px] text-sev-high">{error}</p> : null}
    </div>
  );
}
