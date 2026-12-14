import { type InputHTMLAttributes, useId } from "react";
import { cn } from "@/lib/cn";

export interface InputProps extends InputHTMLAttributes<HTMLInputElement> {
  label: string;
  /** Plain words under the field: what it is for, or what is wrong with it. */
  hint?: string;
  error?: string;
  mono?: boolean;
}

/** An input is always an <input> with a <label> (DESIGN.md 6.1). */
export function Input({ label, hint, error, mono, className, id, ...props }: InputProps) {
  const generated = useId();
  const inputId = id ?? generated;
  const noteId = `${inputId}-note`;
  const note = error ?? hint;
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={inputId} className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">
        {label}
      </label>
      <input
        id={inputId}
        aria-invalid={error ? true : undefined}
        aria-describedby={note ? noteId : undefined}
        className={cn(
          "h-10 rounded-panel border bg-panel px-3 text-ink placeholder:text-ink-3",
          error ? "border-sev-high" : "border-rule-strong",
          mono && "font-mono text-[13px]",
          className,
        )}
        {...props}
      />
      {note ? (
        <p id={noteId} className={cn("text-[13px]", error ? "text-sev-high" : "text-ink-2")}>
          {note}
        </p>
      ) : null}
    </div>
  );
}
