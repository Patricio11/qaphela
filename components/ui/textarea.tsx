import { type TextareaHTMLAttributes, useId } from "react";
import { cn } from "@/lib/cn";

export interface TextareaProps extends TextareaHTMLAttributes<HTMLTextAreaElement> {
  label: string;
  hint?: string;
  error?: string;
  mono?: boolean;
}

export function Textarea({ label, hint, error, mono, className, id, rows = 3, ...props }: TextareaProps) {
  const generated = useId();
  const fieldId = id ?? generated;
  const noteId = `${fieldId}-note`;
  const note = error ?? hint;
  return (
    <div className="flex flex-col gap-1.5">
      <label htmlFor={fieldId} className="text-[12px] font-medium tracking-[0.04em] text-ink-3 uppercase">
        {label}
      </label>
      <textarea
        id={fieldId}
        rows={rows}
        aria-invalid={error ? true : undefined}
        aria-describedby={note ? noteId : undefined}
        className={cn(
          "rounded-panel border bg-panel px-3 py-2 text-ink placeholder:text-ink-3",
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
