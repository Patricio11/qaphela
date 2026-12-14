import type { ButtonHTMLAttributes } from "react";
import { cn } from "@/lib/cn";

type Variant = "primary" | "secondary" | "ghost";
type Size = "md" | "sm" | "icon" | "icon-sm";

const VARIANTS: Record<Variant, string> = {
  primary: "bg-action text-on-action hover:bg-action-press border border-transparent",
  secondary: "bg-panel text-ink border border-rule-strong hover:bg-panel-2",
  ghost: "bg-transparent text-ink-2 border border-transparent hover:bg-panel-2 hover:text-ink",
};

// 40px is the smallest target DESIGN.md allows; "sm" is for dense table rows on a pointer device.
const SIZES: Record<Size, string> = {
  md: "h-10 px-4 text-[14px]",
  sm: "h-8 px-3 text-[13px]",
  icon: "h-10 w-10 justify-center",
  "icon-sm": "h-8 w-8 justify-center",
};

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: Variant;
  size?: Size;
}

export function Button({ variant = "secondary", size = "md", className, type = "button", ...props }: ButtonProps) {
  return (
    <button
      type={type}
      className={cn(
        "inline-flex shrink-0 cursor-pointer items-center gap-2 rounded-panel font-medium whitespace-nowrap transition-colors duration-[120ms]",
        "disabled:cursor-not-allowed disabled:opacity-50",
        VARIANTS[variant],
        SIZES[size],
        className,
      )}
      {...props}
    />
  );
}
