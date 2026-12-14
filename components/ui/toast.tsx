"use client";

import { X } from "lucide-react";
import { Toast as RadixToast } from "radix-ui";
import { createContext, type ReactNode, useCallback, useContext, useMemo, useRef, useState } from "react";
import { cn } from "@/lib/cn";

type Tone = "neutral" | "error";
interface ToastItem {
  id: number;
  title: string;
  detail?: string;
  tone: Tone;
}

const ToastContext = createContext<((toast: Omit<ToastItem, "id" | "tone"> & { tone?: Tone }) => void) | null>(null);

/** `const toast = useToast(); toast({ title: "Image pulled." })`. Says what happened, never a joke. */
export function useToast() {
  const push = useContext(ToastContext);
  if (!push) throw new Error("useToast must be used inside <ToastProvider>.");
  return push;
}

export function ToastProvider({ children }: { children: ReactNode }) {
  const [items, setItems] = useState<ToastItem[]>([]);
  const nextId = useRef(1);
  const push = useCallback<NonNullable<React.ContextType<typeof ToastContext>>>((toast) => {
    const id = nextId.current++;
    setItems((current) => [...current, { id, tone: "neutral", ...toast }]);
  }, []);
  const remove = useCallback((id: number) => setItems((current) => current.filter((t) => t.id !== id)), []);
  const value = useMemo(() => push, [push]);

  return (
    <ToastContext.Provider value={value}>
      <RadixToast.Provider duration={6000} swipeDirection="right">
        {children}
        {items.map((item) => (
          <RadixToast.Root
            key={item.id}
            onOpenChange={(open) => {
              if (!open) remove(item.id);
            }}
            className={cn(
              "flex items-start justify-between gap-3 rounded-panel border bg-panel p-3 shadow-float",
              item.tone === "error" ? "border-sev-high" : "border-rule-strong",
            )}
          >
            <div className="min-w-0">
              <RadixToast.Title className="font-medium text-ink">{item.title}</RadixToast.Title>
              {item.detail ? (
                <RadixToast.Description className="mt-0.5 text-[13px] break-words text-ink-2">{item.detail}</RadixToast.Description>
              ) : null}
            </div>
            <RadixToast.Close
              aria-label="Dismiss"
              className="-mt-1 -mr-1 inline-flex h-8 w-8 shrink-0 cursor-pointer items-center justify-center rounded-mark text-ink-3 hover:bg-panel-2 hover:text-ink"
            >
              <X size={16} strokeWidth={1.5} />
            </RadixToast.Close>
          </RadixToast.Root>
        ))}
        <RadixToast.Viewport className="fixed right-4 bottom-4 z-[60] flex w-[min(380px,calc(100vw-32px))] flex-col gap-2 max-sm:bottom-20" />
      </RadixToast.Provider>
    </ToastContext.Provider>
  );
}
