"use client";

import { Check, Copy } from "lucide-react";
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { cn } from "@/lib/cn";
import type { Evidence } from "@/lib/engine/types";

/** The evidence as plain text: what is shown, and what the copy button copies. */
export function evidenceText(evidence: Evidence): string {
  switch (evidence.kind) {
    case "http":
      return `${evidence.request}\n\n${evidence.response}`;
    case "code":
      return evidence.snippet;
    case "package":
      return `${evidence.name}@${evidence.version}${evidence.fixedVersion ? ` (fixed in ${evidence.fixedVersion})` : ""}${evidence.advisory ? ` ${evidence.advisory}` : ""}`;
    case "text":
      return evidence.text;
  }
}

/**
 * DESIGN.md section 6: the proof. Mono on panel-2, with a copy button and the interesting line
 * marked. Secrets were redacted before the evidence was stored. It scrolls inside itself.
 */
export function EvidenceBlock({ evidence, source }: { evidence: Evidence; source: string }) {
  const [copied, setCopied] = useState(false);
  const text = evidenceText(evidence);
  const highlight = evidence.kind === "http" ? evidence.highlight : undefined;
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    } catch {
      // Clipboard blocked: the text is still selectable.
    }
  };
  return (
    <figure className="overflow-hidden rounded-panel border border-rule bg-panel-2">
      <figcaption className="flex items-center justify-between gap-3 border-b border-rule pr-1 pl-3">
        <span className="font-mono text-[12.5px] text-ink-3">{source}</span>
        <Button variant="ghost" size="sm" onClick={copy} aria-label={`Copy the evidence from ${source}`}>
          {copied ? <Check size={16} strokeWidth={1.5} /> : <Copy size={16} strokeWidth={1.5} />}
          {copied ? "Copied" : "Copy"}
        </Button>
      </figcaption>
      <pre tabIndex={0} className="max-h-80 overflow-auto px-3 py-2 font-mono text-[12.5px] leading-[1.5] text-ink">
        {text.split("\n").map((line, index) => (
          <span key={index} className={cn("block min-h-[1lh]", highlight !== undefined && line === highlight && "-mx-3 border-l-2 border-blue bg-blue-soft px-3 pl-[10px]")}>
            {line}
          </span>
        ))}
      </pre>
    </figure>
  );
}
