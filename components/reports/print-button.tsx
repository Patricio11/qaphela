"use client";

import { Printer } from "lucide-react";
import { Button } from "@/components/ui/button";

/** The browser's own print dialog, which also saves a PDF. */
export function PrintButton() {
  return (
    <Button variant="secondary" onClick={() => window.print()}>
      <Printer size={16} strokeWidth={1.5} />
      Print or save as PDF
    </Button>
  );
}
