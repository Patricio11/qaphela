"use client";

import { useEffect, useRef, useState } from "react";
import { isLive, type ScanProgress } from "@/lib/scan/progress";

const POLL_MS = 1000;

/**
 * Follows one scan: polls its steps and only the log lines it has not seen yet, and stops once
 * the scan has ended. `scanId` null means there is nothing to follow.
 */
export function useScanProgress(scanId: string | null, initial: ScanProgress | null): ScanProgress | null {
  const [progress, setProgress] = useState<ScanProgress | null>(initial);
  const cursor = useRef(initial?.logs.at(-1)?.id ?? 0);

  useEffect(() => {
    if (!scanId) return;
    let cancelled = false;
    let timer: ReturnType<typeof setTimeout> | undefined;
    if (initial?.scan.id !== scanId) cursor.current = 0;

    const tick = async () => {
      let live = true;
      try {
        const response = await fetch(`/api/scans/${scanId}?after=${cursor.current}`, { cache: "no-store" });
        if (response.ok && !cancelled) {
          const next = (await response.json()) as ScanProgress;
          cursor.current = next.logs.at(-1)?.id ?? cursor.current;
          setProgress((previous) => ({
            scan: next.scan,
            steps: next.steps,
            logs: previous && previous.scan.id === next.scan.id ? [...previous.logs, ...next.logs] : next.logs,
          }));
          // One more read after the end picks up the last buffered log lines.
          live = isLive(next.scan.status) || next.logs.length > 0;
        }
      } catch {
        // A failed poll is not a failed scan; try again.
      }
      if (!cancelled && live) timer = setTimeout(tick, POLL_MS);
    };

    if (!initial || initial.scan.id !== scanId || isLive(initial.scan.status)) void tick();
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
    // `initial` is the server's first snapshot; following restarts only when the scan changes.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [scanId]);

  return progress;
}
