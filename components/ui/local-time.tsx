"use client";

import { useSyncExternalStore } from "react";
import { formatLocal, formatUtc } from "@/lib/format";

const subscribe = () => () => {};

/**
 * A timestamp. Stored in UTC, rendered in UTC on the server so the markup is deterministic, then
 * shown in the browser's zone once hydrated.
 */
export function LocalTime({ iso }: { iso: string }) {
  const text = useSyncExternalStore(
    subscribe,
    () => formatLocal(new Date(iso)),
    () => formatUtc(new Date(iso)),
  );
  return (
    <time dateTime={iso} className="font-mono text-[13px] whitespace-nowrap">
      {text}
    </time>
  );
}
