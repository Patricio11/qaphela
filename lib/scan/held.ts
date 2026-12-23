import { heldDrafts } from "@/lib/engine/access-sensitive";
import type { ObservationDraft } from "@/lib/engine/types";
import { REAL_WORLD_REASON } from "@/scanner-images/egress-proxy/guard";
import { GUARD_REFUSED, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

/**
 * What the proxy refused in one step under the real-world floor (Rule 7: detect and report), as findings.
 * Read from the proxy's own log, so it holds for every tool that sends a request, and for none that a
 * tool only says it sent. Nothing is sent for it.
 */
export function heldByFloor(entries: ProxyLogEntry[]): ObservationDraft[] {
  const floor = `${GUARD_REFUSED} ${REAL_WORLD_REASON}`;
  return heldDrafts(entries.flatMap((entry) => (entry.decision === "deny" && entry.reason === floor && entry.path !== undefined ? [{ method: entry.method, host: entry.host, port: entry.port, path: entry.path, secure: entry.secure, identity: entry.identity }] : [])));
}
