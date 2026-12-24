import { heldDrafts } from "@/lib/engine/access-sensitive";
import type { ObservationDraft, SiteMapEntry } from "@/lib/engine/types";
import { REAL_WORLD_REASON } from "@/scanner-images/egress-proxy/guard";
import { GUARD_REFUSED, type ProxyLogEntry } from "@/scanner-images/egress-proxy/proxy";

/**
 * What the proxy refused in one step under the real-world floor (Rule 7: detect and report), as findings.
 * Read from the proxy's own log, so it holds for every tool that sends a request, and for none that a
 * tool only says it sent. Nothing is sent for it.
 *
 * Only where the crawl saw a form or a call of the application with that method at that address. A
 * scanner also tries a POST on a page that it read, and on an address that it made up: such a request is
 * held back too, and says nothing of the application, so it is counted (`other`) and not reported.
 */
export function heldByFloor(entries: ProxyLogEntry[], siteMap: SiteMapEntry[]): { drafts: ObservationDraft[]; other: number } {
  const floor = `${GUARD_REFUSED} ${REAL_WORLD_REASON}`;
  const place = (method: string, host: string, port: number, path: string) => `${method.toUpperCase()} ${host.toLowerCase()}:${port} ${path.split(/[?#]/)[0] ?? ""}`;
  const offered = new Set(
    siteMap.flatMap((entry) => {
      try {
        const url = new URL(entry.url);
        return [place(entry.method, url.hostname, Number(url.port) || (url.protocol === "https:" ? 443 : 80), url.pathname)];
      } catch {
        return [];
      }
    }),
  );
  const held = entries.flatMap((entry) => (entry.decision === "deny" && entry.reason === floor && entry.path !== undefined ? [{ method: entry.method, host: entry.host, port: entry.port, path: entry.path, secure: entry.secure, identity: entry.identity }] : []));
  const seen = held.filter((one) => offered.has(place(one.method, one.host, one.port, one.path)));
  return { drafts: heldDrafts(seen), other: new Set(held.filter((one) => !seen.includes(one)).map((one) => place(one.method, one.host, one.port, one.path))).size };
}
