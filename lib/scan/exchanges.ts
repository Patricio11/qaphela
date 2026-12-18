import { and, desc, eq, inArray, isNotNull, notInArray } from "drizzle-orm";
import type { Db } from "@/db/client";
import { exchanges, scanIdentities, scans } from "@/db/schema";
import { cleanAnswer, cleanRequestHeaders, cleanResponseHeaders, cleanUrl } from "@/lib/traffic/clean";
import type { RecordedExchange } from "@/scanner-images/egress-proxy/proxy";

/** Recorded requests are kept for this many of a target's most recent scans, then deleted. */
export const EXCHANGE_SCANS_KEPT = 5;

/** Clean what the proxy recorded and store it. The only way a recording reaches the database (Rule 9). */
export async function storeExchanges(db: Db, owner: { projectId: string; targetId: string; scanId: string }, recorded: RecordedExchange[]): Promise<void> {
  const ids = [...new Set(recorded.flatMap((e) => (e.identity ? [e.identity] : [])))];
  const known = ids.length > 0 ? await db.select({ id: scanIdentities.id, label: scanIdentities.label }).from(scanIdentities).where(inArray(scanIdentities.id, ids)) : [];
  const rows = recorded.map((e): typeof exchanges.$inferInsert => {
    const identity = known.find((k) => k.id === e.identity);
    return {
      ...owner,
      // An identity removed while the scan ran is still named, so the row is not mistaken for a signed-out request.
      identityId: identity?.id ?? null,
      identityLabel: e.identity ? (identity?.label ?? "a removed identity") : null,
      method: e.method,
      url: cleanUrl(e.url),
      requestHeaders: cleanRequestHeaders(e.requestHeaders),
      status: e.status,
      responseHeaders: cleanResponseHeaders(e.responseHeaders),
      responseBody: e.body === null ? null : cleanAnswer(e.body, String(e.responseHeaders["content-type"] ?? "")),
      responseBytes: e.bodyBytes,
      at: new Date(e.at),
    };
  });
  for (let i = 0; i < rows.length; i += 100) await db.insert(exchanges).values(rows.slice(i, i + 100));
}

export async function pruneExchanges(db: Db, targetId: string): Promise<void> {
  const recent = db.select({ id: scans.id }).from(scans).where(eq(scans.targetId, targetId)).orderBy(desc(scans.queuedAt)).limit(EXCHANGE_SCANS_KEPT);
  await db.delete(exchanges).where(and(eq(exchanges.targetId, targetId), isNotNull(exchanges.scanId), notInArray(exchanges.scanId, recent)));
}

/** The addresses of a target's imported GET requests, for the crawl to start from. */
export async function importedUrls(db: Db, targetId: string): Promise<string[]> {
  const rows = await db
    .selectDistinct({ url: exchanges.url })
    .from(exchanges)
    .where(and(eq(exchanges.targetId, targetId), isNotNull(exchanges.importId), eq(exchanges.method, "GET")))
    .limit(1000);
  return rows.map((row) => row.url);
}
