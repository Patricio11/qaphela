import { type SQL, sql } from "drizzle-orm";
import { findingLinks } from "./schema";

/** Statuses that still need someone's attention. Suppressed and fixed findings are not "open". */
export const OPEN_STATUSES = ["new", "triaged", "confirmed"] as const;

/**
 * Whether a row of `finding_links` puts its finding behind the other one, so that the two are shown and
 * counted as one. The one place that says so: the lists, the counts, the comparison and the report all ask it.
 *
 *   duplicates, correlates   always: the rules that make them never make a chain
 *   grouped                  a person accepted it, and no rule looked at it since. It holds only while the finding in
 *                            front is open and stands behind nothing itself. Otherwise a finding could be hidden
 *                            behind one that is not shown either, or behind one that was closed, and be lost.
 */
export const PUTS_BEHIND: SQL = sql`(${findingLinks.kind} in ('duplicates', 'correlates') or (${findingLinks.kind} = 'grouped'
  and exists (select 1 from findings lead where lead.id = ${findingLinks.relatedFindingId} and lead.status in ('new', 'triaged', 'confirmed'))
  and not exists (select 1 from finding_links up where up.finding_id = ${findingLinks.relatedFindingId} and up.kind in ('duplicates', 'correlates', 'grouped'))))`;
