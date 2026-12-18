import { fetchedNote } from "./osv-scanner";
import { parseTrivyMetadata, TRIVY_METADATA } from "./trivy";

/**
 * The databases of advisories that Trivy and OSV-Scanner compare packages with. They are public, they
 * are large, and they change every day, so they are kept in one Docker volume and fetched again when
 * they are older than a day. Pure: the containers are run in lib/scan/vuln-db.ts.
 */

export const VULN_DB_VOLUME = "qaphela-vuln-db";
/** Older than this, a database is fetched again before it is used. */
export const FRESH_FOR_MS = 24 * 60 * 60 * 1000;

export interface DbState {
  /** When Trivy's database was made by its authors, and when it was fetched. Null: there is none. */
  trivy: { updatedAt: string; downloadedAt: string } | null;
  /** When the OSV database of each ecosystem was fetched. */
  osv: Record<string, string>;
}

/** Prints what is in the volume, one line each: `trivy <its note>` and `osv <ecosystem> <when>`. */
export const STATE_SCRIPT = [
  `echo "trivy $(cat ${TRIVY_METADATA} 2>/dev/null | tr -d '\\n')"`,
  `for f in ${fetchedNote("")}*; do if [ -f "$f" ]; then echo "osv \${f#${fetchedNote("")}} $(cat "$f" | tr -d '\\n')"; fi; done`,
  "true",
].join("\n");

export function parseDbState(stdout: string): DbState {
  const state: DbState = { trivy: null, osv: {} };
  for (const line of stdout.split(/\r?\n/)) {
    const trivy = /^trivy (.+)$/.exec(line);
    if (trivy) state.trivy = parseTrivyMetadata(trivy[1] ?? "");
    const osv = /^osv ([\w.-]+) (\S+)$/.exec(line);
    if (osv && !Number.isNaN(Date.parse(osv[2] ?? ""))) state.osv[osv[1] ?? ""] = osv[2] ?? "";
  }
  return state;
}

/** True when something fetched at `when` must be fetched again. A time in the future is not believed. */
export function isStale(when: string | null | undefined, now: Date): boolean {
  if (!when) return true;
  const age = now.getTime() - Date.parse(when);
  return !(age >= 0 && age < FRESH_FOR_MS);
}

/** `2026-12-18 01:19 UTC`, for a step's log and summary. */
export function sayWhen(when: string): string {
  return `${new Date(when).toISOString().slice(0, 16).replace("T", " ")} UTC`;
}
