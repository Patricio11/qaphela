import type { KnownExploited, ObservationDraft } from "./types";

/**
 * The catalogue of Known Exploited Vulnerabilities that CISA publishes: flaws that somebody is known
 * to have used in an attack. A finding whose CVE number is in it is listed first, and says why.
 * Pure: the catalogue is fetched in lib/scan/vuln-db.ts.
 *
 * This changes no severity. How much a finding matters, from this and other signals, is Phase 5.
 */

export interface KevList {
  /** When CISA released this copy. */
  released: string;
  entries: Map<string, KnownExploited>;
}

const CVE = /^CVE-\d{4}-\d{4,}$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const text = (value: unknown, most: number): string => (typeof value === "string" ? value.trim().slice(0, most) : "");

/** Read the catalogue. Null when it is not one: then nothing is marked, and nothing is unmarked. */
export function parseKev(raw: string): KevList | null {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const root = parsed as Record<string, unknown>;
  const released = text(root.dateReleased, 40);
  if (!Array.isArray(root.vulnerabilities) || Number.isNaN(Date.parse(released))) return null;
  const entries = new Map<string, KnownExploited>();
  for (const one of root.vulnerabilities as Record<string, unknown>[]) {
    if (!one || typeof one !== "object") continue;
    const cve = text(one.cveID, 30).toUpperCase();
    const added = text(one.dateAdded, 10);
    if (!CVE.test(cve) || !DAY.test(added)) continue;
    const due = text(one.dueDate, 10);
    entries.set(cve, {
      cve,
      name: text(one.vulnerabilityName, 300),
      product: [text(one.vendorProject, 100), text(one.product, 150)].filter((each) => each.length > 0).join(" "),
      added,
      action: text(one.requiredAction, 600),
      ransomware: text(one.knownRansomwareCampaignUse, 20).toLowerCase() === "known",
      ...(DAY.test(due) ? { due } : {}),
    });
  }
  // A copy with nothing in it is not the catalogue: it has had hundreds of entries since 2021.
  return entries.size === 0 ? null : { released: new Date(released).toISOString(), entries };
}

/** The CVE numbers in these names of an advisory, in upper case, each once. */
export function cvesIn(ids: (string | null | undefined)[]): string[] {
  const found = new Set<string>();
  for (const id of ids) for (const one of (id ?? "").toUpperCase().match(/CVE-\d{4}-\d{4,}/g) ?? []) found.add(one);
  return [...found].sort();
}

/**
 * Say of each observation that names a CVE whether the catalogue has it: the entry, or null. One that
 * names none is left as it is. With several on the list, the one that was added first is given.
 */
export function markExploited(drafts: ObservationDraft[], list: KevList): ObservationDraft[] {
  return drafts.map((draft) => {
    if (!draft.cves?.length) return draft;
    const found = draft.cves.map((cve) => list.entries.get(cve.toUpperCase())).filter((one): one is KnownExploited => one !== undefined);
    found.sort((a, b) => a.added.localeCompare(b.added) || a.cve.localeCompare(b.cve));
    return { ...draft, knownExploited: found[0] ?? null };
  });
}

/** The sentence a finding gives for being listed first. */
export function sayExploited(entry: KnownExploited): string {
  return `${entry.cve} is in CISA's catalogue of vulnerabilities that are known to have been used in attacks, since ${entry.added}${entry.name ? `: ${entry.name}` : ""}.${entry.ransomware ? " It is known to be used in ransomware campaigns." : ""}`;
}
