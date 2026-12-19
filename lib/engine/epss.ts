import type { Epss, ObservationDraft } from "./types";

/**
 * EPSS, the Exploit Prediction Scoring System of FIRST: for each CVE, the probability that it is used
 * in an attack in the next 30 days, worked out again every day. Pure: the file is fetched and searched
 * in lib/scan/vuln-db.ts.
 *
 * FIRST publishes the scores and no threshold. The one used here is Qaphela's own, and a finding
 * that it moves says so (lib/engine/risk.ts).
 */

export interface EpssList {
  /** The day of the scores. */
  date: string;
  scores: Map<string, { score: number; percentile: number }>;
}

const CVE = /^CVE-\d{4}-\d{4,}$/;
/** A number from 0 to 1 as the file writes it: `0.04753`, `1.0`, `1.2e-05`. Anything else is not one. */
const part = (text: string | undefined): number | null => (/^(?:0(?:\.\d+)?|1(?:\.0+)?|\d(?:\.\d+)?e-0*[1-9]\d*)$/i.test(text ?? "") ? Number(text) : null);

/**
 * Read lines of the daily file: its first line, which says the day, and the line of each CVE that was
 * asked for. Null when the first line is not there: then nothing is marked, and nothing is unmarked.
 */
export function parseEpss(raw: string): EpssList | null {
  const lines = raw.split(/\r?\n/);
  const date = /^#.*\bscore_date:(\d{4}-\d{2}-\d{2})T/.exec(lines[0] ?? "")?.[1];
  if (!date) return null;
  const scores = new Map<string, { score: number; percentile: number }>();
  for (const line of lines.slice(1)) {
    const [cve, score, percentile, more] = line.trim().split(",");
    const [s, p] = [part(score), part(percentile)];
    if (!cve || !CVE.test(cve.toUpperCase()) || s === null || p === null || more !== undefined) continue;
    scores.set(cve.toUpperCase(), { score: s, percentile: p });
  }
  return { date, scores };
}

/**
 * Say of each observation that names a CVE what EPSS gives it: the score, or null when the file has
 * none. One that names no CVE is left as it is. With several, the highest score is given.
 */
export function markEpss(drafts: ObservationDraft[], list: EpssList): ObservationDraft[] {
  return drafts.map((draft) => {
    if (!draft.cves?.length) return draft;
    const found: Epss[] = [];
    for (const name of draft.cves) {
      const cve = name.toUpperCase();
      const one = list.scores.get(cve);
      if (one) found.push({ cve, ...one, date: list.date });
    }
    found.sort((a, b) => b.score - a.score || a.cve.localeCompare(b.cve));
    return { ...draft, epss: found[0] ?? null };
  });
}

/** The score as FIRST wrote it, never rounded: 0.99943 is not 1. */
export function sayScore(score: number): string {
  return score === 0 || score >= 0.000001 ? String(score) : score.toFixed(10).replace(/0+$/, "");
}

/** What EPSS says, as a sentence. */
export function sayEpss(epss: Epss): string {
  return `EPSS gives ${epss.cve} a probability of ${sayScore(epss.score)} that it is used in an attack in the 30 days after ${epss.date}. ${Math.floor(epss.percentile * 1000) / 10} in 100 scored CVEs have that score or a lower one.`;
}
