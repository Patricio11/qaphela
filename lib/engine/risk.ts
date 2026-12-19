import { scoreCvss } from "./cvss";
import { sayEpss } from "./epss";
import { type Epss, type FindingLocation, type KnownExploited, type ObservationDraft, type RestsOn, SEVERITIES, type Severity, type Verification } from "./types";

/**
 * How much a finding matters, from what is known of it and nothing else. Pure.
 *
 * It starts at what the tool or the check said. Four things can move it, in this order, and each one
 * that does writes a sentence:
 *
 *   1. A CVSS 3.0 or 3.1 vector that came with the finding, when the word that the CVSS specification
 *      gives its base score is higher than what the tool said: that word. A vector lowers nothing.
 *      Advisories carry vectors that say less than their own text. One real one rates a flaw High
 *      beside a vector without any impact, whose score is 0.0.
 *   2. EPSS of 0.5 or more for its CVE: one step up. FIRST publishes no threshold. This one is ours:
 *      from 0.5 on, use in an attack within 30 days is more likely than not.
 *   3. Its CVE in CISA's catalogue of known exploited vulnerabilities: at least High.
 *   4. Refuted by the verification stage: Info, whatever the rest says.
 *
 * The first three are about a CVE. They raise a finding only when a check saw the flaw. A finding that
 * rests only on a version number the target named is a lead: the same three are shown and raise
 * nothing, because the check that reported it already rated it for what it is.
 *
 * Nothing else moves a severity. That a second method verified a finding, that a visitor can reach
 * it, and that it stands in an attack path are shown beside it and raise nothing.
 */

/** From this EPSS score on, a finding goes up one step. Qaphela's own number: FIRST gives none. */
export const EPSS_RAISES_AT = 0.5;
/** A finding whose CVE is known to be exploited is rated at least this. */
export const EXPLOITED_AT_LEAST: Severity = "high";

export interface Signals {
  /** What the tool or the check said, before anything here. */
  severity: Severity;
  reasons: string[];
  cvssVector?: string | null;
  /** Null: looked up, and EPSS has no score. Absent: not looked up. */
  epss?: Epss | null;
  /** Null: looked up, and not in the catalogue. Absent: not looked up. */
  knownExploited?: KnownExploited | null;
  verification?: Verification;
  /** "version": nothing showed the flaw itself. */
  restsOn?: RestsOn | null;
}

export interface Rated {
  severity: Severity;
  /** The reasons that came with the finding, then one sentence for each thing that moved the severity. */
  reasons: string[];
  /** What was looked at and moved nothing, as sentences. Never stored: worked out again where it is shown. */
  looked: string[];
}

const WORD: Record<Severity, string> = { info: "Info", low: "Low", medium: "Medium", high: "High", critical: "Critical" };
const rank = (severity: Severity): number => SEVERITIES.indexOf(severity);

export function rate(signals: Signals): Rated {
  let severity = signals.severity;
  const moved: string[] = [];
  const looked: string[] = [];

  // A finding that a second method did not find again is not rated by what would make it worse if it were there.
  if (signals.verification === "refuted") {
    if (severity === "info") return { severity, reasons: [...signals.reasons], looked: ["A second method did not find it again. It is Info already."] };
    return {
      severity: "info",
      reasons: [...signals.reasons, `Rated Info, not ${WORD[severity]}: a second method did not find it again, so the verification stage refuted it. What the first tool said is kept, and a person can still confirm the finding.`],
      looked,
    };
  }

  // A lead: what is known of the CVEs of a version is said, and raises nothing.
  const lead = signals.restsOn === "version";
  const LEAD = "The finding rests only on a version number, and nothing showed that this flaw is here, so it is not raised.";

  if (signals.cvssVector) {
    const scored = scoreCvss(signals.cvssVector);
    if (!scored) {
      looked.push(`It came with a CVSS vector that is not worked out here (${signals.cvssVector.slice(0, 120)}). Only versions 3.0 and 3.1 are.`);
    } else if (scored.severity === severity) {
      looked.push(`Its CVSS ${scored.version} vector has a base score of ${scored.score.toFixed(1)}, which the CVSS specification calls ${WORD[scored.severity]}: the same.`);
    } else if (lead && rank(scored.severity) > rank(severity)) {
      looked.push(`Its CVSS ${scored.version} vector has a base score of ${scored.score.toFixed(1)}, which the CVSS specification calls ${WORD[scored.severity]}. ${LEAD}`);
    } else if (rank(scored.severity) < rank(severity)) {
      looked.push(`Its CVSS ${scored.version} vector has a base score of ${scored.score.toFixed(1)}, which the CVSS specification calls ${scored.score === 0 ? "None" : WORD[scored.severity]}. That is less than ${WORD[severity]}, which the tool said, and a vector lowers no severity here.`);
    } else {
      moved.push(`Raised from ${WORD[severity]} to ${WORD[scored.severity]}: it came with the CVSS ${scored.version} vector ${signals.cvssVector}, whose base score is ${scored.score.toFixed(1)}. The CVSS specification calls that ${WORD[scored.severity]}.`);
      severity = scored.severity;
    }
  }

  if (signals.epss) {
    if (signals.epss.score < EPSS_RAISES_AT) {
      looked.push(`${sayEpss(signals.epss)} That is below ${EPSS_RAISES_AT}, so the severity is not changed.`);
    } else if (severity === "critical") {
      looked.push(`${sayEpss(signals.epss)} The finding is Critical already.`);
    } else if (lead) {
      looked.push(`${sayEpss(signals.epss)} ${LEAD}`);
    } else {
      const raised = SEVERITIES[rank(severity) + 1] as Severity;
      moved.push(`Raised from ${WORD[severity]} to ${WORD[raised]}: ${sayEpss(signals.epss)} From ${EPSS_RAISES_AT} on, use in an attack is more likely than not, and Qaphela raises the finding one step. The threshold is Qaphela's own: FIRST publishes none.`);
      severity = raised;
    }
  } else if (signals.epss === null) {
    looked.push("EPSS has no score for its CVE.");
  }

  if (signals.knownExploited) {
    if (lead && rank(severity) < rank(EXPLOITED_AT_LEAST)) {
      looked.push(`${signals.knownExploited.cve} is in CISA's catalogue of known exploited vulnerabilities. ${LEAD}`);
    } else if (rank(severity) < rank(EXPLOITED_AT_LEAST)) {
      moved.push(`Raised from ${WORD[severity]} to ${WORD[EXPLOITED_AT_LEAST]}: ${signals.knownExploited.cve} is in CISA's catalogue of vulnerabilities that are known to have been used in attacks. Qaphela rates such a finding at least ${WORD[EXPLOITED_AT_LEAST]}.`);
      severity = EXPLOITED_AT_LEAST;
    } else {
      looked.push(`${signals.knownExploited.cve} is in CISA's catalogue of known exploited vulnerabilities. The finding is ${WORD[severity]} already, and the catalogue raises a finding to ${WORD[EXPLOITED_AT_LEAST]} and no further.`);
    }
  } else if (signals.knownExploited === null) {
    looked.push("Its CVE is not in CISA's catalogue of known exploited vulnerabilities.");
  }

  if (signals.verification === "verified") looked.push("It is verified: a second look proved it. That raises no severity.");

  return { severity, reasons: [...signals.reasons, ...moved], looked };
}

/** What a stored finding holds of the signals. Null there also means "never looked up". */
export type Held = { cvssVector: string | null; epss: Epss | null; knownExploited: KnownExploited | null; verification: Verification; restsOn: RestsOn | null };

/**
 * What a finding is rated from when a tool reports it: what this report says, and for each thing it says
 * nothing of, what the finding already holds. A scan that could not look something up, or a tool that
 * does not know it, takes no rating away. The severity and its reasons are always those of this report.
 */
export function signalsOf(draft: Pick<ObservationDraft, "severity" | "severityReasons" | "cvssVector" | "epss" | "knownExploited" | "verification" | "restsOn">, held: Held | undefined): Signals {
  return {
    severity: draft.severity,
    reasons: draft.severityReasons,
    cvssVector: draft.cvssVector ?? held?.cvssVector ?? undefined,
    epss: draft.epss !== undefined ? draft.epss : (held?.epss ?? undefined),
    knownExploited: draft.knownExploited !== undefined ? draft.knownExploited : (held?.knownExploited ?? undefined),
    verification: draft.verification ?? held?.verification,
    // The second method reports on the same finding and says nothing of this: what the scanner said holds.
    restsOn: draft.restsOn ?? held?.restsOn ?? undefined,
  };
}

/**
 * Who reached the finding, as a sentence, from who was signed in when each tool saw it (null: nobody).
 * Only for a finding at an address. It is shown and moves no severity: no rule here knows what a
 * sign-in is worth on a target where anybody can make an account.
 */
export function sayReach(location: FindingLocation, seenAs: (string | null)[]): string | null {
  if (location.kind !== "url" || seenAs.length === 0) return null;
  if (seenAs.some((one) => one === null)) return "A visitor who is not signed in reached it. That is shown and changes no severity.";
  const names = [...new Set(seenAs as string[])].sort();
  return `It was seen signed in only, as ${names.join(", ")}. Whether a visitor reaches it too was not seen. That changes no severity.`;
}

/**
 * Everything that was looked at for a stored finding and moved nothing, for its page. `epss` and
 * `knownExploited` are as the finding holds them, where null also means "never looked up": then nothing
 * is said of them.
 */
export function alsoLooked(finding: Signals & { location: FindingLocation }, seenAs: (string | null)[], inPath: boolean): string[] {
  const { looked } = rate({ ...finding, epss: finding.epss ?? undefined, knownExploited: finding.knownExploited ?? undefined });
  const reach = sayReach(finding.location, seenAs);
  return [...looked, ...(reach ? [reach] : []), ...(inPath ? ["It stands in an attack path with another finding. A path is rated beside its findings and changes no severity."] : [])];
}
