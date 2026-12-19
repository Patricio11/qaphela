/**
 * A retest: the checks that reported one finding are run again, without a whole scan. Pure.
 *
 * A retest crawls the target as a visitor, starting from the front page and from the address of the
 * finding, and then runs only the steps that reported the finding. It is a run of its own kind: it
 * is in no comparison of scans and in no count of them.
 *
 * It says one of three things, the same way the comparison of scans does (`diff.ts`): the finding was
 * seen again, it was looked for and not seen, or it was not looked for, with the reason. It changes
 * no status but one: a finding that a person had marked fixed and that is seen again is opened again,
 * as a scan does it.
 */
import { SECOND_LOOK, type ScanSeen, type Sighting, whyNotLooked } from "./diff";
import type { FindingLocation } from "./types";

/**
 * The steps a retest can run alone. Each is one of our own checks, reads only, as a visitor, and runs
 * whole: a retest of one finding of such a step looks for every finding of that step.
 *
 * Not here, and why:
 *   zap, nuclei     they run for minutes and send thousands of requests. Run narrowly, on one rule or
 *                   one template, they would stop seeing their other findings, and everything that
 *                   reads "this step ran and did not see it" would be wrong.
 *   access, session they need the identities to be signed in, and compare people with each other.
 *   the source      trivy, osv-scanner, gitleaks, syft read the source folder. Not built yet.
 */
export const RETESTED_ALONE = ["config", "exposure", "gitleaks-scripts", "headers"];

const list = (words: string[]): string => (words.length <= 1 ? (words[0] ?? "") : `${words.slice(0, -1).join(", ")} and ${words.at(-1)}`);
const each = (words: Iterable<string>): string[] => [...new Set(words)].sort();

export type RetestPlan = { ok: true; steps: string[] } | { ok: false; why: string };

/**
 * Which steps a retest of a finding runs, from what reported it in the last scan that saw it.
 * `planned`: the steps the profile of the target runs today. All of the steps that reported the
 * finding are run, or none: a retest that ran half of them could not say "not seen".
 */
export function planRetest(reported: Sighting[], planned: string[]): RetestPlan {
  const own = reported.filter((one) => one.step !== SECOND_LOOK);
  if (own.length === 0 || own.some((one) => one.step === null)) return { ok: false, why: "Which step reported this finding is not known any more, so nothing can be run again for it. A scan of the target looks for it." };
  const people = each(own.flatMap((one) => (one.identity === null ? [] : [one.identity])));
  if (people.length > 0) return { ok: false, why: `This finding was seen signed in as ${list(people)}. A retest asks as a visitor only. A scan of the target looks for it.` };
  const steps = each(own.map((one) => one.step as string));
  const cannot = steps.filter((step) => !RETESTED_ALONE.includes(step));
  if (cannot.length > 0) return { ok: false, why: `The step${cannot.length === 1 ? "" : "s"} ${list(cannot)} reported this finding, and ${cannot.length === 1 ? "it" : "they"} cannot be run alone yet. A scan of the target looks for it.` };
  const missing = steps.filter((step) => !planned.includes(step));
  if (missing.length > 0) return { ok: false, why: `The profile of the target no longer runs the step${missing.length === 1 ? "" : "s"} ${list(missing)}, which reported this finding.` };
  return { ok: true, steps };
}

/**
 * The address a retest also starts its crawl from: the place of the finding, when it is an address
 * that is read with GET. Null: the crawl starts from the front page alone.
 */
export function retestSeed(location: FindingLocation): string | null {
  if (location.kind !== "url" || (location.method !== undefined && location.method.toUpperCase() !== "GET")) return null;
  try {
    const url = new URL(location.value);
    if (url.protocol !== "http:" && url.protocol !== "https:") return null;
    url.hash = "";
    return url.toString();
  } catch {
    return null;
  }
}

export type RetestResult = "running" | "seen" | "not-seen" | "not-looked" | "stopped";

export interface RetestOutcome {
  result: RetestResult;
  /** One sentence for the page of the finding. */
  text: string;
}

/**
 * What a retest says of its finding. `reported`: the sightings of the last run before it that saw
 * the finding, and `then` what the steps of that run asked for. `retest`: what the retest saw.
 */
export function retestOutcome(input: { status: "queued" | "running" | "done" | "failed" | "cancelled"; findingId: string; reported: Sighting[]; then: ScanSeen["asked"]; retest: ScanSeen; place: string | null }): RetestOutcome {
  if (input.status === "queued" || input.status === "running") return { result: "running", text: "The retest is running." };
  if (input.retest.sightings.some((one) => one.findingId === input.findingId)) return { result: "seen", text: "Seen again: the finding is still there." };
  const why = whyNotLooked(input.reported, input.retest, input.place === null ? undefined : { place: input.place, then: input.then });
  if (why !== null) {
    const how = input.status === "done" ? "" : input.status === "cancelled" ? " The retest was cancelled." : " The retest did not finish.";
    return { result: input.status === "done" ? "not-looked" : "stopped", text: `${why.replace(/This scan/g, "The retest").replace(/this scan/g, "the retest")}${how} It says nothing about the finding.` };
  }
  return { result: "not-seen", text: "Looked for and not seen. Whether it is fixed is for a person to say." };
}
